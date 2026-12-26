"""Step 8: Mock execution layer.

Safety invariants:
- Nothing ever leaves the local machine.
- execute_approved_action() REFUSES to run unless a matching approval record
  exists in SQLite and the action has not already SUCCEEDED.
- Outbox files are written atomically (temp file in same dir, then os.replace).
- If execution I/O fails, document decision/status stays intact, execution is
  recorded as FAILED with an EXECUTION_FAILED audit entry, and retry_execution()
  may retry ONLY that existing approval (never twice after success).
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from decimal import Decimal
from pathlib import Path
from typing import Any

from src.checks import normalize_iban, parse_decimal, validate_iban_stdnum
from src.db import append_audit, connect, find_executed_payment_duplicate, utc_now_iso


class ExecutionRefusedError(Exception):
    """Raised when execution is attempted without a valid approval or twice."""


class ExecutionFailedError(Exception):
    """Raised when an approved execution fails I/O; recorded as FAILED for retry."""


def _atomic_write_text(target_path: Path, content: str) -> None:
    """Write text to a temp file in the same directory, fsync, and atomically rename."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target_path.name}.",
        suffix=".tmp",
        dir=str(target_path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp_path), str(target_path))
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def execute_approved_action(
    db_path: Path,
    doc_id: int,
    *,
    expected_action: str,
    outbox_dir: Path,
    hold_dir: Path,
) -> dict[str, Any]:
    """Execute an approved action ONCE after verifying the approval record in SQLite."""
    conn = connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        doc = conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
        if doc is None:
            raise ExecutionRefusedError(f"Document #{doc_id} does not exist.")

        approval = conn.execute(
            "SELECT * FROM approvals WHERE document_id = ?", (doc_id,)
        ).fetchone()
        if approval is None:
            raise ExecutionRefusedError(
                f"Execution refused: document #{doc_id} has no approval record."
            )
        if approval["action"] != expected_action:
            raise ExecutionRefusedError(
                f"Execution refused: approved action is {approval['action']!r}, "
                f"cannot execute {expected_action!r}."
            )

        existing_exec = conn.execute(
            "SELECT * FROM executions WHERE document_id = ?", (doc_id,)
        ).fetchone()
        if existing_exec is not None and existing_exec["status"] == "SUCCEEDED":
            raise ExecutionRefusedError(
                f"Execution refused: document #{doc_id} was already executed on {existing_exec['executed_at']}."
            )

        now = utc_now_iso()
        output_path: str | None = None
        result_msg = ""

        try:
            if expected_action == "APPROVE_FOR_PAYMENT":
                if doc["document_type"] == "supplier_letter":
                    raise ExecutionRefusedError("Execution refused: a supplier letter can never be paid.")
                if doc["status"] == "REJECTED":
                    raise ExecutionRefusedError("Execution refused: rejected bills cannot be paid.")
                if doc["status"] not in ("PENDING_APPROVAL", "APPROVED", "APPROVED_FOR_PAYMENT"):
                    raise ExecutionRefusedError(f"Execution refused: status {doc['status']} cannot be paid.")
                if conn.execute(
                    "SELECT 1 FROM findings WHERE document_id = ? AND resolved = 0",
                    (doc_id,),
                ).fetchone():
                    raise ExecutionRefusedError("Execution refused: unresolved findings remain on this document.")
                # Pre-execution safety recheck (defense in depth — enforces hard payment rules even if called directly)
                if not (doc["supplier_name"] or "").strip():
                    raise ExecutionRefusedError("Execution refused: supplier name is missing.")
                if not (doc["total"] or "").strip():
                    raise ExecutionRefusedError("Execution refused: invoice amount is missing.")
                total_dec = parse_decimal(doc["total"])
                if total_dec is not None and total_dec <= Decimal("0"):
                    raise ExecutionRefusedError("Execution refused: zero or negative invoice total cannot be paid.")
                if re.search(r"\bcredit\s+note\b", doc["visible_text"] or "", re.IGNORECASE):
                    raise ExecutionRefusedError("Execution refused: credit notes cannot be paid.")
                if conn.execute(
                    "SELECT 1 FROM findings WHERE document_id = ? AND resolved = 0 AND code = 'credit_note_or_negative'",
                    (doc_id,),
                ).fetchone():
                    raise ExecutionRefusedError("Execution refused: credit note or negative amount cannot be paid.")
                if not (doc["currency"] or "").strip():
                    raise ExecutionRefusedError("Execution refused: currency is missing.")
                if (doc["currency"] or "").strip().upper() != "EUR":
                    raise ExecutionRefusedError("Execution refused: only EUR is supported for payment.")
                raw_ext = doc["verified_extraction_json"]
                ext_iban_raw = ""
                if raw_ext:
                    ext_obj = json.loads(raw_ext)
                    inv_obj = ext_obj.get("invoice") or {}
                    iban_fld = inv_obj.get("iban") or {}
                    if isinstance(iban_fld, dict) and iban_fld.get("value"):
                        ext_iban_raw = str(iban_fld["value"])
                if not ext_iban_raw:
                    raise ExecutionRefusedError("Execution refused: invoice IBAN is missing.")
                iban_ok, iban_msg = validate_iban_stdnum(ext_iban_raw)
                if not iban_ok:
                    raise ExecutionRefusedError(f"Execution refused: invalid IBAN ({iban_msg}).")
                if doc["matched_supplier_id"] is None:
                    raise ExecutionRefusedError("Execution refused: supplier is not verified in trusted directory.")
                sup_row = conn.execute(
                    "SELECT trusted_iban FROM trusted_suppliers WHERE id = ?",
                    (doc["matched_supplier_id"],),
                ).fetchone()
                trusted_now = normalize_iban(sup_row["trusted_iban"]) if sup_row else ""
                if not trusted_now or normalize_iban(ext_iban_raw) != trusted_now:
                    raise ExecutionRefusedError(
                        "Execution refused: invoice IBAN does not match the current trusted supplier IBAN."
                    )
                prev_paid_id = find_executed_payment_duplicate(
                    conn,
                    sha256=doc["sha256"],
                    norm_sup=doc["normalized_supplier"],
                    norm_num=doc["normalized_invoice_number"],
                    exclude_doc_id=doc_id,
                )
                if prev_paid_id is not None:
                    raise ExecutionRefusedError(
                        f"Execution refused: this invoice was already executed for payment (document #{prev_paid_id})."
                    )

                out_file = outbox_dir / f"payment_doc_{doc_id}.json"
                payload = {
                    "type": "MOCK_PAYMENT_INSTRUCTION",
                    "document_id": doc_id,
                    "filename": doc["filename"],
                    "supplier_name": doc["supplier_name"],
                    "invoice_number": doc["invoice_number"],
                    "currency": doc["currency"],
                    "total": doc["total"],
                    "iban_masked": doc["extracted_iban_masked"],
                    "approved_by": approval["approver_name"],
                    "approved_at": approval["created_at"],
                    "executed_at": now,
                    "note": "Mock local payment instruction only. No real transfer occurred.",
                }
                _atomic_write_text(out_file, json.dumps(payload, indent=2) + "\n")
                if not out_file.exists() or out_file.stat().st_size == 0:
                    raise OSError("Payment instruction file verification failed after write.")
                output_path = str(out_file)
                result_msg = f"Wrote mock payment instruction to {out_file.name}"

            elif expected_action == "ASK_SUPPLIER":
                recipient_email = None
                if doc["matched_supplier_id"] is not None:
                    sup = conn.execute(
                        "SELECT email, name FROM trusted_suppliers WHERE id = ?",
                        (doc["matched_supplier_id"],),
                    ).fetchone()
                    if sup is not None:
                        recipient_email = sup["email"]
                if not recipient_email:
                    recipient_email = "UNKNOWN_SUPPLIER_MANUAL_LOOKUP_REQUIRED"

                out_file = outbox_dir / f"draft_supplier_doc_{doc_id}.txt"
                findings = conn.execute(
                    "SELECT code, message FROM findings WHERE document_id = ? ORDER BY id",
                    (doc_id,),
                ).fetchall()
                lines = [
                    f"To: {recipient_email} (from trusted supplier directory ONLY)",
                    f"Subject: Clarification needed for document #{doc_id} ({doc['invoice_number'] or doc['filename']})",
                    "",
                    "Hello,",
                    "",
                    "Please review the following items found during our document intake checks:",
                ]
                for f in findings:
                    lines.append(f"- [{f['code']}] {f['message']}")
                if approval["override_reason"]:
                    lines.append(f"- [reviewer_note] {approval['override_reason']}")
                lines.extend(["", "Note: Mock local draft only. Nothing was sent.", f"Prepared at: {now}"])
                _atomic_write_text(out_file, "\n".join(lines) + "\n")
                output_path = str(out_file)
                result_msg = f"Wrote draft supplier message (to trusted contact) to {out_file.name}"

            elif expected_action == "FLAG_AS_SUSPICIOUS":
                hold_dir.mkdir(parents=True, exist_ok=True)
                hold_file = hold_dir / "hold_list.jsonl"
                entry = {
                    "document_id": doc_id,
                    "filename": doc["filename"],
                    "supplier_name": doc["supplier_name"],
                    "reason": approval["override_reason"] or doc["proposal_reason"],
                    "flagged_by": approval["approver_name"],
                    "flagged_at": now,
                }
                existing_hold = hold_file.read_text(encoding="utf-8") if hold_file.exists() else ""
                _atomic_write_text(hold_file, existing_hold + json.dumps(entry) + "\n")
                output_path = str(hold_file)
                result_msg = f"Added document #{doc_id} to hold list ({hold_file.name})"

            elif expected_action == "REJECT":
                result_msg = f"Recorded rejection for document #{doc_id}."

            else:
                raise ExecutionRefusedError(f"Unsupported action: {expected_action!r}")

        except ExecutionRefusedError:
            raise
        except Exception as exc:
            err_msg = f"{type(exc).__name__}: {exc}"
            if existing_exec is not None:
                conn.execute(
                    """
                    UPDATE executions
                    SET status = 'FAILED', result = ?, error_message = ?, output_path = NULL, executed_at = ?
                    WHERE document_id = ?
                    """,
                    (f"Execution failed: {err_msg}", err_msg, now, doc_id),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO executions (document_id, approval_id, action, status, result, error_message, output_path, executed_at)
                    VALUES (?, ?, ?, 'FAILED', ?, ?, NULL, ?)
                    """,
                    (doc_id, approval["id"], expected_action, f"Execution failed: {err_msg}", err_msg, now),
                )
            append_audit(
                conn,
                document_id=doc_id,
                event_type="EXECUTION_FAILED",
                proposal=doc["proposed_action"],
                reason=doc["proposal_reason"],
                confidence=doc["confidence"],
                approver_name=approval["approver_name"],
                decision=expected_action,
                override_reason=approval["override_reason"],
                old_status=doc["status"],
                new_status=doc["status"],
                execution_result=f"FAILED: {err_msg}",
            )
            conn.execute("COMMIT")
            raise ExecutionFailedError(
                f"Execution failed for document #{doc_id} ({err_msg}). Decision kept; use retry-exec {doc_id} after fixing."
            ) from exc

        if existing_exec is not None:
            conn.execute(
                """
                UPDATE executions
                SET status = 'SUCCEEDED', result = ?, error_message = NULL, output_path = ?, executed_at = ?
                WHERE document_id = ?
                """,
                (result_msg, output_path, now, doc_id),
            )
        else:
            conn.execute(
                """
                INSERT INTO executions (document_id, approval_id, action, status, result, error_message, output_path, executed_at)
                VALUES (?, ?, ?, 'SUCCEEDED', ?, NULL, ?, ?)
                """,
                (doc_id, approval["id"], expected_action, result_msg, output_path, now),
            )
        conn.execute("UPDATE documents SET executed_at = ? WHERE id = ?", (now, doc_id))

        append_audit(
            conn,
            document_id=doc_id,
            event_type="EXECUTED",
            proposal=doc["proposed_action"],
            reason=doc["proposal_reason"],
            confidence=doc["confidence"],
            approver_name=approval["approver_name"],
            decision=expected_action,
            override_reason=approval["override_reason"],
            old_status=doc["status"],
            new_status=doc["status"],
            execution_result=result_msg,
            details={"output_path": output_path},
        )
        conn.execute("COMMIT")
        return {
            "document_id": doc_id,
            "action": expected_action,
            "status": "SUCCEEDED",
            "result": result_msg,
            "output_path": output_path,
            "executed_at": now,
        }
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def retry_execution(
    db_path: Path,
    doc_id: int,
    *,
    outbox_dir: Path,
    hold_dir: Path,
) -> dict[str, Any]:
    """Retry execution for an existing approval whose execution previously FAILED."""
    conn = connect(db_path)
    try:
        approval = conn.execute(
            "SELECT action FROM approvals WHERE document_id = ?", (doc_id,)
        ).fetchone()
    finally:
        conn.close()
    if approval is None:
        raise ExecutionRefusedError(f"Execution refused: document #{doc_id} has no approval record.")
    return execute_approved_action(
        db_path,
        doc_id,
        expected_action=approval["action"],
        outbox_dir=outbox_dir,
        hold_dir=hold_dir,
    )
