"""Step 8: Mock execution layer.

Safety invariant:
- Nothing ever leaves the local machine.
- execute_approved_action() REFUSES to run unless a matching approval record
  exists in SQLite and the action has not already been executed.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.db import append_audit, connect, utc_now_iso


class ExecutionRefusedError(Exception):
    """Raised when execution is attempted without a valid approval or twice."""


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
        if existing_exec is not None:
            raise ExecutionRefusedError(
                f"Execution refused: document #{doc_id} was already executed on {existing_exec['executed_at']}."
            )

        now = utc_now_iso()
        output_path: str | None = None
        result_msg = ""

        if expected_action == "APPROVE_FOR_PAYMENT":
            if doc["document_type"] == "supplier_letter":
                raise ExecutionRefusedError("Execution refused: a supplier letter can never be paid.")
            outbox_dir.mkdir(parents=True, exist_ok=True)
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
            out_file.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            output_path = str(out_file)
            result_msg = f"Wrote mock payment instruction to {out_file.name}"

        elif expected_action == "ASK_SUPPLIER":
            # Address ONLY to the known trusted supplier contact — never from the document!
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

            outbox_dir.mkdir(parents=True, exist_ok=True)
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
            out_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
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
            with hold_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")
            output_path = str(hold_file)
            result_msg = f"Added document #{doc_id} to hold list ({hold_file.name})"

        elif expected_action == "REJECT":
            result_msg = f"Recorded rejection for document #{doc_id}."

        else:
            raise ExecutionRefusedError(f"Unsupported action: {expected_action!r}")

        conn.execute(
            """
            INSERT INTO executions (document_id, approval_id, action, result, output_path, executed_at)
            VALUES (?, ?, ?, ?, ?, ?)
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
