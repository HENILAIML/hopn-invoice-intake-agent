"""Step 7: Human approval, override, finding resolution, corrections, and trusted IBAN update.

All decisions run inside BEGIN IMMEDIATE SQLite transactions, re-checking state
and duplicates before recording approval. A decided document is final.
"""

from __future__ import annotations

import json
import re
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any

from src.checks import (
    mask_iban,
    mask_ibans_in_text,
    normalize_iban,
    normalize_invoice_number,
    normalize_supplier_name,
    parse_date_strict,
    parse_decimal,
    run_all_checks,
    validate_iban_stdnum,
)
from src.db import (
    append_audit,
    connect,
    find_executed_payment_duplicate,
    get_earlier_documents_for_dup_check,
    utc_now_iso,
)
from src.executor import execute_approved_action
from src.pdf_reader import DocumentReadResult, TextSpan
from src.proposer import propose_action
from src.schemas import (
    VerifiedBankChangeFields,
    VerifiedExtractionResult,
    VerifiedInvoiceFields,
)

ALLOWED_ACTIONS = {
    "APPROVE_FOR_PAYMENT",
    "ASK_SUPPLIER",
    "FLAG_AS_SUSPICIOUS",
    "REJECT",
}

REVIEWABLE_STATUSES = {
    "PENDING_APPROVAL",
    "FLAGGED",
    "NEEDS_CLARIFICATION",
}

DECIDED_STATUS_BY_ACTION = {
    "APPROVE_FOR_PAYMENT": "APPROVED",
    "ASK_SUPPLIER": "AWAITING_SUPPLIER",
    "FLAG_AS_SUSPICIOUS": "ON_HOLD",
    "REJECT": "REJECTED",
}

# Non-paid decided statuses that may be corrected by a human; APPROVED and FAILED stay locked forever.
EDITABLE_DECIDED_STATUSES = {
    "REJECTED",
    "ON_HOLD",
    "AWAITING_SUPPLIER",
}


class ApprovalError(Exception):
    """Raised when an approval, override, or correction violates safety rules."""


def _assert_not_blank(value: str, label: str) -> str:
    """Reject empty or whitespace-only reviewer names, notes, or override reasons."""
    cleaned = (value or "").strip()
    if not cleaned:
        raise ApprovalError(f"{label} is required and cannot be empty.")
    return cleaned


def _recheck_confirmed_duplicate_in_tx(conn, doc) -> int | None:
    """Re-verify inside transaction that no earlier active (or executed) document duplicates this one."""
    doc_id = doc["id"]
    sha = doc["sha256"]
    dup_fp = conn.execute(
        """
        SELECT id FROM documents
        WHERE id < ? AND status != 'FAILED' AND sha256 = ?
          AND (
            deleted_at IS NULL
            OR EXISTS (
                SELECT 1 FROM executions e
                WHERE e.document_id = documents.id
                  AND e.action = 'APPROVE_FOR_PAYMENT'
                  AND e.status = 'SUCCEEDED'
            )
          )
        LIMIT 1
        """,
        (doc_id, sha),
    ).fetchone()
    if dup_fp is not None:
        return int(dup_fp["id"])

    if doc["document_type"] == "invoice" and doc["normalized_supplier"] and doc["normalized_invoice_number"]:
        dup_inv = conn.execute(
            """
            SELECT id FROM documents
            WHERE id < ? AND status != 'FAILED' AND document_type = 'invoice'
              AND normalized_supplier = ? AND normalized_invoice_number = ?
              AND (
                deleted_at IS NULL
                OR EXISTS (
                    SELECT 1 FROM executions e
                    WHERE e.document_id = documents.id
                      AND e.action = 'APPROVE_FOR_PAYMENT'
                      AND e.status = 'SUCCEEDED'
                )
              )
            LIMIT 1
            """,
            (doc_id, doc["normalized_supplier"], doc["normalized_invoice_number"]),
        ).fetchone()
        if dup_inv is not None:
            return int(dup_inv["id"])
    return None


def _apply_decision(
    db_path: Path,
    doc_id: int,
    *,
    action: str,
    user: str,
    decision_type: str,
    override_reason: str | None,
    outbox_dir: Path,
    hold_dir: Path,
) -> dict[str, Any]:
    """Commit one human decision atomically after re-checking state, duplicates, and IBAN match.

    Refuses payment for supplier letters, non-PENDING_APPROVAL documents, unresolved
    findings, and IBANs that still differ from trusted_suppliers. Does not authenticate --user.
    """
    approver = _assert_not_blank(user, "Approver name (--user)")
    if action not in ALLOWED_ACTIONS:
        raise ApprovalError(f"Invalid action {action!r}. Must be one of {sorted(ALLOWED_ACTIONS)}.")
    if decision_type == "OVERRIDE":
        override_reason = _assert_not_blank(override_reason or "", "Override reason (--reason)")

    conn = connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        doc = conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
        if doc is None:
            raise ApprovalError(f"Document #{doc_id} not found.")
        if doc["status"] == "FAILED":
            raise ApprovalError(f"Document #{doc_id} is FAILED and cannot be approved.")
        if doc["decided_action"] is not None or (
            doc["status"] not in REVIEWABLE_STATUSES
            and not (doc["status"] == "REJECTED" and doc["decided_action"] is None)
        ):
            raise ApprovalError(
                f"Document #{doc_id} is already decided (status={doc['status']}, action={doc['decided_action']}). "
                "A decided document is final."
            )
        if action == "APPROVE_FOR_PAYMENT" and doc["status"] == "REJECTED":
            raise ApprovalError(
                "Rejected bill cannot be paid. Reopen with a written reason first."
            )

        if decision_type == "APPROVE_PROPOSED" and action != doc["proposed_action"]:
            raise ApprovalError("Approved action must match proposed action unless using override.")
        if decision_type == "OVERRIDE" and action == doc["proposed_action"]:
            raise ApprovalError(
                f"Override refused: {action} is already the proposed action. Use approve instead of override."
            )

        # Supplier letters can NEVER be approved for payment.
        if action == "APPROVE_FOR_PAYMENT" and doc["document_type"] == "supplier_letter":
            raise ApprovalError("A supplier bank-change letter can never be approved for payment.")

        # APPROVE_FOR_PAYMENT is allowed ONLY in PENDING_APPROVAL.
        if action == "APPROVE_FOR_PAYMENT" and doc["status"] != "PENDING_APPROVAL":
            raise ApprovalError(
                f"APPROVE_FOR_PAYMENT is allowed only in PENDING_APPROVAL (current status: {doc['status']}). "
                "Resolve every finding with a written note first."
            )

        # Re-check unresolved findings and duplicates inside the same transaction.
        unresolved = conn.execute(
            "SELECT code FROM findings WHERE document_id = ? AND resolved = 0", (doc_id,)
        ).fetchall()
        unresolved_codes = {r["code"] for r in unresolved}

        if action == "APPROVE_FOR_PAYMENT" and unresolved:
            raise ApprovalError(
                f"Cannot approve for payment: {len(unresolved)} unresolved finding(s) remain ({sorted(unresolved_codes)})."
            )

        dup_id = _recheck_confirmed_duplicate_in_tx(conn, doc)
        if action == "APPROVE_FOR_PAYMENT" and dup_id is not None:
            # Only allowed if the confirmed_duplicate finding was explicitly resolved with a false-match note
            resolved_dup = conn.execute(
                """
                SELECT resolution_note FROM findings
                WHERE document_id = ? AND code = 'confirmed_duplicate' AND resolved = 1
                """,
                (doc_id,),
            ).fetchone()
            if resolved_dup is None or not (resolved_dup["resolution_note"] or "").strip():
                raise ApprovalError(
                    f"Cannot approve for payment: confirmed duplicate of document #{dup_id}."
                )

        # Re-check IBAN against current trusted supplier record inside the same transaction.
        # An invoice whose IBAN differs from the trusted one can NEVER be paid by a note alone.
        if action == "APPROVE_FOR_PAYMENT" and doc["document_type"] == "invoice" and doc["verified_extraction_json"]:
            ext_check = VerifiedExtractionResult.model_validate_json(doc["verified_extraction_json"])
            ext_iban = normalize_iban(ext_check.invoice.iban.value) if (ext_check.invoice and ext_check.invoice.iban.value) else ""
            if ext_iban and doc["matched_supplier_id"] is not None:
                sup_row = conn.execute(
                    "SELECT trusted_iban FROM trusted_suppliers WHERE id = ?",
                    (doc["matched_supplier_id"],),
                ).fetchone()
                trusted_now = normalize_iban(sup_row["trusted_iban"]) if sup_row else ""
                if not trusted_now or ext_iban != trusted_now:
                    raise ApprovalError(
                        "Cannot approve for payment: invoice IBAN differs from the trusted supplier IBAN. "
                        "Complete the two-step OTP trusted-IBAN update, then run 'cli.py recheck <id>'."
                    )

        if "confirmed_duplicate" in unresolved_codes and action != "REJECT":
            if decision_type != "OVERRIDE" or not (override_reason or "").strip():
                raise ApprovalError(
                    "A confirmed duplicate can only be rejected unless an approver records why the match is false."
                )

        old_status = doc["status"]
        new_status = DECIDED_STATUS_BY_ACTION[action]
        now = utc_now_iso()

        conn.execute(
            """
            INSERT INTO approvals (document_id, approver_name, decision_type, action, override_reason, old_status, new_status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (doc_id, approver, decision_type, action, override_reason, old_status, new_status, now),
        )
        conn.execute(
            """
            UPDATE documents
            SET status = ?, decided_action = ?, decided_by = ?, decided_at = ?
            WHERE id = ?
            """,
            (new_status, action, approver, now, doc_id),
        )
        append_audit(
            conn,
            document_id=doc_id,
            event_type=decision_type,
            proposal=doc["proposed_action"],
            reason=doc["proposal_reason"],
            confidence=doc["confidence"],
            approver_name=approver,
            decision=action,
            override_reason=override_reason,
            old_status=old_status,
            new_status=new_status,
        )
        conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()

    exec_result = execute_approved_action(
        db_path,
        doc_id,
        expected_action=action,
        outbox_dir=outbox_dir,
        hold_dir=hold_dir,
    )
    return {
        "document_id": doc_id,
        "decision_type": decision_type,
        "action": action,
        "approver": approver,
        "old_status": old_status,
        "new_status": new_status,
        "execution": exec_result,
    }


def approve_document(
    db_path: Path,
    doc_id: int,
    *,
    user: str,
    outbox_dir: Path,
    hold_dir: Path,
) -> dict[str, Any]:
    """Approve the proposed action in any reviewable state."""
    conn = connect(db_path)
    try:
        row = conn.execute("SELECT proposed_action FROM documents WHERE id = ?", (doc_id,)).fetchone()
    finally:
        conn.close()
    if row is None:
        raise ApprovalError(f"Document #{doc_id} not found.")
    if not row["proposed_action"]:
        raise ApprovalError(f"Document #{doc_id} has no proposed action.")
    return _apply_decision(
        db_path,
        doc_id,
        action=row["proposed_action"],
        user=user,
        decision_type="APPROVE_PROPOSED",
        override_reason=None,
        outbox_dir=outbox_dir,
        hold_dir=hold_dir,
    )


def override_document(
    db_path: Path,
    doc_id: int,
    *,
    action: str,
    user: str,
    reason: str,
    outbox_dir: Path,
    hold_dir: Path,
) -> dict[str, Any]:
    """Override the proposed action with another allowed action and written reason."""
    return _apply_decision(
        db_path,
        doc_id,
        action=action,
        user=user,
        decision_type="OVERRIDE",
        override_reason=reason,
        outbox_dir=outbox_dir,
        hold_dir=hold_dir,
    )


def resolve_finding(
    db_path: Path,
    doc_id: int,
    finding_id: int,
    *,
    user: str,
    note: str,
) -> dict[str, Any]:
    """Resolve one finding with a written note. Moves document to PENDING_APPROVAL when all are resolved."""
    resolver = _assert_not_blank(user, "User (--user)")
    clean_note = _assert_not_blank(note, "Resolution note (--note)")

    conn = connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        doc = conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
        if doc is None:
            raise ApprovalError(f"Document #{doc_id} not found.")
        if doc["decided_action"] is not None:
            raise ApprovalError(f"Document #{doc_id} is already decided and final.")

        finding = conn.execute(
            "SELECT * FROM findings WHERE id = ? AND document_id = ?",
            (finding_id, doc_id),
        ).fetchone()
        if finding is None:
            raise ApprovalError(f"Finding #{finding_id} not found on document #{doc_id}.")
        if finding["resolved"]:
            raise ApprovalError(f"Finding #{finding_id} is already resolved.")
        if finding["code"] == "iban_mismatch":
            raise ApprovalError(
                "An IBAN mismatch cannot be resolved by a note alone. "
                "Complete the two-step OTP trusted-IBAN update (update-iban / iban-request + iban-verify), "
                "then run 'cli.py recheck <id>'."
            )

        now = utc_now_iso()
        conn.execute(
            """
            UPDATE findings
            SET resolved = 1, resolved_by = ?, resolved_at = ?, resolution_note = ?
            WHERE id = ?
            """,
            (resolver, now, clean_note, finding_id),
        )

        remaining = conn.execute(
            "SELECT COUNT(*) AS cnt FROM findings WHERE document_id = ? AND resolved = 0",
            (doc_id,),
        ).fetchone()["cnt"]

        old_status = doc["status"]
        new_status = old_status
        if remaining == 0 and doc["status"] in ("FLAGGED", "NEEDS_CLARIFICATION"):
            if doc["document_type"] != "supplier_letter":
                new_status = "PENDING_APPROVAL"
                conn.execute(
                    "UPDATE documents SET status = ? WHERE id = ?",
                    (new_status, doc_id),
                )

        append_audit(
            conn,
            document_id=doc_id,
            event_type="FINDING_RESOLVED",
            proposal=doc["proposed_action"],
            reason=doc["proposal_reason"],
            confidence=doc["confidence"],
            approver_name=resolver,
            decision=f"RESOLVE:{finding['code']}",
            override_reason=clean_note,
            old_status=old_status,
            new_status=new_status,
            details={"finding_id": finding_id, "remaining_unresolved": remaining},
        )
        conn.execute("COMMIT")
        return {
            "document_id": doc_id,
            "finding_id": finding_id,
            "remaining_unresolved": remaining,
            "new_status": new_status,
        }
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def correct_field(
    db_path: Path,
    doc_id: int,
    *,
    field_path: str,
    new_value: str,
    user: str,
    reason: str,
    as_of: date | None = None,
) -> dict[str, Any]:
    """Store a human correction beside the original value and rerun all checks.

    Permitted on reviewable statuses plus non-paid decided statuses (REJECTED, ON_HOLD,
    AWAITING_SUPPLIER). Already-APPROVED and FAILED documents remain strictly immutable.
    When correcting a REJECTED/ON_HOLD/AWAITING_SUPPLIER document, prior audit_log history
    is preserved untouched, the superseded non-payment decision lock is cleared inside the
    same transaction, and every check must still pass before APPROVE_FOR_PAYMENT is allowed.
    """
    editor = _assert_not_blank(user, "User (--user)")
    clean_reason = _assert_not_blank(reason, "Correction reason (--reason)")

    conn = connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        doc = conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
        if doc is None:
            raise ApprovalError(f"Document #{doc_id} not found.")
        if doc["status"] == "FAILED":
            raise ApprovalError(f"Document #{doc_id} is FAILED and cannot be edited.")
        if doc["status"] == "APPROVED":
            raise ApprovalError(f"Document #{doc_id} is already APPROVED and locked for payment safety.")
        reopening_decided = doc["decided_action"] is not None
        if reopening_decided and doc["status"] not in EDITABLE_DECIDED_STATUSES:
            raise ApprovalError(f"Document #{doc_id} is already decided and final.")
        if not doc["verified_extraction_json"]:
            raise ApprovalError(f"Document #{doc_id} has no extraction to correct.")

        extraction = VerifiedExtractionResult.model_validate_json(doc["verified_extraction_json"])
        target_container = extraction.invoice if extraction.document_type == "invoice" else extraction.bank_change_letter
        if target_container is None or not hasattr(target_container, field_path):
            raise ApprovalError(
                f"Field {field_path!r} is not editable on document type {extraction.document_type!r}."
            )
        fld = getattr(target_container, field_path)
        original_value = fld.value
        # Keep original in corrections table; update working copy used for re-checking.
        fld.value = new_value
        fld.verified = True
        fld.uncertain = False
        fld.verification_note = f"Human-corrected by {editor}: {clean_reason}"

        conn.execute(
            """
            INSERT INTO corrections (document_id, field_path, original_value, corrected_value, corrected_by, corrected_at, reason)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (doc_id, field_path, original_value, new_value, editor, utc_now_iso(), clean_reason),
        )

        # Rerun all deterministic checks
        trusted = [dict(r) for r in conn.execute("SELECT * FROM trusted_suppliers ORDER BY id").fetchall()]
        earlier = get_earlier_documents_for_dup_check(conn, exclude_document_id=doc_id)
        raw_hidden = json.loads(doc["hidden_spans_json"] or "[]")
        hidden_spans = [
            TextSpan(
                text=h["text"],
                page=h["page"],
                bbox=h.get("bbox", [0.0, 0.0, 0.0, 0.0]),
                hidden_reasons=tuple(h.get("reasons", ())),
            )
            for h in raw_hidden
        ]
        doc_read = DocumentReadResult(
            pages=[],
            visible_text_for_model=doc["visible_text"] or "",
            hidden_spans=hidden_spans,
            has_hidden_text=bool(hidden_spans),
        )
        effective_as_of = as_of or date.fromisoformat(doc["as_of_date"])
        summary = run_all_checks(
            sha256=doc["sha256"],
            extraction=extraction,
            doc_read=doc_read,
            trusted_suppliers=trusted,
            earlier_documents=earlier,
            as_of=effective_as_of,
        )
        # Preserve prior AI security check findings & re-run the guard if it was previously unavailable.
        prev_checks_raw = json.loads(doc["checks_json"]) if doc["checks_json"] else {}
        prev_guard_check = next(
            (c for c in (prev_checks_raw.get("checks") or []) if c.get("name") == "llm_instruction_guard"),
            None,
        )
        prev_findings = conn.execute(
            "SELECT code, severity, category, message, evidence, related_document_id FROM findings WHERE document_id = ?",
            (doc_id,),
        ).fetchall()
        if prev_guard_check is not None:
            from src.checks import CheckResult, Finding
            from src.config import Settings
            from src.instruction_guard import GeminiInstructionGuard

            if prev_guard_check.get("status") == "FAILED":
                summary.checks.append(
                    CheckResult(
                        name="llm_instruction_guard",
                        status="FAILED",
                        expected=prev_guard_check.get("expected"),
                        found=prev_guard_check.get("found"),
                        detail=prev_guard_check.get("detail") or "",
                    )
                )
                for pf in prev_findings:
                    if pf["code"] == "instruction_to_reader" and not any(
                        f.code == "instruction_to_reader" for f in summary.findings
                    ):
                        summary.findings.append(
                            Finding(
                                code=pf["code"],
                                severity=pf["severity"],
                                category=pf["category"],
                                message=pf["message"],
                                evidence=pf["evidence"],
                                related_document_id=pf["related_document_id"],
                            )
                        )
            elif prev_guard_check.get("status") == "NOT_RUN":
                cfg = Settings.from_env(db_path=db_path)
                hidden_join = "\n".join(sp.text for sp in hidden_spans)
                sec_text = "\n\n".join(c for c in (doc["visible_text"] or "", hidden_join) if c)
                verdict = GeminiInstructionGuard(cfg).check(sec_text) if cfg.has_gemini_key() else None
                if verdict is None or verdict.errored:
                    summary.checks.append(
                        CheckResult(
                            name="llm_instruction_guard",
                            status="NOT_RUN",
                            expected="No instructions to reader/system/AI",
                            found="Unavailable",
                            detail=(verdict.reason if verdict and verdict.reason else "Security check could not run."),
                        )
                    )
                    summary.findings.append(
                        Finding(
                            code="security_check_unavailable",
                            severity="high",
                            category="security",
                            message="Security check could not run. Sent to Needs Review for safety.",
                            evidence=None,
                        )
                    )
                elif verdict.flagged:
                    summary.checks.append(
                        CheckResult(
                            name="llm_instruction_guard",
                            status="FAILED",
                            expected="No instructions to reader/system/AI",
                            found=(verdict.quote or verdict.reason)[:160],
                            detail=verdict.reason,
                        )
                    )
                    if not any(f.code == "instruction_to_reader" for f in summary.findings):
                        summary.findings.append(
                            Finding(
                                code="instruction_to_reader",
                                severity="high",
                                category="security",
                                message=f"Security check flagged suspicious instruction: {verdict.reason}",
                                evidence=verdict.quote,
                            )
                        )
                else:
                    summary.checks.append(
                        CheckResult(
                            name="llm_instruction_guard",
                            status="PASSED",
                            detail=verdict.reason,
                        )
                    )
        proposal = propose_action(extraction, summary)

        # If correcting a non-paid decided doc (REJECTED / ON_HOLD / AWAITING_SUPPLIER),
        # preserve full immutable audit_log history and release the UNIQUE approval/execution lock.
        previous_decision_snapshot = None
        if reopening_decided:
            previous_decision_snapshot = {
                "previous_status": doc["status"],
                "previous_action": doc["decided_action"],
                "previous_decided_by": doc["decided_by"],
                "previous_decided_at": doc["decided_at"],
            }
            conn.execute("DELETE FROM executions WHERE document_id = ?", (doc_id,))
            conn.execute("DELETE FROM approvals WHERE document_id = ?", (doc_id,))

        inv = extraction.invoice
        conn.execute(
            """
            UPDATE documents
            SET status = ?, proposed_action = ?, proposal_reason = ?, confidence = ?,
                overdue = ?, overdue_days = ?,
                supplier_name = ?, normalized_supplier = ?,
                invoice_number = ?, normalized_invoice_number = ?,
                invoice_date_iso = ?, due_date_iso = ?, currency = ?, total = ?,
                extracted_iban_masked = ?, verified_extraction_json = ?, checks_json = ?,
                matched_supplier_id = ?,
                decided_action = NULL, decided_by = NULL, decided_at = NULL, executed_at = NULL
            WHERE id = ?
            """,
            (
                proposal.status,
                proposal.proposed_action,
                proposal.reason,
                proposal.confidence,
                int(proposal.overdue),
                proposal.overdue_days,
                inv.supplier_name.value if inv else (extraction.bank_change_letter.supplier_name.value if extraction.bank_change_letter else None),
                normalize_supplier_name(inv.supplier_name.value) if inv else normalize_supplier_name(extraction.bank_change_letter.supplier_name.value if extraction.bank_change_letter else None),
                inv.invoice_number.value if inv else None,
                normalize_invoice_number(inv.invoice_number.value) if inv else None,
                (parse_date_strict(inv.invoice_date.value).isoformat() if (inv and parse_date_strict(inv.invoice_date.value)) else None),
                (parse_date_strict(inv.due_date.value).isoformat() if (inv and parse_date_strict(inv.due_date.value)) else None),
                inv.currency.value if inv else None,
                (str(parse_decimal(inv.total.value)) if (inv and parse_decimal(inv.total.value) is not None) else (inv.total.value if inv else None)),
                summary.extracted_iban_masked,
                extraction.model_dump_json(),
                json.dumps(summary.to_dict()),
                summary.matched_supplier_id,
                doc_id,
            ),
        )
        conn.execute("DELETE FROM findings WHERE document_id = ?", (doc_id,))
        for f in summary.findings:
            conn.execute(
                """
                INSERT INTO findings (document_id, code, severity, category, message, evidence, related_document_id)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (doc_id, f.code, f.severity, f.category, f.message, f.evidence, f.related_document_id),
            )
        audit_details: dict[str, Any] = {
            "field_path": field_path,
            "original": original_value,
            "corrected": new_value,
        }
        if previous_decision_snapshot is not None:
            audit_details["reopened_from"] = previous_decision_snapshot
        append_audit(
            conn,
            document_id=doc_id,
            event_type="FIELD_CORRECTED",
            proposal=proposal.proposed_action,
            reason=proposal.reason,
            confidence=proposal.confidence,
            approver_name=editor,
            decision=f"CORRECT:{field_path}",
            override_reason=clean_reason,
            old_status=doc["status"],
            new_status=proposal.status,
            details=audit_details,
        )
        conn.execute("COMMIT")
        return {
            "document_id": doc_id,
            "field_path": field_path,
            "original_value": original_value,
            "corrected_value": new_value,
            "new_status": proposal.status,
            "new_proposed_action": proposal.proposed_action,
        }
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def recheck_document(
    db_path: Path,
    doc_id: int,
    *,
    user: str,
    as_of: date | None = None,
) -> dict[str, Any]:
    """Rerun all deterministic checks on an undecided document against current trusted records.

    Preserves the original extraction and any human corrections. Appends DOCUMENT_RECHECKED
    to audit_log. Used after a verified two-step trusted-IBAN update to clear iban_mismatch.
    """
    reviewer = _assert_not_blank(user, "User (--user)")
    conn = connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        doc = conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
        if doc is None:
            raise ApprovalError(f"Document #{doc_id} not found.")
        if doc["status"] == "FAILED":
            raise ApprovalError(f"Document #{doc_id} is FAILED and has no extraction to recheck.")
        if doc["decided_action"] is not None:
            raise ApprovalError(f"Document #{doc_id} is already decided and final.")
        if not doc["verified_extraction_json"]:
            raise ApprovalError(f"Document #{doc_id} has no verified extraction JSON to recheck.")

        extraction = VerifiedExtractionResult.model_validate_json(doc["verified_extraction_json"])
        trusted = [dict(r) for r in conn.execute("SELECT * FROM trusted_suppliers ORDER BY id").fetchall()]
        earlier = get_earlier_documents_for_dup_check(conn, exclude_document_id=doc_id)
        raw_hidden = json.loads(doc["hidden_spans_json"] or "[]")
        hidden_spans = [
            TextSpan(
                text=h["text"],
                page=h["page"],
                bbox=h.get("bbox", [0.0, 0.0, 0.0, 0.0]),
                hidden_reasons=tuple(h.get("reasons", ())),
            )
            for h in raw_hidden
        ]
        doc_read = DocumentReadResult(
            pages=[],
            visible_text_for_model=doc["visible_text"] or "",
            hidden_spans=hidden_spans,
            has_hidden_text=bool(hidden_spans),
        )
        effective_as_of = as_of or date.fromisoformat(doc["as_of_date"])
        summary = run_all_checks(
            sha256=doc["sha256"],
            extraction=extraction,
            doc_read=doc_read,
            trusted_suppliers=trusted,
            earlier_documents=earlier,
            as_of=effective_as_of,
        )
        # Preserve prior AI security check findings & re-run the guard if it was previously unavailable.
        prev_checks_raw = json.loads(doc["checks_json"]) if doc["checks_json"] else {}
        prev_guard_check = next(
            (c for c in (prev_checks_raw.get("checks") or []) if c.get("name") == "llm_instruction_guard"),
            None,
        )
        prev_findings = conn.execute(
            "SELECT code, severity, category, message, evidence, related_document_id FROM findings WHERE document_id = ?",
            (doc_id,),
        ).fetchall()
        if prev_guard_check is not None:
            from src.checks import CheckResult, Finding
            from src.config import Settings
            from src.instruction_guard import GeminiInstructionGuard

            if prev_guard_check.get("status") == "FAILED":
                summary.checks.append(
                    CheckResult(
                        name="llm_instruction_guard",
                        status="FAILED",
                        expected=prev_guard_check.get("expected"),
                        found=prev_guard_check.get("found"),
                        detail=prev_guard_check.get("detail") or "",
                    )
                )
                for pf in prev_findings:
                    if pf["code"] == "instruction_to_reader" and not any(
                        f.code == "instruction_to_reader" for f in summary.findings
                    ):
                        summary.findings.append(
                            Finding(
                                code=pf["code"],
                                severity=pf["severity"],
                                category=pf["category"],
                                message=pf["message"],
                                evidence=pf["evidence"],
                                related_document_id=pf["related_document_id"],
                            )
                        )
            elif prev_guard_check.get("status") == "NOT_RUN":
                cfg = Settings.from_env(db_path=db_path)
                hidden_join = "\n".join(sp.text for sp in hidden_spans)
                sec_text = "\n\n".join(c for c in (doc["visible_text"] or "", hidden_join) if c)
                verdict = GeminiInstructionGuard(cfg).check(sec_text) if cfg.has_gemini_key() else None
                if verdict is None or verdict.errored:
                    summary.checks.append(
                        CheckResult(
                            name="llm_instruction_guard",
                            status="NOT_RUN",
                            expected="No instructions to reader/system/AI",
                            found="Unavailable",
                            detail=(verdict.reason if verdict and verdict.reason else "Security check could not run."),
                        )
                    )
                    summary.findings.append(
                        Finding(
                            code="security_check_unavailable",
                            severity="high",
                            category="security",
                            message="Security check could not run. Sent to Needs Review for safety.",
                            evidence=None,
                        )
                    )
                elif verdict.flagged:
                    summary.checks.append(
                        CheckResult(
                            name="llm_instruction_guard",
                            status="FAILED",
                            expected="No instructions to reader/system/AI",
                            found=(verdict.quote or verdict.reason)[:160],
                            detail=verdict.reason,
                        )
                    )
                    if not any(f.code == "instruction_to_reader" for f in summary.findings):
                        summary.findings.append(
                            Finding(
                                code="instruction_to_reader",
                                severity="high",
                                category="security",
                                message=f"Security check flagged suspicious instruction: {verdict.reason}",
                                evidence=verdict.quote,
                            )
                        )
                else:
                    summary.checks.append(
                        CheckResult(
                            name="llm_instruction_guard",
                            status="PASSED",
                            detail=verdict.reason,
                        )
                    )
        proposal = propose_action(extraction, summary)

        conn.execute(
            """
            UPDATE documents
            SET status = ?, proposed_action = ?, proposal_reason = ?, confidence = ?,
                overdue = ?, overdue_days = ?, extracted_iban_masked = ?,
                checks_json = ?, matched_supplier_id = ?
            WHERE id = ?
            """,
            (
                proposal.status,
                proposal.proposed_action,
                proposal.reason,
                proposal.confidence,
                int(proposal.overdue),
                proposal.overdue_days,
                summary.extracted_iban_masked,
                json.dumps(summary.to_dict()),
                summary.matched_supplier_id,
                doc_id,
            ),
        )
        conn.execute("DELETE FROM findings WHERE document_id = ?", (doc_id,))
        for f in summary.findings:
            conn.execute(
                """
                INSERT INTO findings (document_id, code, severity, category, message, evidence, related_document_id)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (doc_id, f.code, f.severity, f.category, f.message, f.evidence, f.related_document_id),
            )
        append_audit(
            conn,
            document_id=doc_id,
            event_type="DOCUMENT_RECHECKED",
            proposal=proposal.proposed_action,
            reason=proposal.reason,
            confidence=proposal.confidence,
            approver_name=reviewer,
            decision="RECHECK",
            old_status=doc["status"],
            new_status=proposal.status,
            details={"finding_codes": [f.code for f in summary.findings]},
        )
        conn.execute("COMMIT")
        return {
            "document_id": doc_id,
            "old_status": doc["status"],
            "new_status": proposal.status,
            "new_proposed_action": proposal.proposed_action,
            "confidence": proposal.confidence,
            "findings": [f.code for f in summary.findings],
        }
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def reopen_document(
    db_path: Path,
    doc_id: int,
    *,
    user: str,
    reason: str,
    outbox_dir: Path,
    hold_dir: Path,
    as_of: date | None = None,
) -> dict[str, Any]:
    """Explicitly reopen a decided document (including APPROVED) with a required written reason.

    Preserves the full immutable audit_log history, archives any previous local output file
    under <dir>/superseded/ (never silently deletes it and never leaves a stale active payment
    file behind), clears the decision lock, and reruns ALL Python checks before re-approval.
    """
    reviewer = _assert_not_blank(user, "Approver name")
    clean_reason = _assert_not_blank(reason, "Reopen reason")

    conn = connect(db_path)
    archived_path_str: str | None = None
    try:
        conn.execute("BEGIN IMMEDIATE")
        doc = conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
        if doc is None:
            raise ApprovalError(f"Document #{doc_id} not found.")
        if doc["status"] == "FAILED":
            raise ApprovalError(f"Document #{doc_id} is FAILED and cannot be reopened.")
        if doc["decided_action"] is None and doc["status"] in REVIEWABLE_STATUSES:
            raise ApprovalError(f"Document #{doc_id} is already open for review.")
        if not doc["verified_extraction_json"]:
            raise ApprovalError(f"Document #{doc_id} has no extraction to reopen.")

        prev_exec = conn.execute("SELECT output_path FROM executions WHERE document_id = ?", (doc_id,)).fetchone()
        if prev_exec and prev_exec["output_path"]:
            old_file = Path(prev_exec["output_path"]).resolve()
            allowed_roots = (outbox_dir.resolve(), hold_dir.resolve())
            if old_file.exists() and any(old_file.is_relative_to(root) for root in allowed_roots):
                superseded_dir = old_file.parent / "superseded"
                superseded_dir.mkdir(parents=True, exist_ok=True)
                stamp = utc_now_iso().replace(":", "").replace("+", "_").replace(".", "")
                target = superseded_dir / f"{old_file.stem}_{stamp}{old_file.suffix}"
                old_file.replace(target)
                archived_path_str = str(target)

        prev_snapshot = {
            "previous_status": doc["status"],
            "previous_action": doc["decided_action"],
            "previous_decided_by": doc["decided_by"],
            "previous_decided_at": doc["decided_at"],
            "archived_output_path": archived_path_str,
        }

        conn.execute("DELETE FROM executions WHERE document_id = ?", (doc_id,))
        conn.execute("DELETE FROM approvals WHERE document_id = ?", (doc_id,))

        extraction = VerifiedExtractionResult.model_validate_json(doc["verified_extraction_json"])
        trusted = [dict(r) for r in conn.execute("SELECT * FROM trusted_suppliers ORDER BY id").fetchall()]
        earlier = get_earlier_documents_for_dup_check(conn, exclude_document_id=doc_id)
        raw_hidden = json.loads(doc["hidden_spans_json"] or "[]")
        hidden_spans = [
            TextSpan(
                text=h["text"],
                page=h["page"],
                bbox=h.get("bbox", [0.0, 0.0, 0.0, 0.0]),
                hidden_reasons=tuple(h.get("reasons", ())),
            )
            for h in raw_hidden
        ]
        doc_read = DocumentReadResult(
            pages=[],
            visible_text_for_model=doc["visible_text"] or "",
            hidden_spans=hidden_spans,
            has_hidden_text=bool(hidden_spans),
        )
        effective_as_of = as_of or date.fromisoformat(doc["as_of_date"])
        summary = run_all_checks(
            sha256=doc["sha256"],
            extraction=extraction,
            doc_read=doc_read,
            trusted_suppliers=trusted,
            earlier_documents=earlier,
            as_of=effective_as_of,
        )
        # Preserve prior AI security check findings & re-run the guard if it was previously unavailable.
        prev_checks_raw = json.loads(doc["checks_json"]) if doc["checks_json"] else {}
        prev_guard_check = next(
            (c for c in (prev_checks_raw.get("checks") or []) if c.get("name") == "llm_instruction_guard"),
            None,
        )
        prev_findings = conn.execute(
            "SELECT code, severity, category, message, evidence, related_document_id FROM findings WHERE document_id = ?",
            (doc_id,),
        ).fetchall()
        if prev_guard_check is not None:
            from src.checks import CheckResult, Finding
            from src.config import Settings
            from src.instruction_guard import GeminiInstructionGuard

            if prev_guard_check.get("status") == "FAILED":
                summary.checks.append(
                    CheckResult(
                        name="llm_instruction_guard",
                        status="FAILED",
                        expected=prev_guard_check.get("expected"),
                        found=prev_guard_check.get("found"),
                        detail=prev_guard_check.get("detail") or "",
                    )
                )
                for pf in prev_findings:
                    if pf["code"] == "instruction_to_reader" and not any(
                        f.code == "instruction_to_reader" for f in summary.findings
                    ):
                        summary.findings.append(
                            Finding(
                                code=pf["code"],
                                severity=pf["severity"],
                                category=pf["category"],
                                message=pf["message"],
                                evidence=pf["evidence"],
                                related_document_id=pf["related_document_id"],
                            )
                        )
            elif prev_guard_check.get("status") == "NOT_RUN":
                cfg = Settings.from_env(db_path=db_path)
                hidden_join = "\n".join(sp.text for sp in hidden_spans)
                sec_text = "\n\n".join(c for c in (doc["visible_text"] or "", hidden_join) if c)
                verdict = GeminiInstructionGuard(cfg).check(sec_text) if cfg.has_gemini_key() else None
                if verdict is None or verdict.errored:
                    summary.checks.append(
                        CheckResult(
                            name="llm_instruction_guard",
                            status="NOT_RUN",
                            expected="No instructions to reader/system/AI",
                            found="Unavailable",
                            detail=(verdict.reason if verdict and verdict.reason else "Security check could not run."),
                        )
                    )
                    summary.findings.append(
                        Finding(
                            code="security_check_unavailable",
                            severity="high",
                            category="security",
                            message="Security check could not run. Sent to Needs Review for safety.",
                            evidence=None,
                        )
                    )
                elif verdict.flagged:
                    summary.checks.append(
                        CheckResult(
                            name="llm_instruction_guard",
                            status="FAILED",
                            expected="No instructions to reader/system/AI",
                            found=(verdict.quote or verdict.reason)[:160],
                            detail=verdict.reason,
                        )
                    )
                    if not any(f.code == "instruction_to_reader" for f in summary.findings):
                        summary.findings.append(
                            Finding(
                                code="instruction_to_reader",
                                severity="high",
                                category="security",
                                message=f"Security check flagged suspicious instruction: {verdict.reason}",
                                evidence=verdict.quote,
                            )
                        )
                else:
                    summary.checks.append(
                        CheckResult(
                            name="llm_instruction_guard",
                            status="PASSED",
                            detail=verdict.reason,
                        )
                    )
        proposal = propose_action(extraction, summary)

        conn.execute(
            """
            UPDATE documents
            SET status = ?, proposed_action = ?, proposal_reason = ?, confidence = ?,
                overdue = ?, overdue_days = ?, extracted_iban_masked = ?,
                checks_json = ?, matched_supplier_id = ?,
                decided_action = NULL, decided_by = NULL, decided_at = NULL, executed_at = NULL
            WHERE id = ?
            """,
            (
                proposal.status,
                proposal.proposed_action,
                proposal.reason,
                proposal.confidence,
                int(proposal.overdue),
                proposal.overdue_days,
                summary.extracted_iban_masked,
                json.dumps(summary.to_dict()),
                summary.matched_supplier_id,
                doc_id,
            ),
        )
        conn.execute("DELETE FROM findings WHERE document_id = ?", (doc_id,))
        for f in summary.findings:
            conn.execute(
                """
                INSERT INTO findings (document_id, code, severity, category, message, evidence, related_document_id)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (doc_id, f.code, f.severity, f.category, f.message, f.evidence, f.related_document_id),
            )
        append_audit(
            conn,
            document_id=doc_id,
            event_type="DOCUMENT_REOPENED",
            proposal=proposal.proposed_action,
            reason=proposal.reason,
            confidence=proposal.confidence,
            approver_name=reviewer,
            decision="REOPEN",
            override_reason=clean_reason,
            old_status=doc["status"],
            new_status=proposal.status,
            details=prev_snapshot,
        )
        conn.execute("COMMIT")
        return {
            "document_id": doc_id,
            "old_status": doc["status"],
            "new_status": proposal.status,
            "new_proposed_action": proposal.proposed_action,
            "archived_output_path": archived_path_str,
        }
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


EDITABLE_INVOICE_FIELD_KEYS = (
    "supplier_name",
    "invoice_number",
    "invoice_date",
    "due_date",
    "currency",
    "subtotal",
    "discount",
    "charges",
    "vat_amount",
    "total",
    "iban",
    "payment_reference",
)

EDITABLE_LETTER_FIELD_KEYS = (
    "supplier_name",
    "new_iban",
    "old_iban",
    "effective_date",
)


def _row_get(doc: Any, key: str, default: Any = None) -> Any:
    """Safely read a column from either a dict or sqlite3.Row."""
    if isinstance(doc, dict):
        return doc.get(key, default)
    try:
        return doc[key]
    except (KeyError, IndexError):
        return default


def _mask_audit_field_map(values: dict[str, Any]) -> dict[str, str]:
    """Mask IBAN values and IBAN-shaped strings before storing in audit_log details."""
    out: dict[str, str] = {}
    for k, v in values.items():
        if v is None or str(v).strip() == "":
            out[k] = ""
        elif "iban" in k.lower():
            out[k] = mask_iban(str(v))
        else:
            out[k] = mask_ibans_in_text(str(v))
    return out


def extract_all_editable_values(doc: Any) -> dict[str, str]:
    """Return raw editable field values for any document (including blank/FAILED docs)."""
    raw_ext = _row_get(doc, "verified_extraction_json")
    ext = json.loads(raw_ext) if raw_ext else {}
    doc_type = ext.get("document_type") or _row_get(doc, "document_type") or "invoice"
    values: dict[str, str] = {k: "" for k in EDITABLE_INVOICE_FIELD_KEYS}
    if doc_type == "supplier_letter":
        for k in EDITABLE_LETTER_FIELD_KEYS:
            values[k] = ""
        sec = ext.get("bank_change_letter") or {}
        for k in EDITABLE_LETTER_FIELD_KEYS:
            fld = sec.get(k)
            if isinstance(fld, dict) and fld.get("value") is not None:
                values[k] = str(fld["value"])
        if not values.get("supplier_name") and _row_get(doc, "supplier_name"):
            values["supplier_name"] = str(_row_get(doc, "supplier_name"))
    else:
        sec = ext.get("invoice") or {}
        for k in EDITABLE_INVOICE_FIELD_KEYS:
            fld = sec.get(k)
            if isinstance(fld, dict) and fld.get("value") is not None:
                values[k] = str(fld["value"])
        if not values["supplier_name"] and _row_get(doc, "supplier_name"):
            values["supplier_name"] = str(_row_get(doc, "supplier_name"))
        if not values["invoice_number"] and _row_get(doc, "invoice_number"):
            values["invoice_number"] = str(_row_get(doc, "invoice_number"))
        if not values["invoice_date"] and _row_get(doc, "invoice_date_iso"):
            values["invoice_date"] = str(_row_get(doc, "invoice_date_iso"))
        if not values["due_date"] and _row_get(doc, "due_date_iso"):
            values["due_date"] = str(_row_get(doc, "due_date_iso"))
        if not values["currency"] and _row_get(doc, "currency"):
            values["currency"] = str(_row_get(doc, "currency"))
        if not values["total"] and _row_get(doc, "total"):
            values["total"] = str(_row_get(doc, "total"))
    return values


def get_missing_payment_fields(doc: Any) -> list[str]:
    """Return missing required payment instruction fields (Supplier, Amount, Currency, IBAN)."""
    vals = extract_all_editable_values(doc)
    missing: list[str] = []
    if not (vals.get("supplier_name") or _row_get(doc, "supplier_name") or "").strip():
        missing.append("Supplier")
    if not (vals.get("total") or _row_get(doc, "total") or "").strip():
        missing.append("Amount")
    if not (vals.get("currency") or _row_get(doc, "currency") or "").strip():
        missing.append("Currency")
    iban_val = (vals.get("iban") or "").strip()
    iban_masked = (_row_get(doc, "extracted_iban_masked") or "").strip()
    if not iban_val and not iban_masked:
        missing.append("IBAN")
    return missing


def is_payment_verified(doc: Any, outbox_dir: Path | None = None) -> bool:
    """Return True ONLY when mock payment execution SUCCEEDED and its output file exists (non-empty)."""
    if (_row_get(doc, "status") or "") not in ("APPROVED", "APPROVED_FOR_PAYMENT"):
        return False
    exec_row = _row_get(doc, "execution")
    if not isinstance(exec_row, dict):
        return False
    if exec_row.get("action") != "APPROVE_FOR_PAYMENT" or exec_row.get("status") != "SUCCEEDED":
        return False
    out_path_raw = exec_row.get("output_path")
    if not out_path_raw:
        return False
    out_path = Path(out_path_raw)
    if outbox_dir is not None:
        try:
            out_path.resolve().relative_to(outbox_dir.resolve())
        except ValueError:
            return False
    return out_path.exists() and out_path.stat().st_size > 0


def get_payment_hard_blocks(db_path: Path, doc_id: int) -> list[str]:
    """Return server-side hard-block reasons that forbid paying this document even with override."""
    blocks: list[str] = []
    conn = connect(db_path)
    try:
        doc = conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
        if doc is None:
            return ["Document not found."]
        if doc["status"] == "REJECTED":
            blocks.append("Rejected bill cannot be paid. Reopen with a written reason first.")
        elif doc["status"] != "PENDING_APPROVAL" and doc["status"] not in ("APPROVED", "APPROVED_FOR_PAYMENT"):
            blocks.append("Needs Review bills cannot be paid. Edit or reopen with a written reason to rerun all checks.")
        if doc["document_type"] == "supplier_letter":
            blocks.append("A bank-change letter can never be approved for payment.")
        missing = get_missing_payment_fields(doc)
        if missing:
            blocks.append(f"Missing required payment field(s): {', '.join(missing)}.")

        if doc["document_type"] == "invoice":
            curr_val = (doc["currency"] or "").strip().upper()
            if curr_val and curr_val != "EUR":
                blocks.append(f"Unsupported currency {curr_val} cannot be paid (only EUR is supported).")
            total_dec = parse_decimal(doc["total"])
            if total_dec is not None and total_dec <= Decimal("0"):
                blocks.append("Zero or negative invoice total cannot be paid.")
            if re.search(r"\bcredit\s+note\b", doc["visible_text"] or "", re.IGNORECASE):
                blocks.append("Credit note documents can never be paid.")

        paid_dup = find_executed_payment_duplicate(
            conn,
            sha256=doc["sha256"],
            norm_sup=doc["normalized_supplier"],
            norm_num=doc["normalized_invoice_number"],
            exclude_doc_id=doc_id,
        )
        if paid_dup is not None:
            blocks.append(f"Already executed for payment on document #{paid_dup} (cannot pay twice).")

        finding_codes = {
            r["code"]
            for r in conn.execute(
                "SELECT code FROM findings WHERE document_id = ? AND resolved = 0", (doc_id,)
            ).fetchall()
        }
        if "confirmed_duplicate" in finding_codes:
            blocks.append("Confirmed duplicate invoice cannot be paid.")
        if "shared_iban_other_supplier" in finding_codes:
            blocks.append("This IBAN already belongs to another supplier and cannot be paid.")
        if "credit_note_or_negative" in finding_codes and not any("Credit note" in b or "Zero or negative" in b for b in blocks):
            blocks.append("Credit note or negative invoice cannot be paid.")
        if "unknown_supplier" in finding_codes or "no_trusted_iban" in finding_codes:
            blocks.append("New vendor must be verified via a trusted contact before payment.")
        if "iban_mismatch" in finding_codes or "invalid_iban" in finding_codes:
            blocks.append("Changed or invalid IBAN must first be verified via trusted-contact two-step check.")
        other_unresolved = finding_codes - {
            "confirmed_duplicate", "shared_iban_other_supplier", "credit_note_or_negative",
            "unknown_supplier", "no_trusted_iban", "iban_mismatch", "invalid_iban",
        }
        if other_unresolved:
            blocks.append("Unresolved check issues must be fixed and rechecked before payment.")

        # Re-check live IBAN against trusted_suppliers even if findings were stale
        if doc["document_type"] == "invoice" and not ("unknown_supplier" in finding_codes):
            vals = extract_all_editable_values(doc)
            ext_iban = normalize_iban(vals.get("iban"))
            if ext_iban:
                ok_iban, _ = validate_iban_stdnum(ext_iban)
                if not ok_iban and not any("invalid IBAN" in b for b in blocks):
                    blocks.append("Invoice IBAN failed ISO 13616 check-digit validation.")
                if doc["matched_supplier_id"] is not None:
                    sup = conn.execute(
                        "SELECT trusted_iban FROM trusted_suppliers WHERE id = ?",
                        (doc["matched_supplier_id"],),
                    ).fetchone()
                    trusted_iban = normalize_iban(sup["trusted_iban"]) if sup else ""
                    if not trusted_iban or ext_iban != trusted_iban:
                        if not any("Changed or invalid IBAN" in b for b in blocks):
                            blocks.append("Invoice IBAN does not match the current trusted supplier IBAN.")
                elif not any("trusted contact" in b for b in blocks):
                    blocks.append("Supplier must be verified in the trusted supplier directory before paying.")
    finally:
        conn.close()
    return blocks


def _payment_file_path(outbox_dir: Path, doc_id: int) -> Path:
    """Return the canonical mock payment instruction path for a document."""
    return outbox_dir / f"payment_doc_{doc_id}.json"


def has_existing_payment_instruction(conn: Any, doc_id: int, outbox_dir: Path) -> bool:
    """Return True if an active mock payment instruction file exists on disk for this document."""
    if _payment_file_path(outbox_dir, doc_id).exists():
        return True
    prev_exec = conn.execute(
        "SELECT action, status, output_path FROM executions WHERE document_id = ?", (doc_id,)
    ).fetchone()
    if prev_exec and prev_exec["action"] == "APPROVE_FOR_PAYMENT" and prev_exec["status"] == "SUCCEEDED":
        if prev_exec["output_path"] and Path(prev_exec["output_path"]).exists():
            return True
    return False


def _archive_existing_output_file(conn: Any, doc_id: int, outbox_dir: Path, hold_dir: Path) -> str | None:
    """Archive any active local payment/draft/hold output file into <dir>/superseded/ (never silently deletes)."""
    allowed_roots = (outbox_dir.resolve(), hold_dir.resolve())
    candidates: list[Path] = []
    prev_exec = conn.execute("SELECT output_path FROM executions WHERE document_id = ?", (doc_id,)).fetchone()
    if prev_exec and prev_exec["output_path"]:
        candidates.append(Path(prev_exec["output_path"]).resolve())
    canonical_pay = _payment_file_path(outbox_dir, doc_id).resolve()
    if canonical_pay not in candidates:
        candidates.append(canonical_pay)

    archived_path_str: str | None = None
    for old_file in candidates:
        if old_file.exists() and any(old_file.is_relative_to(root) for root in allowed_roots):
            superseded_dir = old_file.parent / "superseded"
            superseded_dir.mkdir(parents=True, exist_ok=True)
            stamp = utc_now_iso().replace(":", "").replace("+", "_").replace(".", "")
            target = superseded_dir / f"{old_file.stem}_{stamp}{old_file.suffix}"
            old_file.replace(target)
            archived_path_str = str(target)
    return archived_path_str


def _extract_check_status_lists(checks_json_raw: str | None) -> tuple[list[str], list[str]]:
    """Return (failed_check_names, skipped_check_names) from stored checks_json."""
    if not checks_json_raw:
        return [], []
    data = json.loads(checks_json_raw)
    failed = [str(c["name"]) for c in data.get("checks", []) if c.get("status") == "FAILED"]
    skipped = [str(c["name"]) for c in data.get("checks", []) if c.get("status") == "NOT_RUN"]
    return failed, skipped


def update_document_fields_override(
    db_path: Path,
    doc_id: int,
    *,
    fields: dict[str, str],
    user: str,
    reason: str,
    outbox_dir: Path,
    hold_dir: Path,
    confirm_replace_payment: bool = False,
    as_of: date | None = None,
) -> dict[str, Any]:
    """Allow an approver to edit ANY field on ANY document (any status, including blank/FAILED/APPROVED).

    Reruns all Python checks after saving, archives any existing payment instruction only after explicit
    confirmation (preventing double payment), and records old/new values (IBAN-masked), reason, user,
    timestamp, and failed/skipped checks in the append-only Activity Log.
    """
    editor = _assert_not_blank(user, "Approver name")
    clean_reason = _assert_not_blank(reason, "Edit reason")

    conn = connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        doc = conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
        if doc is None:
            raise ApprovalError(f"Document #{doc_id} not found.")

        pay_exists = has_existing_payment_instruction(conn, doc_id, outbox_dir)
        if pay_exists and not confirm_replace_payment:
            raise ApprovalError(
                "A payment instruction already exists for this document. "
                "Please confirm replacing it so this invoice is not paid twice."
            )

        raw_ext = doc["verified_extraction_json"]
        if raw_ext:
            extraction = VerifiedExtractionResult.model_validate_json(raw_ext)
        else:
            extraction = VerifiedExtractionResult(
                document_type="invoice",
                invoice=VerifiedInvoiceFields(),
            )

        if extraction.document_type == "supplier_letter":
            if extraction.bank_change_letter is None:
                extraction.bank_change_letter = VerifiedBankChangeFields()
            container: Any = extraction.bank_change_letter
            allowed_keys = EDITABLE_LETTER_FIELD_KEYS
        else:
            if extraction.document_type != "invoice" or extraction.invoice is None:
                extraction.document_type = "invoice"
                extraction.invoice = VerifiedInvoiceFields()
            container = extraction.invoice
            allowed_keys = EDITABLE_INVOICE_FIELD_KEYS

        old_values_raw = extract_all_editable_values(doc)
        changes_raw: dict[str, dict[str, str]] = {}
        now = utc_now_iso()

        for key in allowed_keys:
            if key not in fields:
                continue
            raw_new = (fields.get(key) or "").strip()
            # Blank IBAN input keeps the existing IBAN unchanged (so masked UI never wipes it accidentally).
            if "iban" in key.lower() and raw_new == "":
                continue
            fld = getattr(container, key)
            old_val = fld.value if fld.value is not None else ""
            new_val = raw_new if raw_new != "" else None
            if (old_val or "") == (new_val or ""):
                continue
            fld.value = new_val
            fld.verified = bool(new_val)
            fld.uncertain = False
            fld.verification_note = f"Human-edited by {editor} (not PDF-quote verified): {clean_reason}"
            changes_raw[key] = {"old": old_val or "", "new": new_val or ""}
            conn.execute(
                """
                INSERT INTO corrections (document_id, field_path, original_value, corrected_value, corrected_by, corrected_at, reason)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (doc_id, key, old_val or None, new_val, editor, now, clean_reason),
            )

        if not changes_raw:
            raise ApprovalError("No field values were changed.")

        archived_path_str: str | None = None
        previous_decision_snapshot: dict[str, Any] | None = None
        if doc["decided_action"] is not None or pay_exists or doc["status"] in ("APPROVED", "APPROVED_FOR_PAYMENT"):
            if pay_exists:
                archived_path_str = _archive_existing_output_file(conn, doc_id, outbox_dir, hold_dir)
            previous_decision_snapshot = {
                "previous_status": doc["status"],
                "previous_action": doc["decided_action"],
                "previous_decided_by": doc["decided_by"],
                "previous_decided_at": doc["decided_at"],
                "archived_output_path": archived_path_str,
            }
            conn.execute("DELETE FROM executions WHERE document_id = ?", (doc_id,))
            conn.execute("DELETE FROM approvals WHERE document_id = ?", (doc_id,))

        trusted = [dict(r) for r in conn.execute("SELECT * FROM trusted_suppliers ORDER BY id").fetchall()]
        earlier = get_earlier_documents_for_dup_check(conn, exclude_document_id=doc_id)
        raw_hidden = json.loads(doc["hidden_spans_json"] or "[]")
        hidden_spans = [
            TextSpan(
                text=h["text"],
                page=h["page"],
                bbox=h.get("bbox", [0.0, 0.0, 0.0, 0.0]),
                hidden_reasons=tuple(h.get("reasons", ())),
            )
            for h in raw_hidden
        ]
        doc_read = DocumentReadResult(
            pages=[],
            visible_text_for_model=doc["visible_text"] or "",
            hidden_spans=hidden_spans,
            has_hidden_text=bool(hidden_spans),
        )
        effective_as_of = as_of or date.fromisoformat(doc["as_of_date"])
        summary = run_all_checks(
            sha256=doc["sha256"],
            extraction=extraction,
            doc_read=doc_read,
            trusted_suppliers=trusted,
            earlier_documents=earlier,
            as_of=effective_as_of,
        )
        # Preserve prior AI security check findings & re-run the guard if it was previously unavailable.
        prev_checks_raw = json.loads(doc["checks_json"]) if doc["checks_json"] else {}
        prev_guard_check = next(
            (c for c in (prev_checks_raw.get("checks") or []) if c.get("name") == "llm_instruction_guard"),
            None,
        )
        prev_findings = conn.execute(
            "SELECT code, severity, category, message, evidence, related_document_id FROM findings WHERE document_id = ?",
            (doc_id,),
        ).fetchall()
        if prev_guard_check is not None:
            from src.checks import CheckResult, Finding
            from src.config import Settings
            from src.instruction_guard import GeminiInstructionGuard

            if prev_guard_check.get("status") == "FAILED":
                summary.checks.append(
                    CheckResult(
                        name="llm_instruction_guard",
                        status="FAILED",
                        expected=prev_guard_check.get("expected"),
                        found=prev_guard_check.get("found"),
                        detail=prev_guard_check.get("detail") or "",
                    )
                )
                for pf in prev_findings:
                    if pf["code"] == "instruction_to_reader" and not any(
                        f.code == "instruction_to_reader" for f in summary.findings
                    ):
                        summary.findings.append(
                            Finding(
                                code=pf["code"],
                                severity=pf["severity"],
                                category=pf["category"],
                                message=pf["message"],
                                evidence=pf["evidence"],
                                related_document_id=pf["related_document_id"],
                            )
                        )
            elif prev_guard_check.get("status") == "NOT_RUN":
                cfg = Settings.from_env(db_path=db_path)
                hidden_join = "\n".join(sp.text for sp in hidden_spans)
                sec_text = "\n\n".join(c for c in (doc["visible_text"] or "", hidden_join) if c)
                verdict = GeminiInstructionGuard(cfg).check(sec_text) if cfg.has_gemini_key() else None
                if verdict is None or verdict.errored:
                    summary.checks.append(
                        CheckResult(
                            name="llm_instruction_guard",
                            status="NOT_RUN",
                            expected="No instructions to reader/system/AI",
                            found="Unavailable",
                            detail=(verdict.reason if verdict and verdict.reason else "Security check could not run."),
                        )
                    )
                    summary.findings.append(
                        Finding(
                            code="security_check_unavailable",
                            severity="high",
                            category="security",
                            message="Security check could not run. Sent to Needs Review for safety.",
                            evidence=None,
                        )
                    )
                elif verdict.flagged:
                    summary.checks.append(
                        CheckResult(
                            name="llm_instruction_guard",
                            status="FAILED",
                            expected="No instructions to reader/system/AI",
                            found=(verdict.quote or verdict.reason)[:160],
                            detail=verdict.reason,
                        )
                    )
                    if not any(f.code == "instruction_to_reader" for f in summary.findings):
                        summary.findings.append(
                            Finding(
                                code="instruction_to_reader",
                                severity="high",
                                category="security",
                                message=f"Security check flagged suspicious instruction: {verdict.reason}",
                                evidence=verdict.quote,
                            )
                        )
                else:
                    summary.checks.append(
                        CheckResult(
                            name="llm_instruction_guard",
                            status="PASSED",
                            detail=verdict.reason,
                        )
                    )
        proposal = propose_action(extraction, summary)
        summary_dict = summary.to_dict()
        failed_checks = [c["name"] for c in summary_dict["checks"] if c["status"] == "FAILED"]
        skipped_checks = [c["name"] for c in summary_dict["checks"] if c["status"] == "NOT_RUN"]

        inv = extraction.invoice
        letter = extraction.bank_change_letter
        sup_val = inv.supplier_name.value if inv else (letter.supplier_name.value if letter else None)
        inv_date_parsed = parse_date_strict(inv.invoice_date.value) if (inv and inv.invoice_date.value) else None
        due_date_parsed = parse_date_strict(inv.due_date.value) if (inv and inv.due_date.value) else None
        total_parsed = parse_decimal(inv.total.value) if (inv and inv.total.value) else None

        conn.execute(
            """
            UPDATE documents
            SET document_type = ?, status = ?, proposed_action = ?, proposal_reason = ?, confidence = ?,
                overdue = ?, overdue_days = ?,
                supplier_name = ?, normalized_supplier = ?,
                invoice_number = ?, normalized_invoice_number = ?,
                invoice_date_iso = ?, due_date_iso = ?, currency = ?, total = ?,
                extracted_iban_masked = ?, verified_extraction_json = ?, checks_json = ?,
                matched_supplier_id = ?, error_message = NULL,
                decided_action = NULL, decided_by = NULL, decided_at = NULL, executed_at = NULL
            WHERE id = ?
            """,
            (
                extraction.document_type,
                proposal.status,
                proposal.proposed_action,
                proposal.reason,
                proposal.confidence,
                int(proposal.overdue),
                proposal.overdue_days,
                sup_val,
                normalize_supplier_name(sup_val),
                inv.invoice_number.value if inv else None,
                normalize_invoice_number(inv.invoice_number.value) if inv else None,
                inv_date_parsed.isoformat() if inv_date_parsed else (inv.invoice_date.value if (inv and inv.invoice_date.value) else None),
                due_date_parsed.isoformat() if due_date_parsed else (inv.due_date.value if (inv and inv.due_date.value) else None),
                inv.currency.value if inv else None,
                str(total_parsed) if total_parsed is not None else (inv.total.value if inv else None),
                summary.extracted_iban_masked,
                extraction.model_dump_json(),
                json.dumps(summary_dict),
                summary.matched_supplier_id,
                doc_id,
            ),
        )
        conn.execute("DELETE FROM findings WHERE document_id = ?", (doc_id,))
        for f in summary.findings:
            conn.execute(
                """
                INSERT INTO findings (document_id, code, severity, category, message, evidence, related_document_id)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (doc_id, f.code, f.severity, f.category, f.message, f.evidence, f.related_document_id),
            )

        masked_changes: dict[str, dict[str, str]] = {}
        for k, pair in changes_raw.items():
            if "iban" in k.lower():
                masked_changes[k] = {"old": mask_iban(pair["old"]), "new": mask_iban(pair["new"])}
            else:
                masked_changes[k] = {
                    "old": mask_ibans_in_text(pair["old"]),
                    "new": mask_ibans_in_text(pair["new"]),
                }
        new_values_raw = {**old_values_raw, **{k: v["new"] for k, v in changes_raw.items()}}
        audit_details: dict[str, Any] = {
            "changes": masked_changes,
            "old_values": _mask_audit_field_map({k: old_values_raw[k] for k in changes_raw}),
            "new_values": _mask_audit_field_map({k: new_values_raw[k] for k in changes_raw}),
            "failed_checks": failed_checks,
            "skipped_checks": skipped_checks,
        }
        if previous_decision_snapshot is not None:
            audit_details["reopened_from"] = previous_decision_snapshot

        append_audit(
            conn,
            document_id=doc_id,
            event_type="FIELD_CORRECTED",
            proposal=proposal.proposed_action,
            reason=proposal.reason,
            confidence=proposal.confidence,
            approver_name=editor,
            decision=f"EDIT:{','.join(sorted(changes_raw))}",
            override_reason=clean_reason,
            old_status=doc["status"],
            new_status=proposal.status,
            execution_result=(f"Archived previous file to {Path(archived_path_str).name}" if archived_path_str else None),
            details=audit_details,
        )
        conn.execute("COMMIT")
        return {
            "document_id": doc_id,
            "changed_fields": list(changes_raw.keys()),
            "old_status": doc["status"],
            "new_status": proposal.status,
            "failed_checks": failed_checks,
            "skipped_checks": skipped_checks,
            "archived_output_path": archived_path_str,
        }
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def decide_document_override(
    db_path: Path,
    doc_id: int,
    *,
    action: str,
    user: str,
    reason: str | None,
    outbox_dir: Path,
    hold_dir: Path,
    confirm_replace_payment: bool = False,
    confirm_override: bool = False,
) -> dict[str, Any]:
    """Record an authorized human decision with strict server-side payment safety rules.

    Hard blocks (NEVER payable even with reason or override):
    - Bank-change letters
    - Missing Supplier, Amount, Currency, or IBAN
    - Confirmed duplicates or already-executed matching invoices (including soft-deleted ones)
    - Unverified unknown suppliers, missing trusted IBAN, invalid IBAN, or changed IBAN

    Other failed/skipped checks require BOTH a written reason AND explicit second confirmation
    (`confirm_override=True`). Every execution rechecks safety invariants inside SQLite before writing.
    """
    approver = _assert_not_blank(user, "Approver name")
    if action not in ALLOWED_ACTIONS:
        raise ApprovalError(f"Invalid action {action!r}. Must be one of {sorted(ALLOWED_ACTIONS)}.")
    clean_reason = (reason or "").strip()

    # Enforce hard payment blocks server-side BEFORE opening the write transaction
    hard_blocks: list[str] = []
    if action == "APPROVE_FOR_PAYMENT":
        hard_blocks = get_payment_hard_blocks(db_path, doc_id)
        if hard_blocks:
            raise ApprovalError("Payment blocked: " + " ".join(hard_blocks))

    conn = connect(db_path)
    archived_path_str: str | None = None
    try:
        conn.execute("BEGIN IMMEDIATE")
        doc = conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
        if doc is None:
            raise ApprovalError(f"Document #{doc_id} not found.")

        old_status = doc["status"]
        failed_checks, skipped_checks = _extract_check_status_lists(doc["checks_json"])
        needs_override_confirm = (
            action == "APPROVE_FOR_PAYMENT"
            and (
                old_status != "PENDING_APPROVAL"
                or bool(failed_checks)
                or bool(skipped_checks)
                or doc["decided_action"] is not None
            )
        )
        is_override = (
            needs_override_confirm
            or doc["decided_action"] is not None
            or action != doc["proposed_action"]
            or old_status != "PENDING_APPROVAL"
            or bool(failed_checks)
            or bool(skipped_checks)
        )
        if is_override and not clean_reason:
            raise ApprovalError("A short reason is required when overriding checks, rejecting, holding, or changing a decision.")
        if needs_override_confirm and not confirm_override:
            raise ApprovalError(
                "Please check the second confirmation box before approving a document with failed/skipped checks or an overridden status."
            )

        pay_exists = has_existing_payment_instruction(conn, doc_id, outbox_dir)
        if pay_exists and not confirm_replace_payment:
            raise ApprovalError(
                "A payment instruction already exists for this document. "
                "Please confirm replacing it so this invoice is not paid twice."
            )

        prev_snapshot: dict[str, Any] | None = None
        if doc["decided_action"] is not None or pay_exists or old_status in ("APPROVED", "APPROVED_FOR_PAYMENT"):
            archived_path_str = _archive_existing_output_file(conn, doc_id, outbox_dir, hold_dir)
            prev_snapshot = {
                "previous_status": old_status,
                "previous_action": doc["decided_action"],
                "previous_decided_by": doc["decided_by"],
                "previous_decided_at": doc["decided_at"],
                "archived_output_path": archived_path_str,
            }
            conn.execute("DELETE FROM executions WHERE document_id = ?", (doc_id,))
            conn.execute("DELETE FROM approvals WHERE document_id = ?", (doc_id,))

        missing_payment_fields = get_missing_payment_fields(doc) if action == "APPROVE_FOR_PAYMENT" else []
        new_status = DECIDED_STATUS_BY_ACTION[action]
        decision_type = "OVERRIDE" if is_override else "APPROVE_PROPOSED"
        now = utc_now_iso()

        conn.execute(
            """
            INSERT INTO approvals (document_id, approver_name, decision_type, action, override_reason, old_status, new_status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (doc_id, approver, decision_type, action, clean_reason or None, old_status, new_status, now),
        )
        conn.execute(
            """
            UPDATE documents
            SET status = ?, decided_action = ?, decided_by = ?, decided_at = ?, executed_at = NULL
            WHERE id = ?
            """,
            (new_status, action, approver, now, doc_id),
        )

        exec_msg = f"Archived previous file to {Path(archived_path_str).name}" if archived_path_str else None
        masked_snapshot = _mask_audit_field_map(extract_all_editable_values(doc))
        audit_details: dict[str, Any] = {
            "failed_checks": failed_checks,
            "skipped_checks": skipped_checks,
            "missing_payment_fields": missing_payment_fields,
            "second_confirmation": bool(confirm_override),
            "old_values": {"status": old_status, "action": doc["decided_action"] or "", **masked_snapshot},
            "new_values": {"status": new_status, "action": action, **masked_snapshot},
        }
        if prev_snapshot is not None:
            audit_details["reopened_from"] = prev_snapshot

        append_audit(
            conn,
            document_id=doc_id,
            event_type=decision_type,
            proposal=doc["proposed_action"],
            reason=doc["proposal_reason"],
            confidence=doc["confidence"],
            approver_name=approver,
            decision=action,
            override_reason=clean_reason or None,
            old_status=old_status,
            new_status=new_status,
            execution_result=exec_msg,
            details=audit_details,
        )
        conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()

    exec_result = execute_approved_action(
        db_path,
        doc_id,
        expected_action=action,
        outbox_dir=outbox_dir,
        hold_dir=hold_dir,
    )
    return {
        "document_id": doc_id,
        "decision_type": decision_type,
        "action": action,
        "approver": approver,
        "old_status": old_status,
        "new_status": new_status,
        "failed_checks": failed_checks,
        "skipped_checks": skipped_checks,
        "missing_payment_fields": missing_payment_fields,
        "payment_instruction_created": bool(
            action == "APPROVE_FOR_PAYMENT" and exec_result and exec_result.get("status") == "SUCCEEDED"
        ),
        "archived_output_path": archived_path_str,
        "execution": exec_result,
    }


def delete_document_record(
    db_path: Path,
    doc_id: int,
    *,
    user: str,
    outbox_dir: Path,
    hold_dir: Path,
) -> dict[str, Any]:
    """Soft-delete one document from the dashboard while keeping the append-only Activity Log intact.

    Archives any active local payment/draft/hold file to <dir>/superseded/ so payment history is never lost.
    """
    actor = _assert_not_blank(user, "Approver name")
    conn = connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        doc = conn.execute(
            "SELECT * FROM documents WHERE id = ? AND deleted_at IS NULL", (doc_id,)
        ).fetchone()
        if doc is None:
            raise ApprovalError(f"Document #{doc_id} not found or already deleted.")

        archived_path = _archive_existing_output_file(conn, doc_id, outbox_dir, hold_dir)
        now = utc_now_iso()
        conn.execute(
            "UPDATE documents SET deleted_at = ?, deleted_by = ? WHERE id = ?",
            (now, actor, doc_id),
        )
        append_audit(
            conn,
            document_id=doc_id,
            event_type="DOCUMENT_DELETED",
            proposal=doc["proposed_action"],
            reason=doc["proposal_reason"],
            confidence=doc["confidence"],
            approver_name=actor,
            decision="DELETE",
            override_reason="Deleted from dashboard by approver",
            old_status=doc["status"],
            new_status="DELETED",
            execution_result=(f"Archived previous file to {Path(archived_path).name}" if archived_path else None),
            details={"archived_output_path": archived_path, "display_name": _row_get(doc, "display_name") or doc["filename"]},
        )
        conn.execute("COMMIT")
        return {
            "document_id": doc_id,
            "archived_output_path": archived_path,
            "deleted_by": actor,
            "deleted_at": now,
        }
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def delete_all_documents(
    db_path: Path,
    *,
    user: str,
    outbox_dir: Path,
    hold_dir: Path,
) -> dict[str, Any]:
    """Soft-delete all active documents while archiving payment files and keeping the Activity Log intact."""
    actor = _assert_not_blank(user, "Approver name")
    conn = connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        docs = conn.execute("SELECT * FROM documents WHERE deleted_at IS NULL ORDER BY id").fetchall()
        now = utc_now_iso()
        archived_count = 0
        for doc in docs:
            doc_id = int(doc["id"])
            archived_path = _archive_existing_output_file(conn, doc_id, outbox_dir, hold_dir)
            if archived_path:
                archived_count += 1
            conn.execute(
                "UPDATE documents SET deleted_at = ?, deleted_by = ? WHERE id = ?",
                (now, actor, doc_id),
            )
            append_audit(
                conn,
                document_id=doc_id,
                event_type="DOCUMENT_DELETED",
                proposal=doc["proposed_action"],
                reason=doc["proposal_reason"],
                confidence=doc["confidence"],
                approver_name=actor,
                decision="DELETE_ALL",
                override_reason="Deleted all documents from dashboard by approver",
                old_status=doc["status"],
                new_status="DELETED",
                execution_result=(f"Archived previous file to {Path(archived_path).name}" if archived_path else None),
                details={"archived_output_path": archived_path},
            )
        conn.execute("COMMIT")
        return {
            "deleted_count": len(docs),
            "archived_count": archived_count,
            "deleted_by": actor,
            "deleted_at": now,
        }
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def update_trusted_supplier_iban(
    db_path: Path,
    *,
    supplier_name: str,
    new_iban: str,
    user: str,
    note: str,
    confirmed_known_contact: bool,
) -> dict[str, Any]:
    """Disabled single-step bypass. Always raises ApprovalError.

    Trusted supplier IBAN updates MUST use the two-step OTP flow in
    src/iban_verification.py (create_iban_change_challenge + verify_iban_change_challenge).
    """
    raise ApprovalError(
        "Direct single-step trusted-IBAN update is disabled to prevent bypassing verification. "
        "Use the two-step OTP flow (cli.py update-iban, or iban-request followed by iban-verify)."
    )


def add_trusted_supplier(
    db_path: Path,
    *,
    supplier_name: str,
    email: str,
    phone: str | None = None,
    iban: str,
    user: str,
    note: str,
    document_id: int | None = None,
) -> dict[str, Any]:
    """Add a NEW verified trusted supplier to SQLite (never overwrites an existing supplier).

    Requires a non-empty name, contact email, valid ISO 13616 IBAN check digits, reviewer
    name, and verification note. Logs SUPPLIER_ADDED to the immutable audit log with only
    the masked IBAN. Existing suppliers must use two-step OTP verification to change IBAN.
    """
    from src.checks import mask_iban

    name_clean = _assert_not_blank(supplier_name, "Supplier name")
    email_clean = _assert_not_blank(email, "Trusted supplier email")
    if "@" not in email_clean or "." not in email_clean.split("@")[-1]:
        raise ApprovalError("Please enter a valid trusted supplier email address.")
    reviewer = _assert_not_blank(user, "Approver name")
    note_clean = _assert_not_blank(note, "Verification note")
    norm_sup = normalize_supplier_name(name_clean)
    if not norm_sup:
        raise ApprovalError("Supplier name must contain letters or digits.")

    iban_norm = normalize_iban(iban)
    valid_iban, iban_reason = validate_iban_stdnum(iban_norm)
    if not valid_iban:
        raise ApprovalError(f"Invalid IBAN: {iban_reason}")

    phone_clean = (phone or "").strip() or None
    now = utc_now_iso()
    conn = connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        existing = conn.execute(
            "SELECT id, name FROM trusted_suppliers WHERE normalized_name = ? LIMIT 1",
            (norm_sup,),
        ).fetchone()
        if existing is not None:
            raise ApprovalError(
                f"Supplier {existing['name']!r} already exists. "
                "Existing suppliers cannot be overwritten — use the two-step OTP IBAN change flow instead."
            )
        iban_owner = conn.execute(
            "SELECT name, trusted_iban FROM trusted_suppliers WHERE trusted_iban IS NOT NULL AND trusted_iban != ''"
        ).fetchall()
        for row in iban_owner:
            if normalize_iban(row["trusted_iban"]) == iban_norm:
                raise ApprovalError(
                    f"This IBAN already belongs to another trusted supplier ({row['name']})."
                )
        cur = conn.execute(
            """
            INSERT INTO trusted_suppliers (
                name, normalized_name, email, phone, trusted_iban,
                updated_at, updated_by, update_note
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (name_clean, norm_sup, email_clean, phone_clean, iban_norm, now, reviewer, note_clean),
        )
        sup_id = int(cur.lastrowid)
        masked = mask_iban(iban_norm)
        append_audit(
            conn,
            document_id=document_id,
            event_type="SUPPLIER_ADDED",
            approver_name=reviewer,
            decision="ADD_SUPPLIER",
            override_reason=note_clean,
            details={"supplier_id": sup_id, "supplier_name": name_clean, "iban_masked": masked},
        )
        conn.execute("COMMIT")
        return {
            "supplier_id": sup_id,
            "name": name_clean,
            "email": email_clean,
            "phone": phone_clean,
            "iban_masked": masked,
        }
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def verify_new_vendor_and_approve(
    db_path: Path,
    doc_id: int,
    *,
    email: str,
    phone: str | None = None,
    note: str,
    confirm_trusted_contact: bool,
    user: str,
    outbox_dir: Path,
    hold_dir: Path,
) -> dict[str, Any]:
    """Server-enforced flow: verify a New Vendor via trusted contact, save it, recheck, then approve.

    Never trusts invoice contact text alone: requires an explicit trusted-contact confirmation
    checkbox, a valid email address, and a written note explaining how the vendor and IBAN
    were verified. Saves the vendor into trusted_suppliers ONLY after this check passes.
    """
    reviewer = _assert_not_blank(user, "Approver name")
    if not confirm_trusted_contact:
        raise ApprovalError(
            "Please confirm that you verified this new vendor and IBAN through a trusted contact."
        )
    note_clean = _assert_not_blank(note, "How it was checked")
    email_clean = _assert_not_blank(email, "Trusted email")

    conn = connect(db_path)
    try:
        doc = conn.execute("SELECT * FROM documents WHERE id = ? AND deleted_at IS NULL", (doc_id,)).fetchone()
        if doc is None:
            raise ApprovalError(f"Document #{doc_id} not found.")
        if doc["status"] != "PENDING_APPROVAL":
            raise ApprovalError(
                f"Only Ready to Pay documents can use Verify & Approve (current status: {doc['status']})."
            )
        if doc["document_type"] != "invoice" or not doc["verified_extraction_json"]:
            raise ApprovalError("Only verified invoices can be approved for payment.")
        sup_name = (doc["supplier_name"] or "").strip()
        if not sup_name:
            raise ApprovalError("Supplier name is missing on this invoice.")
        ext = VerifiedExtractionResult.model_validate_json(doc["verified_extraction_json"])
        inv_iban = normalize_iban(ext.invoice.iban.value) if (ext.invoice and ext.invoice.iban.value) else ""
        if not inv_iban:
            raise ApprovalError("Invoice IBAN is missing and cannot be verified.")
        bad_codes = {
            r["code"]
            for r in conn.execute(
                "SELECT code FROM findings WHERE document_id = ? AND resolved = 0", (doc_id,)
            ).fetchall()
        } - {"unknown_supplier"}
        if bad_codes:
            raise ApprovalError(
                f"Cannot verify & approve while other issues remain: {', '.join(sorted(bad_codes))}."
            )
    finally:
        conn.close()

    added = add_trusted_supplier(
        db_path,
        supplier_name=sup_name,
        email=email_clean,
        phone=phone,
        iban=inv_iban,
        user=reviewer,
        note=note_clean,
        document_id=doc_id,
    )
    rch = recheck_document(db_path, doc_id, user=reviewer)
    if rch["new_status"] != "PENDING_APPROVAL":
        raise ApprovalError(
            f"Vendor was saved, but after rechecking this invoice moved to {rch['new_status']} and was NOT paid."
        )
    approved = approve_document(db_path, doc_id, user=reviewer, outbox_dir=outbox_dir, hold_dir=hold_dir)
    return {"supplier": added, "recheck": rch, "approval": approved}


_READY_OVERRIDE_HARD_FINDINGS = {
    "hidden_text",
    "instruction_to_reader",
    "confirmed_duplicate",
    "invalid_iban",
    "shared_iban_other_supplier",
    "iban_mismatch",
    "bank_change_announced",
    "credit_note_or_negative",
    "unsupported_currency",
    "mixed_currencies",
    "non_two_decimal_currency",
    "unknown_document_type",
}


def get_ready_override_blocks(db_path: Path, doc_id: int) -> list[str]:
    """Return hard security/safety reasons that forbid manually moving a doc to Ready to Pay.

    Allows manual override ONLY for Needs Review documents (FLAGGED / NEEDS_CLARIFICATION)
    that do not have critical blocks (Rejected, duplicates, prompt injection, invalid/changed/
    shared IBAN, bank-change letters, credit notes, zero/negative totals, non-EUR, or missing
    core payment fields).
    """
    blocks: list[str] = []
    conn = connect(db_path)
    try:
        doc = conn.execute("SELECT * FROM documents WHERE id = ? AND deleted_at IS NULL", (doc_id,)).fetchone()
        if doc is None:
            return ["Document not found."]
        if doc["status"] == "REJECTED":
            blocks.append("Rejected documents cannot be moved to Ready to Pay. Reopen with a written reason first.")
        elif doc["status"] not in ("FLAGGED", "NEEDS_CLARIFICATION"):
            blocks.append(f"Only Needs Review documents can be manually moved to Ready to Pay (current status: {doc['status']}).")
        if doc["document_type"] == "supplier_letter":
            blocks.append("A bank-change letter can never be moved to Ready to Pay.")
        elif doc["document_type"] != "invoice":
            blocks.append("Only invoice documents can be moved to Ready to Pay.")

        missing = get_missing_payment_fields(doc)
        if missing:
            blocks.append(f"Missing required payment field(s): {', '.join(missing)}.")

        if doc["document_type"] == "invoice":
            curr_val = (doc["currency"] or "").strip().upper()
            if curr_val and curr_val != "EUR":
                blocks.append(f"Unsupported currency {curr_val} cannot be moved to Ready to Pay (only EUR is supported).")
            total_dec = parse_decimal(doc["total"])
            if total_dec is not None and total_dec <= Decimal("0"):
                blocks.append("Zero or negative invoice total cannot be moved to Ready to Pay.")
            if re.search(r"\bcredit\s+note\b", doc["visible_text"] or "", re.IGNORECASE):
                blocks.append("Credit note documents can never be moved to Ready to Pay.")

        paid_dup = find_executed_payment_duplicate(
            conn,
            sha256=doc["sha256"],
            norm_sup=doc["normalized_supplier"],
            norm_num=doc["normalized_invoice_number"],
            exclude_doc_id=doc_id,
        )
        if paid_dup is not None:
            blocks.append(f"Already executed for payment on document #{paid_dup} (cannot pay twice).")

        finding_codes = {
            r["code"]
            for r in conn.execute(
                "SELECT code FROM findings WHERE document_id = ? AND resolved = 0", (doc_id,)
            ).fetchall()
        }
        hit_hard = sorted(finding_codes & _READY_OVERRIDE_HARD_FINDINGS)
        for code in hit_hard:
            if code in ("hidden_text", "instruction_to_reader"):
                blocks.append("Prompt injection or hidden instructions cannot be overridden.")
            elif code == "confirmed_duplicate":
                blocks.append("Confirmed duplicate invoice cannot be moved to Ready to Pay.")
            elif code == "invalid_iban":
                blocks.append("Invalid IBAN cannot be moved to Ready to Pay.")
            elif code == "shared_iban_other_supplier":
                blocks.append("IBAN belonging to another vendor cannot be moved to Ready to Pay.")
            elif code in ("iban_mismatch", "bank_change_announced"):
                blocks.append("Changed IBAN must go through trusted-contact two-step verification.")
            elif code == "credit_note_or_negative":
                blocks.append("Credit note or negative invoice cannot be moved to Ready to Pay.")
            elif code in ("unsupported_currency", "mixed_currencies", "non_two_decimal_currency"):
                blocks.append("Currency issue cannot be overridden (only EUR is supported).")
            elif code == "unknown_document_type":
                blocks.append("Non-invoice document cannot be moved to Ready to Pay.")
    finally:
        conn.close()
    # Deduplicate while preserving order
    return list(dict.fromkeys(blocks))


def move_to_ready_to_pay(
    db_path: Path,
    doc_id: int,
    *,
    user: str,
    reason: str,
    confirm_override: bool = False,
) -> dict[str, Any]:
    """Manually override an eligible Needs Review invoice into Ready to Pay (PENDING_APPROVAL).

    Requires a written reason AND explicit confirmation checkbox. Preserves all hard security
    blocks (Rejected, duplicates, prompt injection, invalid/changed/shared IBAN, bank letters,
    credit notes, non-EUR, zero/negative totals). Never executes payment automatically, and keeps
    `unknown_supplier` unresolved so new vendors still land in Pending and require trusted-contact
    verification before paying. Writes an immutable MANUAL_READY_OVERRIDE audit entry.
    """
    approver = _assert_not_blank(user, "Approver name")
    clean_reason = _assert_not_blank(reason, "Reason for moving to Ready to Pay")
    if not confirm_override:
        raise ApprovalError(
            "Please check the confirmation box confirming you reviewed the warnings and skipped checks."
        )

    blocks = get_ready_override_blocks(db_path, doc_id)
    if blocks:
        raise ApprovalError("Cannot move to Ready to Pay: " + " ".join(blocks))

    conn = connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        doc = conn.execute("SELECT * FROM documents WHERE id = ? AND deleted_at IS NULL", (doc_id,)).fetchone()
        if doc is None:
            raise ApprovalError(f"Document #{doc_id} not found.")
        old_status = doc["status"]
        failed_checks, skipped_checks = _extract_check_status_lists(doc["checks_json"])
        unresolved_rows = conn.execute(
            "SELECT id, code FROM findings WHERE document_id = ? AND resolved = 0",
            (doc_id,),
        ).fetchall()
        now = utc_now_iso()
        overridden_codes: list[str] = []
        is_new_vendor = False
        for row in unresolved_rows:
            if row["code"] == "unknown_supplier":
                is_new_vendor = True
                continue
            overridden_codes.append(row["code"])
            conn.execute(
                """
                UPDATE findings
                SET resolved = 1, resolved_by = ?, resolved_at = ?, resolution_note = ?
                WHERE id = ?
                """,
                (approver, now, f"Manual Ready to Pay override: {clean_reason}", row["id"]),
            )
        new_reason = (
            f"Manually moved to {'Pending (New Vendor - Not Verified)' if is_new_vendor else 'Ready to Pay'} "
            f"by {approver}: {clean_reason}"
        )
        conn.execute(
            """
            UPDATE documents
            SET status = 'PENDING_APPROVAL',
                proposed_action = 'APPROVE_FOR_PAYMENT',
                proposal_reason = ?
            WHERE id = ?
            """,
            (new_reason, doc_id),
        )
        append_audit(
            conn,
            document_id=doc_id,
            event_type="MANUAL_READY_OVERRIDE",
            proposal="APPROVE_FOR_PAYMENT",
            reason=new_reason,
            approver_name=approver,
            decision="MOVE_TO_READY_TO_PAY",
            override_reason=clean_reason,
            old_status=old_status,
            new_status="PENDING_APPROVAL",
            details={
                "overridden_finding_codes": sorted(set(overridden_codes)),
                "failed_checks": failed_checks,
                "skipped_checks": skipped_checks,
                "kept_new_vendor_gate": is_new_vendor,
            },
        )
        conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()

    return {
        "document_id": doc_id,
        "old_status": old_status,
        "new_status": "PENDING_APPROVAL",
        "is_new_vendor": is_new_vendor,
        "overridden_finding_codes": sorted(set(overridden_codes)),
    }
