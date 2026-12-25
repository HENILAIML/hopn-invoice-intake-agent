"""Step 7: Human approval, override, finding resolution, corrections, and trusted IBAN update.

All decisions run inside BEGIN IMMEDIATE SQLite transactions, re-checking state
and duplicates before recording approval. A decided document is final.
"""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from typing import Any

from src.checks import (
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
    get_earlier_documents_for_dup_check,
    utc_now_iso,
)
from src.executor import execute_approved_action
from src.pdf_reader import DocumentReadResult, TextSpan
from src.proposer import propose_action
from src.schemas import VerifiedExtractionResult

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
    """Re-verify inside transaction that no earlier document duplicates this one."""
    doc_id = doc["id"]
    sha = doc["sha256"]
    dup_fp = conn.execute(
        "SELECT id FROM documents WHERE id < ? AND status != 'FAILED' AND sha256 = ? LIMIT 1",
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
        if doc["decided_action"] is not None or doc["status"] not in REVIEWABLE_STATUSES:
            raise ApprovalError(
                f"Document #{doc_id} is already decided (status={doc['status']}, action={doc['decided_action']}). "
                "A decided document is final."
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
