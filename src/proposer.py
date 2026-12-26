"""Step 6: Action proposer (priority table, reason, confidence).

Proposes exactly ONE action per document strictly in Python.
The LLM never proposes, chooses, or sets an action or status.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from decimal import Decimal

from src.checks import ChecksSummary, parse_decimal
from src.schemas import (
    REQUIRED_BANK_CHANGE_FIELDS,
    REQUIRED_INVOICE_FIELDS,
    VerifiedExtractionResult,
    VerifiedField,
)

# Strict first-matching-rule-wins order:
# 1. REJECTED: prompt injection (visible or hidden instructions to AI/reviewer/system).
# 2. REJECTED: duplicate bill (same file, or same vendor + invoice number with same details).
# 3. REJECTED: bad bank account (invalid IBAN or IBAN belonging to another vendor).
# 4. NEEDS REVIEW: IBAN change (bank-change letter or saved vendor with different IBAN).
# 5. NEEDS REVIEW: any other problem (wrong tax/total, missing/unclear data, invalid dates,
#    same number with changed details, credit note, non-EUR, or a check that could not run).
# 6. PENDING (New Vendor - Not Verified): new vendor with valid unused IBAN, all checks pass.
# 7. READY TO PAY: saved vendor with matching IBAN, all checks pass.
PRIORITY_RULES: list[tuple[set[str], str, str, str]] = [
    (
        {"hidden_text", "instruction_to_reader"},
        "REJECT",
        "REJECTED",
        "Rejected because prompt injection or hidden instructions were found in the document.",
    ),
    (
        {"confirmed_duplicate"},
        "REJECT",
        "REJECTED",
        "Rejected because this is a duplicate of an earlier bill.",
    ),
    (
        {"invalid_iban"},
        "REJECT",
        "REJECTED",
        "Rejected because the bank account (IBAN) is invalid.",
    ),
    (
        {"shared_iban_other_supplier"},
        "REJECT",
        "REJECTED",
        "Rejected because this bank account (IBAN) already belongs to another vendor.",
    ),
    (
        {"bank_change_announced", "iban_mismatch"},
        "FLAG_AS_SUSPICIOUS",
        "FLAGGED",
        "Needs review because the bank account changed or this letter requests a new IBAN.",
    ),
    (
        {"security_check_unavailable"},
        "FLAG_AS_SUSPICIOUS",
        "FLAGGED",
        "Needs review because the security check could not run.",
    ),
    (
        {"reused_number_diff_amount"},
        "FLAG_AS_SUSPICIOUS",
        "FLAGGED",
        "Needs review because this invoice number was reused with different details.",
    ),
    (
        {
            "arithmetic_mismatch",
            "bad_date_order",
            "future_invoice_date",
            "credit_note_or_negative",
            "mixed_currencies",
            "non_two_decimal_currency",
            "unsupported_currency",
            "partial_payment",
        },
        "ASK_SUPPLIER",
        "FLAGGED",
        "Needs review because the totals, currency, payment terms, or dates failed verification.",
    ),
    (
        {"multiple_invoices_in_pdf"},
        "ASK_SUPPLIER",
        "FLAGGED",
        "Needs review because more than one invoice was found in this file.",
    ),
    (
        {"possible_duplicate"},
        "ASK_SUPPLIER",
        "FLAGGED",
        "Needs review because a similar bill was already received.",
    ),
    (
        {
            "missing_iban",
            "no_trusted_iban",
            "missing_required_field",
            "uncertain_required_field",
            "unverified_required_field",
            "unknown_document_type",
        },
        "ASK_SUPPLIER",
        "NEEDS_CLARIFICATION",
        "Needs review because required details or evidence are missing or unclear.",
    ),
]


@dataclass(frozen=True)
class Proposal:
    """Deterministic Python action proposal; cannot execute or approve anything on its own."""
    proposed_action: str
    status: str
    reason: str
    confidence: str  # "High", "Medium", "Low"
    overdue: bool
    overdue_days: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize the proposal dataclass to a plain dictionary."""
        return asdict(self)


def _compute_confidence(extraction: VerifiedExtractionResult, summary: ChecksSummary) -> str:
    """Compute High / Medium / Low confidence per Section 7."""
    if extraction.document_type == "other":
        return "Low"

    if extraction.document_type == "invoice":
        if extraction.invoice is None:
            return "Low"
        required_fields: list[VerifiedField] = [
            getattr(extraction.invoice, name) for name in REQUIRED_INVOICE_FIELDS
        ]
        optional_fields: list[VerifiedField] = [
            extraction.invoice.discount,
            extraction.invoice.charges,
            extraction.invoice.iban,
            extraction.invoice.payment_reference,
        ]
        for li in extraction.invoice.line_items:
            optional_fields.extend([li.description, li.quantity, li.unit_price, li.line_total, li.vat_rate])
    else:
        if extraction.bank_change_letter is None:
            return "Low"
        required_fields = [
            getattr(extraction.bank_change_letter, name) for name in REQUIRED_BANK_CHANGE_FIELDS
        ]
        optional_fields = [
            extraction.bank_change_letter.old_iban,
            extraction.bank_change_letter.effective_date,
        ]

    # Low: any required field missing, uncertain, or unverified
    if any(f.value is None or not f.verified or f.uncertain for f in required_fields):
        return "Low"

    # Medium: any check was NOT_RUN, or any present optional field is uncertain/unverified
    if any(c.status == "NOT_RUN" for c in summary.checks):
        return "Medium"
    if any(f.value is not None and (f.uncertain or not f.verified) for f in optional_fields):
        return "Medium"

    return "High"


def propose_action(extraction: VerifiedExtractionResult, summary: ChecksSummary) -> Proposal:
    """Select exactly one action and status using the strict 1. REJECTED -> 2. NEEDS REVIEW -> 3. READY TO PAY order."""
    codes = {f.code for f in summary.findings}
    confidence = _compute_confidence(extraction, summary)

    for rule_codes, action, status, reason in PRIORITY_RULES:
        if codes & rule_codes:
            return Proposal(
                proposed_action=action,
                status=status,
                reason=reason,
                confidence=confidence,
                overdue=summary.overdue,
                overdue_days=summary.overdue_days,
            )

    # Zero or negative invoice totals must never become Ready to Pay.
    if extraction.document_type == "invoice" and extraction.invoice is not None:
        total_val = parse_decimal(extraction.invoice.total.value)
        if total_val is not None and total_val <= Decimal("0"):
            return Proposal(
                proposed_action="ASK_SUPPLIER",
                status="FLAGGED",
                reason="Needs review because the total is zero or negative and cannot be paid.",
                confidence=confidence,
                overdue=summary.overdue,
                overdue_days=summary.overdue_days,
            )

    # Any skipped required check keeps the document in Needs Review (never Ready to Pay).
    _SKIPPED_LABELS = {
        "sum_of_lines_equals_subtotal": "line items could not be matched to the subtotal",
        "vat_per_rate_group": "VAT could not be calculated",
        "total_equation": "the final total could not be verified",
        "conflicting_totals": "no clear total line was found",
        "iban_check_digits": "the bank account (IBAN) could not be checked",
        "iban_trusted_match": "the bank account (IBAN) could not be verified",
        "duplicate_check": "duplicate history could not be checked",
        "future_invoice_date": "the invoice date could not be verified",
        "date_order": "the due date could not be verified",
        "overdue_label": "the overdue status could not be checked",
        "llm_instruction_guard": "the security check could not run",
    }
    skipped_checks = [c.name for c in summary.checks if c.status == "NOT_RUN"]
    if skipped_checks:
        first_reason = _SKIPPED_LABELS.get(skipped_checks[0], "a required check could not run")
        return Proposal(
            proposed_action="ASK_SUPPLIER",
            status="NEEDS_CLARIFICATION",
            reason=f"Needs review because {first_reason}.",
            confidence=confidence,
            overdue=summary.overdue,
            overdue_days=summary.overdue_days,
        )

    # Catch-all: any unexpected FAILED check keeps the document in Needs Review.
    failed_checks = [c.name for c in summary.checks if c.status == "FAILED"]
    if failed_checks:
        return Proposal(
            proposed_action="ASK_SUPPLIER",
            status="FLAGGED",
            reason=f"Needs review because check(s) did not pass: {', '.join(failed_checks)}.",
            confidence=confidence,
            overdue=summary.overdue,
            overdue_days=summary.overdue_days,
        )

    # Rule 6: Pending (new vendor with valid unused IBAN) vs Rule 7: Ready to Pay (saved vendor).
    if summary.is_new_vendor or "unknown_supplier" in codes:
        reason = "Pending: New Vendor - Not Verified — confirm via a trusted contact before approving."
    elif summary.overdue:
        reason = f"Ready to pay: all checks passed (overdue by {summary.overdue_days} days)."
    else:
        reason = "Ready to pay: all checks passed."

    return Proposal(
        proposed_action="APPROVE_FOR_PAYMENT",
        status="PENDING_APPROVAL",
        reason=reason,
        confidence=confidence,
        overdue=summary.overdue,
        overdue_days=summary.overdue_days,
    )
