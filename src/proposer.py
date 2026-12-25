"""Step 6: Action proposer (priority table, reason, confidence).

Proposes exactly ONE action per document strictly in Python.
The LLM never proposes, chooses, or sets an action or status.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from src.checks import ChecksSummary
from src.schemas import (
    REQUIRED_BANK_CHANGE_FIELDS,
    REQUIRED_INVOICE_FIELDS,
    VerifiedExtractionResult,
    VerifiedField,
)

# Priority order matching Section 7 of the specification (highest row wins).
PRIORITY_RULES: list[tuple[set[str], str, str, str]] = [
    (
        {"confirmed_duplicate"},
        "REJECT",
        "FLAGGED",
        "Proposed REJECT because this document is a confirmed duplicate of an earlier document.",
    ),
    (
        {"bank_change_announced", "iban_mismatch", "invalid_iban"},
        "FLAG_AS_SUSPICIOUS",
        "FLAGGED",
        "Proposed FLAG_AS_SUSPICIOUS to verify bank details through a previously known supplier contact.",
    ),
    (
        {"hidden_text", "instruction_to_reader"},
        "FLAG_AS_SUSPICIOUS",
        "FLAGGED",
        "Proposed FLAG_AS_SUSPICIOUS because hidden text or an instruction to the reader was detected.",
    ),
    (
        {"unknown_supplier", "no_trusted_iban"},
        "FLAG_AS_SUSPICIOUS",
        "FLAGGED",
        "Proposed FLAG_AS_SUSPICIOUS because the supplier is unknown or has no trusted IBAN on file.",
    ),
    (
        {
            "arithmetic_mismatch",
            "bad_date_order",
            "future_invoice_date",
            "credit_note_or_negative",
            "mixed_currencies",
            "non_two_decimal_currency",
        },
        "ASK_SUPPLIER",
        "FLAGGED",
        "Proposed ASK_SUPPLIER because document amounts, currencies, or dates failed deterministic checks.",
    ),
    (
        {"possible_duplicate"},
        "ASK_SUPPLIER",
        "FLAGGED",
        "Proposed ASK_SUPPLIER because a possible duplicate invoice was found with a different number.",
    ),
    (
        {
            "missing_required_field",
            "uncertain_required_field",
            "unverified_required_field",
            "unknown_document_type",
        },
        "ASK_SUPPLIER",
        "NEEDS_CLARIFICATION",
        "Proposed ASK_SUPPLIER because required fields are missing, uncertain, or unverified.",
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
    """Select exactly one action and status using the strict priority table."""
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

    if summary.overdue:
        reason = (
            f"Proposed APPROVE_FOR_PAYMENT because all checks passed; note invoice is "
            f"overdue by {summary.overdue_days} day(s)."
        )
    else:
        reason = "Proposed APPROVE_FOR_PAYMENT because all required fields are verified and all checks passed."

    return Proposal(
        proposed_action="APPROVE_FOR_PAYMENT",
        status="PENDING_APPROVAL",
        reason=reason,
        confidence=confidence,
        overdue=summary.overdue,
        overdue_days=summary.overdue_days,
    )
