"""Tests for Step 6 action priority/confidence and Step 7 approval/override rules."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from src.approval import (
    ApprovalError,
    approve_document,
    correct_field,
    override_document,
    resolve_finding,
    update_trusted_supplier_iban,
)
from src.checks import ChecksSummary, Finding
from src.db import get_document
from src.pipeline import process_document
from src.proposer import propose_action
from src.schemas import VerifiedExtractionResult, VerifiedField, VerifiedInvoiceFields


def _has_stdnum() -> bool:
    try:
        import stdnum.iban  # noqa: F401
        return True
    except ImportError:
        return False


def test_action_priority_highest_wins() -> None:
    ext = VerifiedExtractionResult(document_type="invoice", invoice=VerifiedInvoiceFields())
    summary = ChecksSummary(
        findings=[
            Finding("possible_duplicate", "medium", "duplicate", "possible dup"),
            Finding("arithmetic_mismatch", "medium", "arithmetic", "math bad"),
            Finding("confirmed_duplicate", "critical", "duplicate", "confirmed dup"),
        ]
    )
    prop = propose_action(ext, summary)
    assert prop.proposed_action == "REJECT"
    assert prop.status == "FLAGGED"
    assert prop.confidence == "Low"


def test_confidence_medium_when_check_not_run() -> None:
    from src.checks import CheckResult
    vf = lambda v: VerifiedField(value=v, evidence=v, page=1, verified=True)
    ext = VerifiedExtractionResult(
        document_type="invoice",
        invoice=VerifiedInvoiceFields(
            supplier_name=vf("A"),
            invoice_number=vf("1"),
            invoice_date=vf("2026-12-01"),
            due_date=vf("2026-12-31"),
            currency=vf("EUR"),
            subtotal=vf("10"),
            vat_amount=vf("0"),
            total=vf("10"),
        ),
    )
    summary = ChecksSummary(checks=[CheckResult("vat_per_rate_group", "NOT_RUN")])
    assert propose_action(ext, summary).confidence == "Medium"


@pytest.mark.skipif(not _has_stdnum(), reason="python-stdnum not installed")
def test_approval_rules_double_approval_and_override(
    seeded_db: Path, tmp_path: Path, sample_fake_extractor, samples_dir: Path
) -> None:
    fake = sample_fake_extractor
    outbox = tmp_path / "outbox"
    hold = tmp_path / "hold"
    as_of = date(2026, 12, 26)

    # Process normal invoice #1
    r1 = process_document(samples_dir / "01_invoice_supplier_a.pdf", db_path=seeded_db, extractor=fake, as_of=as_of)
    assert r1["status"] == "PENDING_APPROVAL"
    res = approve_document(seeded_db, r1["document_id"], user="Alice", outbox_dir=outbox, hold_dir=hold)
    assert res["new_status"] == "APPROVED_FOR_PAYMENT"
    assert (outbox / f"payment_doc_{r1['document_id']}.json").exists()

    # Double approval must fail
    with pytest.raises(ApprovalError, match="already decided"):
        approve_document(seeded_db, r1["document_id"], user="Bob", outbox_dir=outbox, hold_dir=hold)

    # Duplicate #3 -> FLAGGED, REJECT
    r3 = process_document(samples_dir / "03_duplicate_supplier_a.pdf", db_path=seeded_db, extractor=fake, as_of=as_of)
    assert r3["proposed_action"] == "REJECT"
    with pytest.raises(ApprovalError, match="PENDING_APPROVAL"):
        override_document(
            seeded_db, r3["document_id"], action="APPROVE_FOR_PAYMENT", user="Alice", reason="ignore", outbox_dir=outbox, hold_dir=hold
        )

    # Bank-change letter #5 -> can NEVER be approved for payment
    r5 = process_document(samples_dir / "05_bank_change_letter_supplier_a.pdf", db_path=seeded_db, extractor=fake, as_of=as_of)
    assert r5["document_type"] == "supplier_letter"
    with pytest.raises(ApprovalError, match="never be approved for payment"):
        override_document(
            seeded_db, r5["document_id"], action="APPROVE_FOR_PAYMENT", user="Alice", reason="try anyway", outbox_dir=outbox, hold_dir=hold
        )

    # Resolving all findings on #4 moves it to PENDING_APPROVAL and allows approval
    r4 = process_document(samples_dir / "04_bad_arithmetic_supplier_a.pdf", db_path=seeded_db, extractor=fake, as_of=as_of)
    doc4 = get_document(seeded_db, r4["document_id"])
    assert doc4 is not None
    for f in doc4["findings"]:
        resolve_finding(seeded_db, r4["document_id"], f["id"], user="Alice", note="Confirmed with supplier")
    doc4_after = get_document(seeded_db, r4["document_id"])
    assert doc4_after is not None and doc4_after["status"] == "PENDING_APPROVAL"

    # Override with same-as-proposed action must be refused
    with pytest.raises(ApprovalError, match="Use approve instead of override"):
        override_document(
            seeded_db, r4["document_id"], action="ASK_SUPPLIER", user="Alice", reason="same action", outbox_dir=outbox, hold_dir=hold
        )

    # Override requires non-empty written reason
    with pytest.raises(ApprovalError, match="reason"):
        override_document(seeded_db, r4["document_id"], action="REJECT", user="Alice", reason="   ", outbox_dir=outbox, hold_dir=hold)

    # Correction stored beside original and reruns checks
    r4b = process_document(samples_dir / "04_bad_arithmetic_supplier_a.pdf", db_path=seeded_db, extractor=fake, as_of=as_of)
    cor = correct_field(
        seeded_db, r4b["document_id"], field_path="total", new_value="605.00", user="Alice", reason="Fix typo"
    )
    assert cor["original_value"] == "655.00"
    assert cor["corrected_value"] == "605.00"


@pytest.mark.skipif(not _has_stdnum(), reason="python-stdnum not installed")
def test_trusted_iban_update_requires_known_contact_confirmation(seeded_db: Path) -> None:
    with pytest.raises(ApprovalError, match="previously known contact"):
        update_trusted_supplier_iban(
            seeded_db,
            supplier_name="Northstar Components Ltd",
            new_iban="DE53999900004444555566",
            user="Alice",
            note="Called old number",
            confirmed_known_contact=False,
        )
    res = update_trusted_supplier_iban(
        seeded_db,
        supplier_name="Northstar Components Ltd",
        new_iban="DE53999900004444555566",
        user="Alice",
        note="Verified by calling known CFO phone",
        confirmed_known_contact=True,
    )
    assert res["supplier"] == "Northstar Components Ltd"
