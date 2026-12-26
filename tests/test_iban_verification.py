"""Tests for two-step OTP trusted-IBAN verification, bypass refusal, and invoice recheck."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest

import cli
from src.approval import (
    ApprovalError,
    approve_document,
    override_document,
    recheck_document,
    resolve_finding,
    update_trusted_supplier_iban,
)
from src.db import connect, get_audit_log, get_document, init_db
from src.iban_verification import (
    IbanVerificationError,
    create_iban_change_challenge,
    verify_iban_change_challenge,
)
from src.pipeline import process_document
from src.schemas import ModelExtractedField, ModelExtractionResult, ModelInvoiceFields, ModelLineItem

NEW_IBAN = "DE53999900004444555566"
OLD_IBAN = "DE97999900001111222233"


def _has_stdnum() -> bool:
    try:
        import stdnum.iban  # noqa: F401
        return True
    except ImportError:
        return False


def test_demo_otp_off_by_default_refuses_challenge(seeded_db: Path, monkeypatch) -> None:
    monkeypatch.delenv("DEMO_OTP_MODE", raising=False)
    with pytest.raises(IbanVerificationError, match="Demo OTP mode is OFF"):
        create_iban_change_challenge(
            seeded_db,
            supplier_name="Northstar Components Ltd",
            new_iban=NEW_IBAN,
            user="Alice",
            note="Bank change request",
            demo_otp_mode=False,
        )


def test_missing_trusted_contact_refuses_challenge(tmp_path: Path) -> None:
    if not _has_stdnum():
        pytest.skip("python-stdnum not installed")
    db = tmp_path / "nocontact.db"
    init_db(db)
    conn = connect(db)
    try:
        conn.execute(
            """
            INSERT INTO trusted_suppliers (name, normalized_name, email, phone, trusted_iban, updated_at, updated_by)
            VALUES ('Ghost Corp', 'ghost', '', NULL, ?, '2026-12-26T00:00:00+00:00', 'seed')
            """,
            (OLD_IBAN,),
        )
    finally:
        conn.close()

    with pytest.raises(IbanVerificationError, match="No trusted contact"):
        create_iban_change_challenge(
            db,
            supplier_name="Ghost Corp",
            new_iban=NEW_IBAN,
            user="Alice",
            note="Verify",
            demo_otp_mode=True,
        )


@pytest.mark.skipif(not _has_stdnum(), reason="python-stdnum not installed")
def test_otp_wrong_lockout_expired_and_no_plaintext_stored(seeded_db: Path) -> None:
    ch = create_iban_change_challenge(
        seeded_db,
        supplier_name="Northstar Components Ltd",
        new_iban=NEW_IBAN,
        user="Alice",
        note="Verify via CFO phone",
        demo_otp_mode=True,
        max_attempts=3,
    )
    otp = ch["demo_otp"]
    wrong = "000000" if otp != "000000" else "999999"

    # Plaintext OTP must never be stored in DB or audit log
    conn = connect(seeded_db)
    try:
        row = dict(conn.execute("SELECT * FROM iban_change_challenges WHERE id = ?", (ch["challenge_id"],)).fetchone())
        assert otp not in str(row)
        assert row["otp_hash"] != otp
    finally:
        conn.close()

    # 3 wrong attempts lock the challenge
    with pytest.raises(IbanVerificationError, match="2 attempt"):
        verify_iban_change_challenge(seeded_db, challenge_id=ch["challenge_id"], otp=wrong, user="Alice")
    with pytest.raises(IbanVerificationError, match="1 attempt"):
        verify_iban_change_challenge(seeded_db, challenge_id=ch["challenge_id"], otp=wrong, user="Alice")
    with pytest.raises(IbanVerificationError, match="LOCKED"):
        verify_iban_change_challenge(seeded_db, challenge_id=ch["challenge_id"], otp=wrong, user="Alice")
    # Even the right OTP fails once locked
    with pytest.raises(IbanVerificationError, match="LOCKED"):
        verify_iban_change_challenge(seeded_db, challenge_id=ch["challenge_id"], otp=otp, user="Alice")

    # Expired challenge fails
    ch2 = create_iban_change_challenge(
        seeded_db,
        supplier_name="Northstar Components Ltd",
        new_iban=NEW_IBAN,
        user="Alice",
        note="Expiry test",
        demo_otp_mode=True,
    )
    past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    conn = connect(seeded_db)
    try:
        conn.execute("UPDATE iban_change_challenges SET expires_at = ? WHERE id = ?", (past, ch2["challenge_id"]))
    finally:
        conn.close()
    with pytest.raises(IbanVerificationError, match="expired"):
        verify_iban_change_challenge(seeded_db, challenge_id=ch2["challenge_id"], otp=ch2["demo_otp"], user="Alice")

    events = [e["event_type"] for e in get_audit_log(seeded_db)]
    assert "IBAN_OTP_FAILED" in events
    assert "IBAN_OTP_LOCKED" in events
    assert "IBAN_OTP_EXPIRED" in events
    # Never log full IBANs or plaintext OTP in audit_log
    audit_blob = str(get_audit_log(seeded_db))
    assert NEW_IBAN not in audit_blob
    assert OLD_IBAN not in audit_blob
    assert otp not in audit_blob


@pytest.mark.skipif(not _has_stdnum(), reason="python-stdnum not installed")
def test_iban_mismatch_cannot_be_paid_by_note_alone_needs_otp_and_recheck(
    seeded_db: Path, tmp_path: Path, sample_fake_extractor
) -> None:
    import fitz

    # Create a valid invoice using NEW_IBAN (which differs from trusted OLD_IBAN)
    pdf_path = tmp_path / "new_iban_inv.pdf"
    doc = fitz.open()
    page = doc.new_page()
    lines = [
        "INVOICE",
        "Supplier: Northstar Components Ltd",
        "Invoice Number: INV-IBAN-CHG",
        "Invoice Date: 2026-12-10",
        "Due Date: 2027-01-10",
        "Currency: EUR",
        f"IBAN: {NEW_IBAN}",
        "Item x 1 @ 100.00 = 100.00 VAT 21%",
        "Subtotal: EUR 100.00",
        "VAT (21%): EUR 21.00",
        "Total: EUR 121.00",
    ]
    y = 72
    for ln in lines:
        page.insert_text((50, y), ln, fontsize=10)
        y += 18
    doc.save(str(pdf_path))
    doc.close()

    def _f(val, q):
        return ModelExtractedField(value=val, evidence=q, page=1)

    ext = ModelExtractionResult(
        document_type="invoice",
        document_type_evidence="INVOICE",
        document_type_page=1,
        invoice=ModelInvoiceFields(
            supplier_name=_f("Northstar Components Ltd", "Supplier: Northstar Components Ltd"),
            invoice_number=_f("INV-IBAN-CHG", "Invoice Number: INV-IBAN-CHG"),
            invoice_date=_f("2026-12-10", "Invoice Date: 2026-12-10"),
            due_date=_f("2027-01-10", "Due Date: 2027-01-10"),
            currency=_f("EUR", "Currency: EUR"),
            iban=_f(NEW_IBAN, f"IBAN: {NEW_IBAN}"),
            subtotal=_f("100.00", "Subtotal: EUR 100.00"),
            vat_amount=_f("21.00", "VAT (21%): EUR 21.00"),
            total=_f("121.00", "Total: EUR 121.00"),
            line_items=[
                ModelLineItem(
                    description=_f("Item", "Item"),
                    quantity=_f("1", "x 1"),
                    unit_price=_f("100.00", "@ 100.00"),
                    line_total=_f("100.00", "= 100.00"),
                    vat_rate=_f("21%", "VAT 21%"),
                )
            ],
        ),
    )

    from src.config import PROMPT_VERSION
    from src.extractor import ExtractionOutput, make_recording_key

    class _SimpleFakeExtractor:
        mode = "FAKE"
        model = "fake-test-model"
        prompt_version = PROMPT_VERSION

        def extract(self, visible_text: str) -> ExtractionOutput:
            return ExtractionOutput(
                parsed=ext,
                raw_text=ext.model_dump_json(),
                model=self.model,
                prompt_version=self.prompt_version,
                recording_key=make_recording_key(visible_text, self.model, self.prompt_version),
                mode=self.mode,
                elapsed_ms=1,
                attempts=1,
            )

    res = process_document(pdf_path, db_path=seeded_db, extractor=_SimpleFakeExtractor(), as_of=date(2026, 12, 26))
    assert res["status"] == "FLAGGED"
    assert res["proposed_action"] == "FLAG_AS_SUSPICIOUS"
    doc_id = res["document_id"]

    # Trying to resolve iban_mismatch with a note alone MUST fail
    doc_row = get_document(seeded_db, doc_id)
    assert doc_row is not None
    mismatch = next(f for f in doc_row["findings"] if f["code"] == "iban_mismatch")
    with pytest.raises(ApprovalError, match="cannot be resolved by a note alone"):
        resolve_finding(seeded_db, doc_id, mismatch["id"], user="Alice", note="Looks fine to me")

    # Direct single-step bypass MUST fail
    with pytest.raises(ApprovalError, match="disabled"):
        update_trusted_supplier_iban(
            seeded_db,
            supplier_name="Northstar Components Ltd",
            new_iban=NEW_IBAN,
            user="Alice",
            note="bypass attempt",
            confirmed_known_contact=True,
        )

    # Override APPROVE_FOR_PAYMENT MUST fail
    outbox = tmp_path / "outbox"
    hold = tmp_path / "hold"
    with pytest.raises(ApprovalError, match="PENDING_APPROVAL"):
        override_document(seeded_db, doc_id, action="APPROVE_FOR_PAYMENT", user="Alice", reason="pay", outbox_dir=outbox, hold_dir=hold)

    # Complete genuine two-step OTP update (demo mode ON)
    ch = create_iban_change_challenge(
        seeded_db,
        supplier_name="Northstar Components Ltd",
        new_iban=NEW_IBAN,
        user="Alice",
        note="Confirmed via known phone",
        demo_otp_mode=True,
    )
    verify_iban_change_challenge(seeded_db, challenge_id=ch["challenge_id"], otp=ch["demo_otp"], user="Alice")

    # Reusing verified challenge MUST fail
    with pytest.raises(IbanVerificationError, match="no longer active"):
        verify_iban_change_challenge(seeded_db, challenge_id=ch["challenge_id"], otp=ch["demo_otp"], user="Alice")

    # Recheck clears iban_mismatch and transitions invoice to PENDING_APPROVAL
    rch = recheck_document(seeded_db, doc_id, user="Alice")
    assert rch["new_status"] == "PENDING_APPROVAL"
    assert rch["new_proposed_action"] == "APPROVE_FOR_PAYMENT"
    assert "iban_mismatch" not in rch["findings"]

    # Now human approval succeeds and writes mock payment file
    app = approve_document(seeded_db, doc_id, user="Alice", outbox_dir=outbox, hold_dir=hold)
    assert app["new_status"] == "APPROVED"
    assert (outbox / f"payment_doc_{doc_id}.json").exists()


@pytest.mark.skipif(not _has_stdnum(), reason="python-stdnum not installed")
def test_cli_update_iban_cannot_bypass_otp(seeded_db: Path, monkeypatch, capsys) -> None:
    # With DEMO_OTP_MODE off (default), CLI update-iban refuses
    monkeypatch.delenv("DEMO_OTP_MODE", raising=False)
    rc = cli.main(["--db", str(seeded_db), "update-iban", "--supplier", "Northstar Components Ltd", "--iban", NEW_IBAN, "--user", "Alice", "--note", "try"])
    assert rc == 1
    assert "Demo OTP mode is OFF" in capsys.readouterr().err

    # With DEMO_OTP_MODE=true and wrong OTP, CLI update-iban refuses
    monkeypatch.setenv("DEMO_OTP_MODE", "true")
    rc2 = cli.main(["--db", str(seeded_db), "update-iban", "--supplier", "Northstar Components Ltd", "--iban", NEW_IBAN, "--user", "Alice", "--note", "try", "--otp", "0000000"])
    assert rc2 == 1
    assert "Invalid OTP" in capsys.readouterr().err


@pytest.mark.skipif(not _has_stdnum(), reason="python-stdnum not installed")
def test_iban_change_accepts_email_and_phone_for_otp(seeded_db: Path) -> None:
    # Invalid email or short phone refused cleanly
    with pytest.raises(IbanVerificationError, match="Invalid email"):
        create_iban_change_challenge(
            seeded_db,
            supplier_name="Northstar Components Ltd",
            new_iban=NEW_IBAN,
            user="Alice",
            note="verify",
            demo_otp_mode=True,
            channel="both",
            email="not-an-email",
            phone="+31-20-555-0199",
        )
    with pytest.raises(IbanVerificationError, match="Invalid phone"):
        create_iban_change_challenge(
            seeded_db,
            supplier_name="Northstar Components Ltd",
            new_iban=NEW_IBAN,
            user="Alice",
            note="verify",
            demo_otp_mode=True,
            channel="both",
            email="ap@northstar.example",
            phone="123",
        )

    # Valid email + phone with channel='both' stores both contacts and verifies OTP
    ch = create_iban_change_challenge(
        seeded_db,
        supplier_name="Northstar Components Ltd",
        new_iban=NEW_IBAN,
        user="Alice",
        note="Verified email and phone",
        demo_otp_mode=True,
        channel="both",
        email="finance@northstar.example",
        phone="+31 20 555 0199",
    )
    assert ch["contact_channel"] == "both"
    assert "finance@northstar.example" in ch["trusted_contact"]
    assert "+31 20 555 0199" in ch["trusted_contact"]
    res = verify_iban_change_challenge(
        seeded_db, challenge_id=ch["challenge_id"], otp=ch["demo_otp"], user="Alice"
    )
    assert res["new_iban_masked"] != ch["old_iban_masked"]
