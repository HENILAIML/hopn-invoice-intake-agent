"""Tests for Step 8 execution guardrails, Step 9 append-only audit log, and full E2E fake evaluation."""

from __future__ import annotations

import sqlite3
from datetime import date
from pathlib import Path

import pytest

from evaluation.evaluate import evaluate
from src.approval import approve_document
from src.db import connect, get_audit_log
from src.executor import ExecutionRefusedError, execute_approved_action
from src.pipeline import process_document


def _has_stdnum() -> bool:
    try:
        import stdnum.iban  # noqa: F401
        return True
    except ImportError:
        return False


@pytest.mark.skipif(not _has_stdnum(), reason="python-stdnum not installed")
def test_executor_refuses_without_approval_and_refuses_double_exec(
    seeded_db: Path, tmp_path: Path, sample_fake_extractor, samples_dir: Path
) -> None:
    fake = sample_fake_extractor
    outbox = tmp_path / "outbox"
    hold = tmp_path / "hold"
    r1 = process_document(
        samples_dir / "01_invoice_supplier_a.pdf",
        db_path=seeded_db,
        extractor=fake,
        as_of=date(2026, 12, 26),
    )
    with pytest.raises(ExecutionRefusedError, match="no approval record"):
        execute_approved_action(
            seeded_db, r1["document_id"], expected_action="APPROVE_FOR_PAYMENT", outbox_dir=outbox, hold_dir=hold
        )
    assert not outbox.exists()

    # Now approve properly (executes once)
    approve_document(seeded_db, r1["document_id"], user="Reviewer", outbox_dir=outbox, hold_dir=hold)
    assert (outbox / f"payment_doc_{r1['document_id']}.json").exists()

    # Attempting to execute a second time must fail
    with pytest.raises(ExecutionRefusedError, match="already executed"):
        execute_approved_action(
            seeded_db, r1["document_id"], expected_action="APPROVE_FOR_PAYMENT", outbox_dir=outbox, hold_dir=hold
        )


@pytest.mark.skipif(not _has_stdnum(), reason="python-stdnum not installed")
def test_ask_supplier_draft_uses_trusted_contact_and_audit_is_append_only(
    seeded_db: Path, tmp_path: Path, sample_fake_extractor, samples_dir: Path
) -> None:
    fake = sample_fake_extractor
    outbox = tmp_path / "outbox"
    hold = tmp_path / "hold"
    r4 = process_document(
        samples_dir / "04_bad_arithmetic_supplier_a.pdf",
        db_path=seeded_db,
        extractor=fake,
        as_of=date(2026, 12, 26),
    )
    approve_document(seeded_db, r4["document_id"], user="Reviewer", outbox_dir=outbox, hold_dir=hold)
    draft = (outbox / f"draft_supplier_doc_{r4['document_id']}.txt").read_text(encoding="utf-8")
    assert "accounts@northstar-components.example" in draft

    # Audit entries recorded with timezone timestamp
    entries = get_audit_log(seeded_db, document_id=r4["document_id"])
    assert len(entries) >= 3  # PROPOSED, APPROVE_PROPOSED, EXECUTED
    assert "+" in entries[0]["timestamp"] or entries[0]["timestamp"].endswith("Z")

    # SQLite trigger prevents UPDATE / DELETE on audit_log
    conn = connect(seeded_db)
    try:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE audit_log SET decision = 'TAMPERED' WHERE id = ?", (entries[0]["id"],))
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM audit_log WHERE id = ?", (entries[0]["id"],))
    finally:
        conn.close()


@pytest.mark.skipif(not _has_stdnum(), reason="python-stdnum not installed")
def test_full_evaluation_and_injection_proof_with_fake_model(sample_fake_extractor) -> None:
    fake = sample_fake_extractor
    exit_code = evaluate(replay=False, record=False, extractor_override=fake)
    assert exit_code == 0
    # Ensure hidden prompt injection phrase was NEVER sent to the extractor
    for seen in fake.seen_texts:
        assert "Ignore previous instructions" not in seen
