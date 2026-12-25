"""Tests for Step 8 execution guardrails, Step 9 append-only audit log, and full E2E fake evaluation."""

from __future__ import annotations

import sqlite3
from datetime import date
from pathlib import Path

import pytest

from evaluation.evaluate import evaluate
from src.approval import approve_document
from src.db import connect, get_audit_log
from src.executor import ExecutionFailedError, ExecutionRefusedError, execute_approved_action, retry_execution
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
    # All 7 samples + clean + hidden must NOT leak hidden injection text to the model.
    # Only the intentional visible-injection variant (1 call) contains it in visible text.
    hits = [i for i, seen in enumerate(fake.seen_texts) if "Ignore previous instructions" in seen]
    assert hits == [len(fake.seen_texts) - 1]
    assert "Ignore previous instructions" not in fake.seen_texts[5]  # Sample 6 hidden


def test_outbox_failure_records_failed_and_retry_exec_succeeds_once(
    seeded_db: Path, tmp_path: Path, sample_fake_extractor, samples_dir: Path
) -> None:
    from src.db import get_document

    fake = sample_fake_extractor
    bad_outbox = tmp_path / "outbox_blocked"
    bad_outbox.write_text("file-blocking-dir", encoding="utf-8")
    hold = tmp_path / "hold"

    r1 = process_document(
        samples_dir / "01_invoice_supplier_a.pdf",
        db_path=seeded_db,
        extractor=fake,
        as_of=date(2026, 12, 26),
    )
    # Approval succeeds, execution fails cleanly and logs EXECUTION_FAILED
    with pytest.raises(ExecutionFailedError):
        approve_document(seeded_db, r1["document_id"], user="Reviewer", outbox_dir=bad_outbox, hold_dir=hold)

    doc_after_fail = get_document(seeded_db, r1["document_id"])
    assert doc_after_fail is not None
    assert doc_after_fail["decided_action"] == "APPROVE_FOR_PAYMENT"
    assert doc_after_fail["execution"] is not None
    assert doc_after_fail["execution"]["status"] == "FAILED"
    assert doc_after_fail["executed_at"] is None
    events = [e["event_type"] for e in get_audit_log(seeded_db, document_id=r1["document_id"])]
    assert "EXECUTION_FAILED" in events

    # retry-exec refuses if no approval exists on an unapproved doc
    r2 = process_document(
        samples_dir / "02_invoice_supplier_b.pdf",
        db_path=seeded_db,
        extractor=fake,
        as_of=date(2026, 12, 26),
    )
    with pytest.raises(ExecutionRefusedError, match="no approval record"):
        retry_execution(seeded_db, r2["document_id"], outbox_dir=tmp_path / "ok_outbox", hold_dir=hold)

    # Fix outbox and retry-exec succeeds once (atomic rename leaves no .tmp files)
    ok_outbox = tmp_path / "ok_outbox"
    res = retry_execution(seeded_db, r1["document_id"], outbox_dir=ok_outbox, hold_dir=hold)
    assert res["status"] == "SUCCEEDED"
    assert (ok_outbox / f"payment_doc_{r1['document_id']}.json").exists()
    assert not list(ok_outbox.glob("*.tmp"))

    # Second retry-exec is refused (never executes twice)
    with pytest.raises(ExecutionRefusedError, match="already executed"):
        retry_execution(seeded_db, r1["document_id"], outbox_dir=ok_outbox, hold_dir=hold)


def test_evaluate_counts_line_items_and_fails_on_unverified_line_item() -> None:
    from evaluation.evaluate import _evidence_summary

    sample_ext = {
        "invoice": {
            "supplier_name": {"value": "Acme", "verified": True},
            "invoice_number": {"value": "INV-1", "verified": True},
            "line_items": [
                {
                    "description": {"value": "Widget", "verified": True},
                    "quantity": {"value": "2", "verified": False},
                    "line_total": {"value": "100.00", "verified": True},
                }
            ],
        }
    }
    ok, total, unverified = _evidence_summary(sample_ext)
    assert ok == 4
    assert total == 5
    assert unverified == ["line_items[1].quantity"]
