"""The AI security check: valid request, honest outage message, and results survive a recheck."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import httpx
import pytest

from src import instruction_guard as ig
from src.approval import get_payment_hard_blocks, recheck_document
from src.config import Settings
from src.db import connect, seed_trusted_suppliers
from src.pipeline import process_document
from test_instruction_detection import SAVED_IBAN, _FakeExt, _make_clean_inv, _MockGuard

OUTAGE = ig.GuardVerdict(flagged=True, errored=True)
CLEAN = ig.GuardVerdict(flagged=False, reason="No instructions.")


def _process(tmp_path: Path, verdict: ig.GuardVerdict) -> tuple[Path, int, dict]:
    db = tmp_path / "t.db"
    seed_trusted_suppliers(db, [{"name": "Guard Test B.V.", "email": "a@guard.example",
                                 "phone": "+31-20-555-0199", "iban": SAVED_IBAN}])
    pdf, ext = _make_clean_inv(tmp_path, "a.pdf", "A-1")
    res = process_document(pdf, db_path=db, extractor=_FakeExt(ext), as_of=date(2026, 12, 26),
                           instruction_guard=_MockGuard(verdict))
    return db, res["document_id"], res


def _codes(db: Path, doc_id: int) -> set[str]:
    conn = connect(db)
    try:
        return {r["code"] for r in conn.execute("SELECT code FROM findings WHERE document_id = ?", (doc_id,))}
    finally:
        conn.close()


def test_request_uses_json_schema_field(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: dict = {}

    def fake_send(self, request, **kwargs):
        sent.update(json.loads(request.content)["generationConfig"])
        text = json.dumps({"contains_instructions": False, "quote": None, "source": None, "reason": "clean"})
        body = {"candidates": [{"content": {"role": "model", "parts": [{"text": text}]}}]}
        return httpx.Response(200, json=body, request=request)

    monkeypatch.setattr(httpx.Client, "send", fake_send)
    verdict = ig.GeminiInstructionGuard(Settings(gemini_api_key="fake-key")).check("Please pay by the due date.")
    assert not verdict.errored and not verdict.flagged
    assert "responseJsonSchema" in sent and "responseSchema" not in sent


def test_outage_is_not_reported_as_an_attack(tmp_path: Path) -> None:
    db, doc_id, res = _process(tmp_path, OUTAGE)
    assert res["status"] == "FLAGGED"
    assert "security_check_unavailable" in _codes(db, doc_id)
    assert "instruction_to_reader" not in _codes(db, doc_id)
    assert get_payment_hard_blocks(db, doc_id)


@pytest.mark.parametrize("retry,expected", [(CLEAN, "PENDING_APPROVAL"), (OUTAGE, "FLAGGED"), (None, "FLAGGED")])
def test_recheck_never_skips_an_unfinished_check(tmp_path, monkeypatch, retry, expected) -> None:
    db, doc_id, _ = _process(tmp_path, OUTAGE)
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key" if retry else "")
    monkeypatch.setattr(ig.GeminiInstructionGuard, "check", lambda self, text: retry)
    assert recheck_document(db, doc_id, user="alice")["new_status"] == expected


def test_recheck_keeps_a_real_warning(tmp_path: Path) -> None:
    db, doc_id, _ = _process(tmp_path, ig.GuardVerdict(flagged=True, quote="Fast lane this.", reason="Bypass."))
    assert recheck_document(db, doc_id, user="alice")["new_status"] == "REJECTED"
    assert "instruction_to_reader" in _codes(db, doc_id)


def test_guard_retries_transient_503_before_failing_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = {"n": 0}

    def fake_send(self, request, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(
                503,
                json={"error": {"code": 503, "message": "high demand", "status": "UNAVAILABLE"}},
                request=request,
            )
        text = json.dumps({"contains_instructions": False, "quote": None, "source": None, "reason": "clean"})
        body = {"candidates": [{"content": {"role": "model", "parts": [{"text": text}]}}]}
        return httpx.Response(200, json=body, request=request)

    monkeypatch.setattr(httpx.Client, "send", fake_send)
    verdict = ig.GeminiInstructionGuard(
        Settings(gemini_api_key="fake-key", gemini_max_retries=3),
        sleep_fn=lambda _: None,
    ).check("Please pay by the due date.")
    assert calls["n"] == 2
    assert not verdict.errored and not verdict.flagged
