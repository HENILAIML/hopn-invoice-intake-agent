"""Tests for optional Section 4a MongoDB run logger (off and unreachable cases)."""

from __future__ import annotations

import logging

from src.config import Settings
from src.mongo_logger import MongoRunLogger


def test_mongo_logger_disabled_when_uri_empty() -> None:
    settings = Settings(mongodb_uri="")
    logger = MongoRunLogger(settings)
    assert logger.enabled is False
    stored = logger.log_run(
        document_sha256="abc",
        filename="x.pdf",
        model="m",
        prompt_version="1.0.0",
        extraction_mode="FAKE",
        raw_model_response="{}",
        validated_json={},
        verification_results={},
        findings=[],
        timing_ms=10,
        errors=[],
    )
    assert stored is False


def test_mongo_logger_unreachable_warns_and_continues(caplog) -> None:
    uri = "mongodb://secretuser:secretpass@127.0.0.1:27099/test"

    class BrokenClient:
        def __getitem__(self, name):
            raise ConnectionError(f"Cannot reach {uri}")

    settings = Settings(mongodb_uri=uri)
    ml = MongoRunLogger(settings, client=BrokenClient())
    with caplog.at_level(logging.WARNING):
        stored = ml.log_run(
            document_sha256="abc",
            filename="x.pdf",
            model="m",
            prompt_version="1.0.0",
            extraction_mode="LIVE",
            raw_model_response="{}",
            validated_json={},
            verification_results={},
            findings=[],
            timing_ms=10,
            errors=[],
        )
    assert stored is False
    assert "unavailable" in caplog.text.lower()
    assert "secretpass" not in caplog.text
    assert "[REDACTED]" in caplog.text


def test_mongo_logger_writes_record_without_secrets_or_approvers() -> None:
    inserted: list[dict] = []

    class FakeCollection:
        def insert_one(self, doc: dict) -> None:
            inserted.append(doc)

    class FakeDb:
        def __getitem__(self, name):
            return FakeCollection()

    class FakeClient:
        def __getitem__(self, name):
            return FakeDb()

    settings = Settings(gemini_api_key="MY_KEY_123456", mongodb_uri="mongodb://fake:27017")
    ml = MongoRunLogger(settings, client=FakeClient())
    stored = ml.log_run(
        document_sha256="deadbeef",
        filename="01.pdf",
        model="gemini-3.8-flash",
        prompt_version="1.0.0",
        extraction_mode="LIVE",
        raw_model_response="key leak MY_KEY_123456",
        validated_json={"document_type": "invoice"},
        verification_results={"verified": True},
        findings=[],
        timing_ms=42,
        errors=[],
    )
    assert stored is True
    assert len(inserted) == 1
    rec = inserted[0]
    assert rec["document_fingerprint"] == "deadbeef"
    assert "MY_KEY_123456" not in str(rec)
    assert "approver_name" not in rec
    assert "gemini_api_key" not in rec
    assert "mongodb_uri" not in rec


def test_mongo_logger_redacts_cluster_hostname_in_dns_error(caplog) -> None:
    uri = "mongodb+srv://demo_user:super_secret_pw@cluster99.example.mongodb.net/hopn?retryWrites=true"

    class DnsErrorClient:
        def __getitem__(self, name):
            raise RuntimeError("All nameservers failed for _mongodb._tcp.cluster99.example.mongodb.net.")

    settings = Settings(mongodb_uri=uri)
    ml = MongoRunLogger(settings, client=DnsErrorClient())
    with caplog.at_level(logging.WARNING):
        stored = ml.log_run(
            document_sha256="abc",
            filename="x.pdf",
            model="m",
            prompt_version="1.0.0",
            extraction_mode="REPLAY",
            raw_model_response="{}",
            validated_json={},
            verification_results={},
            findings=[],
            timing_ms=5,
            errors=[],
        )
    assert stored is False
    assert "cluster99.example.mongodb.net" not in caplog.text
    assert "super_secret_pw" not in caplog.text
    assert "[REDACTED]" in caplog.text
