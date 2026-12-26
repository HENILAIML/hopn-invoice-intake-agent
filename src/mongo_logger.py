"""Optional Section 4a: Append-only MongoDB processing-run data logger.

Design rules:
- SQLite remains the ONLY source of truth. Nothing ever reads decisions from MongoDB.
- Disabled cleanly when MONGODB_URI is empty.
- Short timeout prevents hanging; unreachable MongoDB logs a warning and continues.
- Never stores GEMINI_API_KEY, MONGODB_URI, or approver names.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from src.config import Settings, redact_secrets

logger = logging.getLogger(__name__)


class MongoRunLogger:
    """Append-only MongoDB logger for processing-run telemetry & analysis."""

    def __init__(
        self,
        settings: Settings,
        *,
        client: object | None = None,
        db_name: str = "hopn_intake",
        collection_name: str = "processing_runs",
    ) -> None:
        """Configure optional append-only MongoDB logger; disabled when MONGODB_URI is empty."""
        self.settings = settings
        self.enabled = bool(settings.has_mongodb_uri()) or client is not None
        self.db_name = db_name
        self.collection_name = collection_name
        self._client = client

    def _get_client(self) -> object:
        """Lazily create a short-timeout MongoClient; never raises on init without network use."""
        if self._client is not None:
            return self._client
        import pymongo

        self._client = pymongo.MongoClient(
            self.settings.mongodb_uri,
            serverSelectionTimeoutMS=2000,
            connectTimeoutMS=2000,
            socketTimeoutMS=2000,
        )
        return self._client

    def log_run(
        self,
        *,
        document_sha256: str | None,
        filename: str,
        model: str,
        prompt_version: str,
        extraction_mode: str,
        raw_model_response: str | None,
        validated_json: dict[str, Any] | None,
        verification_results: dict[str, Any] | None,
        findings: list[dict[str, Any]],
        timing_ms: int,
        errors: list[str],
    ) -> bool:
        """Append one processing-run record. Returns True if stored, False if disabled/failed."""
        if not self.enabled:
            return False

        record: dict[str, Any] = {
            "document_fingerprint": document_sha256,
            "filename": filename,
            "model": model,
            "prompt_version": prompt_version,
            "extraction_mode": extraction_mode,
            "raw_model_response": redact_secrets(raw_model_response or "", self.settings) if raw_model_response else None,
            "validated_json": validated_json,
            "verification_results": verification_results,
            "findings": findings,
            "timing_ms": timing_ms,
            "errors": [redact_secrets(e, self.settings) for e in errors],
            "recorded_at": datetime.now(timezone.utc).isoformat(),
        }

        try:
            client = self._get_client()
            collection = client[self.db_name][self.collection_name]  # type: ignore[index]
            collection.insert_one(record)
            return True
        except Exception as exc:
            # Never leak MONGODB_URI in logs or errors.
            safe_err = redact_secrets(f"{type(exc).__name__}: {exc}", self.settings)
            logger.warning("MongoDB data logger unavailable; continuing with SQLite only (%s)", safe_err)
            return False

    def check_status(self, timeout_ms: int = 1500) -> dict[str, Any]:
        """Return safe MongoDB connection status & record count without leaking URI/credentials."""
        if not self.enabled:
            return {
                "configured": False,
                "connected": False,
                "count": None,
                "message": "Off (SQLite only)",
            }
        try:
            if self._client is not None:
                client = self._client
            else:
                import pymongo

                client = pymongo.MongoClient(
                    self.settings.mongodb_uri,
                    serverSelectionTimeoutMS=timeout_ms,
                    connectTimeoutMS=timeout_ms,
                    socketTimeoutMS=timeout_ms,
                )
            client.admin.command("ping")  # type: ignore[attr-defined]
            count = client[self.db_name][self.collection_name].count_documents({})  # type: ignore[index]
            return {
                "configured": True,
                "connected": True,
                "count": int(count),
                "message": f"Connected ({count} run(s) logged)",
            }
        except Exception as exc:
            err_name = type(exc).__name__
            err_text = str(exc)
            if "TLSV1_ALERT_INTERNAL_ERROR" in err_text or "SSL handshake failed" in err_text:
                reason = "TLS blocked — check Atlas IP Access List"
            elif "NoNameservers" in err_text or "ConfigurationError" in err_name:
                reason = "DNS unreachable (offline)"
            else:
                reason = "Unavailable — using SQLite only"
            return {
                "configured": True,
                "connected": False,
                "count": None,
                "message": f"Not connected ({reason})",
            }

    def log_decision(
        self,
        *,
        document_id: int,
        filename: str,
        supplier_name: str | None,
        invoice_number: str | None,
        currency: str | None,
        total: str | None,
        iban_masked: str | None,
        final_status: str,
        final_action: str | None,
        auto_executed: bool,
        new_supplier_added: bool,
        decision_reason: str | None,
    ) -> bool:
        """Append one final decision summary to MongoDB auto_decisions (masked IBAN, zero secrets)."""
        if not self.enabled:
            return False
        record: dict[str, Any] = {
            "document_id": document_id,
            "filename": filename,
            "supplier_name": supplier_name,
            "invoice_number": invoice_number,
            "currency": currency,
            "total": total,
            "iban_masked": iban_masked,
            "final_status": final_status,
            "final_action": final_action,
            "auto_executed": auto_executed,
            "new_supplier_added": new_supplier_added,
            "decision_reason": redact_secrets(decision_reason or "", self.settings) if decision_reason else None,
            "recorded_at": datetime.now(timezone.utc).isoformat(),
        }
        try:
            client = self._get_client()
            client[self.db_name]["auto_decisions"].insert_one(record)  # type: ignore[index]
            return True
        except Exception as exc:
            safe_err = redact_secrets(f"{type(exc).__name__}: {exc}", self.settings)
            logger.warning("MongoDB decision logger unavailable; continuing with SQLite only (%s)", safe_err)
            return False
