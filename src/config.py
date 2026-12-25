"""Configuration loader for HOPn Document Intake Agent.

Reads environment variables (and optional .env file) without logging secrets.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PROMPT_VERSION = "1.1.0"

# Load .env if present, never overriding explicit environment variables.
load_dotenv(PROJECT_ROOT / ".env", override=False)


def _get_int_env(name: str, default: int, minimum: int = 1) -> int:
    """Parse an integer environment variable with a lower bound; does not mutate os.environ."""
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be an integer, got {raw!r}") from exc
    if value < minimum:
        raise ValueError(f"Environment variable {name} must be >= {minimum}, got {value}")
    return value


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings. Secrets are excluded from repr()."""

    gemini_api_key: str = field(default="", repr=False)
    gemini_model: str = "gemini-3.5-flash-lite"
    gemini_timeout_seconds: int = 60
    gemini_max_retries: int = 3
    mongodb_uri: str = field(default="", repr=False)
    demo_otp_mode: bool = False
    otp_ttl_seconds: int = 300
    otp_max_attempts: int = 3
    db_path: Path = PROJECT_ROOT / "data" / "intake.db"
    outbox_dir: Path = PROJECT_ROOT / "outbox"
    hold_dir: Path = PROJECT_ROOT / "hold_list"
    recordings_dir: Path = PROJECT_ROOT / "evaluation" / "recordings"
    max_pdf_bytes: int = 20 * 1024 * 1024  # 20 MB
    max_pdf_pages: int = 50
    prompt_version: str = PROMPT_VERSION

    @classmethod
    def from_env(
        cls,
        *,
        db_path: Path | None = None,
        outbox_dir: Path | None = None,
        hold_dir: Path | None = None,
        recordings_dir: Path | None = None,
    ) -> "Settings":
        """Build Settings from environment variables; does not validate network credentials."""
        demo_raw = os.getenv("DEMO_OTP_MODE", "").strip().lower()
        return cls(
            gemini_api_key=os.getenv("GEMINI_API_KEY", "").strip(),
            gemini_model=os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip() or "gemini-3.5-flash-lite",
            gemini_timeout_seconds=_get_int_env("GEMINI_TIMEOUT_SECONDS", 60, minimum=1),
            gemini_max_retries=_get_int_env("GEMINI_MAX_RETRIES", 3, minimum=1),
            mongodb_uri=os.getenv("MONGODB_URI", "").strip(),
            demo_otp_mode=demo_raw in ("1", "true", "yes"),
            otp_ttl_seconds=_get_int_env("OTP_TTL_SECONDS", 300, minimum=30),
            otp_max_attempts=_get_int_env("OTP_MAX_ATTEMPTS", 3, minimum=1),
            db_path=db_path or PROJECT_ROOT / "data" / "intake.db",
            outbox_dir=outbox_dir or PROJECT_ROOT / "outbox",
            hold_dir=hold_dir or PROJECT_ROOT / "hold_list",
            recordings_dir=recordings_dir or PROJECT_ROOT / "evaluation" / "recordings",
        )

    def has_gemini_key(self) -> bool:
        """Return True if a non-empty GEMINI_API_KEY is loaded (does not verify validity online)."""
        return bool(self.gemini_api_key)

    def has_mongodb_uri(self) -> bool:
        """Return True if a non-empty MONGODB_URI is loaded (does not open a network connection)."""
        return bool(self.mongodb_uri)


def _extract_mongo_sensitive_parts(uri: str) -> list[str]:
    """Extract URI, hostname, username, and password from a MongoDB URI for redaction."""
    parts: list[str] = []
    if not uri:
        return parts
    parts.append(uri)
    try:
        parsed = urlparse(uri)
        if parsed.hostname:
            parts.append(parsed.hostname)
        if parsed.password:
            parts.append(parsed.password)
        if parsed.username:
            parts.append(parsed.username)
    except Exception:
        pass
    return parts


def redact_secrets(text: str, settings: Settings | None = None) -> str:
    """Scrub known secret values (including MongoDB host/creds) before logging or saving errors."""
    if not text:
        return text
    redacted = text
    secrets_to_hide: list[str] = []
    if settings is not None:
        if settings.gemini_api_key:
            secrets_to_hide.append(settings.gemini_api_key)
        if settings.mongodb_uri:
            secrets_to_hide.extend(_extract_mongo_sensitive_parts(settings.mongodb_uri))
    env_key = os.getenv("GEMINI_API_KEY", "").strip()
    if env_key:
        secrets_to_hide.append(env_key)
    env_mongo = os.getenv("MONGODB_URI", "").strip()
    if env_mongo:
        secrets_to_hide.extend(_extract_mongo_sensitive_parts(env_mongo))
    # Redact longest strings first so full URIs are replaced cleanly before substrings.
    for secret in sorted(set(secrets_to_hide), key=len, reverse=True):
        if len(secret) >= 4:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted
