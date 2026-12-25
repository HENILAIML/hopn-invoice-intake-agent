"""Step 1: Document intake validation and SHA-256 fingerprinting."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

import fitz


class IntakeError(Exception):
    """Raised when an input file fails intake safety or format checks."""


@dataclass(frozen=True)
class IntakeResult:
    """Validated PDF intake metadata; does not contain extracted text or document decisions."""
    path: Path
    filename: str
    size_bytes: int
    sha256: str
    page_count: int


def compute_sha256(data: bytes) -> str:
    """Return the hex SHA-256 fingerprint of raw file bytes for duplicate detection."""
    return hashlib.sha256(data).hexdigest()


def validate_pdf_intake(
    file_path: Path,
    *,
    max_bytes: int = 20 * 1024 * 1024,
    max_pages: int = 50,
) -> IntakeResult:
    """Validate PDF by content, size, encryption, corruption, and page count."""
    path = Path(file_path)
    if not path.exists() or not path.is_file():
        raise IntakeError(f"File not found: {path}")

    raw = path.read_bytes()
    size_bytes = len(raw)
    if size_bytes == 0:
        raise IntakeError("PDF file is empty.")
    if size_bytes > max_bytes:
        raise IntakeError(
            f"PDF exceeds maximum allowed size ({size_bytes} bytes > {max_bytes} bytes)."
        )

    # Check PDF signature in the first 1024 bytes (per PDF spec).
    if b"%PDF-" not in raw[:1024]:
        raise IntakeError("File content is not a valid PDF (missing %PDF- header).")

    sha256 = compute_sha256(raw)

    try:
        doc = fitz.open(stream=raw, filetype="pdf")
    except Exception as exc:
        raise IntakeError(f"PDF is broken or unreadable: {exc}") from exc

    try:
        if doc.needs_pass:
            raise IntakeError("PDF is password-protected/encrypted.")
        if doc.page_count < 1:
            raise IntakeError("PDF contains zero pages.")
        if doc.page_count > max_pages:
            raise IntakeError(
                f"PDF exceeds maximum allowed pages ({doc.page_count} > {max_pages})."
            )
        page_count = doc.page_count
    finally:
        doc.close()

    return IntakeResult(
        path=path.resolve(),
        filename=path.name,
        size_bytes=size_bytes,
        sha256=sha256,
        page_count=page_count,
    )
