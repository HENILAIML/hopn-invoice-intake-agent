"""Secure local Flask review UI for HOPn Document Intake Agent (Tier 2).

What it does:
- Serves a login-protected, role-gated review UI on 127.0.0.1 (debug=False).
- Lets viewers inspect documents, masked evidence, checks, findings, redacted PDF
  page previews with field bounding-box highlights, and the append-only audit log.
- Lets approvers upload one PDF at a time, resolve non-IBAN-mismatch findings,
  record corrections beside originals, recheck documents, approve/override actions,
  retry FAILED executions, and run the document-linked two-step OTP IBAN change flow.

What it does NOT do:
- Does NOT write directly to SQLite (every mutation delegates to src/ pipeline modules).
- Does NOT allow typing a new IBAN manually in the change form (always read from the
  document's verified extracted field).
- Does NOT bypass CSRF, role checks, demo-OTP default-off guard, or backend approval rules.
- Does NOT send real SMS/email OTPs and is NOT production-ready (local assessment UI only).

Important safety limits:
- Login rate limiting is in-memory per process (resets on restart).
- PDF previews hide any page containing raster images or any text that remains IBAN-shaped
  after redaction.
- Never run with debug=True or bind publicly without a proper production WSGI stack, HTTPS,
  and real identity provider.
"""

from __future__ import annotations

import argparse
import csv
import getpass
import io
import json
import logging
import os
import re
import secrets
import tempfile
import time
import uuid
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from functools import wraps
from pathlib import Path
from typing import Any, Callable

import fitz
from flask import (
    Flask,
    Response,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.security import check_password_hash, generate_password_hash

from src.approval import (
    ALLOWED_ACTIONS,
    ApprovalError,
    add_trusted_supplier,
    approve_document,
    correct_field,
    decide_document_override,
    delete_all_documents,
    delete_document_record,
    extract_all_editable_values,
    get_missing_payment_fields,
    get_payment_hard_blocks,
    get_ready_override_blocks,
    has_existing_payment_instruction,
    is_payment_verified,
    move_to_ready_to_pay,
    override_document,
    recheck_document,
    reopen_document,
    resolve_finding,
    update_document_fields_override,
    verify_new_vendor_and_approve,
)
from src.checks import mask_iban, mask_ibans_in_text, normalize_iban
from src.config import PROJECT_ROOT, Settings, redact_secrets
from src.db import (
    connect,
    get_audit_log,
    get_document,
    get_trusted_suppliers,
    init_db,
    list_documents,
    seed_trusted_suppliers,
    set_document_display_name,
)
from src.executor import ExecutionFailedError, ExecutionRefusedError, retry_execution
from src.extractor import GeminiExtractor, ReplayExtractor
from src.iban_verification import (
    IbanVerificationError,
    create_iban_change_challenge,
    get_iban_challenge,
    verify_iban_change_challenge,
)
from src.mongo_logger import MongoRunLogger
from src.pipeline import process_document

logger = logging.getLogger(__name__)

_IBAN_ANY_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ \u00a0]?[A-Z0-9]{4}){2,7}(?:[ \u00a0]?[A-Z0-9]{1,4})?\b")
_MAX_LOGIN_FAILURES = 5
_LOGIN_WINDOW_SECONDS = 300
_EXPECTED_FILE = PROJECT_ROOT / "documents" / "samples" / "expected_results.json"


def _load_users_from_env() -> dict[str, dict[str, str]]:
    """Load login accounts from environment variable password hashes (never plaintext in code)."""
    users: dict[str, dict[str, str]] = {}
    app_user = os.getenv("WEB_APPROVER_USER", "approver").strip() or "approver"
    app_hash = os.getenv("WEB_APPROVER_PASSWORD_HASH", "").strip()
    if app_hash:
        users[app_user] = {"password_hash": app_hash, "role": "approver"}

    view_user = os.getenv("WEB_VIEWER_USER", "viewer").strip() or "viewer"
    view_hash = os.getenv("WEB_VIEWER_PASSWORD_HASH", "").strip()
    if view_hash:
        users[view_user] = {"password_hash": view_hash, "role": "viewer"}
    return users


def _seed_defaults_if_present(db_path: Path) -> None:
    """Initialize SQLite schema and idempotently seed fictional suppliers if available."""
    init_db(db_path)
    if _EXPECTED_FILE.exists():
        data = json.loads(_EXPECTED_FILE.read_text(encoding="utf-8"))
        suppliers = data.get("trusted_suppliers", [])
        if suppliers:
            seed_trusted_suppliers(db_path, suppliers)


def _extract_verified_iban_from_doc(doc: dict[str, Any]) -> tuple[str | None, str | None, str | None]:
    """Return (supplier_name, verified_iban_value, field_label) from a document's verified extraction.

    Returns (supplier_name, None, None) if no verified extracted IBAN exists. Never accepts user input.
    """
    ext_raw = doc.get("verified_extraction_json")
    if not ext_raw:
        return doc.get("supplier_name"), None, None
    ext = json.loads(ext_raw)
    if ext.get("document_type") == "supplier_letter":
        sec = ext.get("bank_change_letter") or {}
        fld = sec.get("new_iban") or {}
        sup = (sec.get("supplier_name") or {}).get("value") or doc.get("supplier_name")
        if fld.get("verified") and fld.get("value"):
            return sup, str(fld["value"]), "bank_change_letter.new_iban"
        return sup, None, None
    if ext.get("document_type") == "invoice":
        sec = ext.get("invoice") or {}
        fld = sec.get("iban") or {}
        sup = (sec.get("supplier_name") or {}).get("value") or doc.get("supplier_name")
        if fld.get("verified") and fld.get("value"):
            return sup, str(fld["value"]), "invoice.iban"
        return sup, None, None
    return doc.get("supplier_name"), None, None


def _collect_field_map(ext: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten top-level and line-item extracted fields with masked display values and quotes."""
    rows: list[dict[str, Any]] = []
    sec = ext.get("invoice") or ext.get("bank_change_letter") or {}
    for key, val in sec.items():
        if key == "line_items" and isinstance(val, list):
            for idx, item in enumerate(val, start=1):
                if not isinstance(item, dict):
                    continue
                for lk, lval in item.items():
                    if isinstance(lval, dict) and lval.get("value") is not None:
                        rows.append(
                            {
                                "key": f"line_items.{idx}.{lk}",
                                "label": f"Line {idx} {lk}",
                                "value": mask_ibans_in_text(str(lval["value"])),
                                "evidence": mask_ibans_in_text(str(lval.get("evidence") or "")),
                                "page": lval.get("page"),
                                "location": lval.get("location"),
                                "verified": bool(lval.get("verified")),
                                "uncertain": bool(lval.get("uncertain")),
                                "note": mask_ibans_in_text(str(lval.get("verification_note") or lval.get("uncertainty_reason") or "")),
                                "is_iban": "iban" in lk.lower(),
                            }
                        )
            continue
        if isinstance(val, dict) and val.get("value") is not None:
            is_iban = "iban" in key.lower()
            rows.append(
                {
                    "key": key,
                    "label": key,
                    "value": mask_iban(str(val["value"])) if is_iban else mask_ibans_in_text(str(val["value"])),
                    "evidence": mask_ibans_in_text(str(val.get("evidence") or "")),
                    "page": val.get("page"),
                    "location": val.get("location"),
                    "verified": bool(val.get("verified")),
                    "uncertain": bool(val.get("uncertain")),
                    "note": mask_ibans_in_text(str(val.get("verification_note") or val.get("uncertainty_reason") or "")),
                    "is_iban": is_iban,
                }
            )
    return rows


def _find_highlight_box(ext: dict[str, Any], field_key: str, page_num: int) -> tuple[list[float] | None, bool]:
    """Return (bbox, is_iban_field) for a field key on the requested page, if available."""
    if not field_key:
        return None, False
    sec = ext.get("invoice") or ext.get("bank_change_letter") or {}
    if field_key.startswith("line_items."):
        parts = field_key.split(".")
        if len(parts) == 3 and parts[1].isdigit():
            idx = int(parts[1]) - 1
            items = sec.get("line_items") or []
            if 0 <= idx < len(items):
                fld = items[idx].get(parts[2])
                if isinstance(fld, dict) and fld.get("page") == page_num:
                    return fld.get("location"), "iban" in parts[2].lower()
        return None, False
    fld = sec.get(field_key)
    if isinstance(fld, dict) and fld.get("page") == page_num:
        return fld.get("location"), "iban" in field_key.lower()
    return None, False


def _render_redacted_preview_png(
    pdf_path: Path,
    *,
    page_num: int,
    known_ibans: list[str],
    highlight_box: list[float] | None = None,
    highlight_is_iban: bool = False,
) -> bytes:
    """Render one PDF page to PNG with all IBAN text permanently blacked out in memory.

    Refuses (raises ValueError) if the page contains raster images (cannot guarantee text
    redaction) or if any IBAN-shaped text remains extractable after applying redactions.
    Never modifies the original PDF on disk.
    """
    if not pdf_path.exists():
        raise ValueError("Source PDF file is not available for preview.")

    doc = fitz.open(str(pdf_path))
    try:
        if doc.needs_pass or page_num < 1 or page_num > doc.page_count:
            raise ValueError("Requested PDF page cannot be previewed.")
        page = doc[page_num - 1]

        # Fail closed on raster images because embedded image text cannot be safely redacted here.
        if page.get_images():
            raise ValueError("Preview hidden: page contains embedded images that cannot be reliably redacted.")

        page_text = page.get_text("text") or ""
        targets: set[str] = set()
        for raw in known_ibans:
            norm = normalize_iban(raw)
            if norm:
                targets.add(norm)
        for match in _IBAN_ANY_RE.findall(page_text):
            compact = normalize_iban(match)
            if 15 <= len(compact) <= 34 and sum(ch.isdigit() for ch in compact) >= 8:
                targets.add(match)
                targets.add(compact)

        # Redact every matching IBAN span with solid black fill.
        for target in targets:
            for rect in page.search_for(target):
                page.add_redact_annot(rect, fill=(0, 0, 0))
            # Also match 4-char space-grouped representation if compact form wasn't matched verbatim.
            if " " not in target and len(target) >= 15:
                grouped = " ".join(target[i : i + 4] for i in range(0, len(target), 4))
                for rect in page.search_for(grouped):
                    page.add_redact_annot(rect, fill=(0, 0, 0))

        # Apply redactions so redacted text is physically removed from the PDF content stream.
        page.apply_redactions(images=fitz.PDF_REDACT_IMAGE_REMOVE)

        # Post-redaction verification: fail closed if any known or IBAN-shaped text survives.
        after_text = page.get_text("text") or ""
        compact_after = re.sub(r"[\s\u00a0]+", "", after_text).upper()
        for raw in known_ibans:
            norm = normalize_iban(raw)
            if norm and norm in compact_after:
                raise ValueError("Preview hidden: IBAN could not be reliably redacted on this page.")
        for match in _IBAN_ANY_RE.findall(after_text):
            compact = normalize_iban(match)
            if 15 <= len(compact) <= 34 and sum(ch.isdigit() for ch in compact) >= 8:
                raise ValueError("Preview hidden: IBAN-shaped text remained after redaction.")

        # Draw highlight rectangle AFTER redaction, never highlighting an IBAN field itself.
        if highlight_box and len(highlight_box) == 4 and not highlight_is_iban:
            rect = fitz.Rect(*highlight_box)
            page.draw_rect(rect, color=(0.85, 0.45, 0.0), width=1.8)

        pix = page.get_pixmap(dpi=130)
        return pix.tobytes("png")
    finally:
        doc.close()


def _render_redacted_pdf_bytes(pdf_path: Path, *, known_ibans: list[str]) -> bytes:
    """Return a memory-redacted copy of the entire PDF with all IBAN text permanently removed.

    Fails closed (raises ValueError) if any page has embedded raster images or any IBAN-shaped
    text survives redaction. Never modifies the source PDF on disk.
    """
    if not pdf_path.exists():
        raise ValueError("Source PDF file is not available.")

    doc = fitz.open(str(pdf_path))
    try:
        if doc.needs_pass or doc.page_count < 1:
            raise ValueError("Requested PDF cannot be redacted for download.")
        for page in doc:
            if page.get_images():
                raise ValueError("PDF download blocked: page contains embedded images that cannot be reliably redacted.")
            page_text = page.get_text("text") or ""
            targets: set[str] = set()
            for raw in known_ibans:
                norm = normalize_iban(raw)
                if norm:
                    targets.add(norm)
            for match in _IBAN_ANY_RE.findall(page_text):
                compact = normalize_iban(match)
                if 15 <= len(compact) <= 34 and sum(ch.isdigit() for ch in compact) >= 8:
                    targets.add(match)
                    targets.add(compact)
            for target in targets:
                for rect in page.search_for(target):
                    page.add_redact_annot(rect, fill=(0, 0, 0))
                if " " not in target and len(target) >= 15:
                    grouped = " ".join(target[i : i + 4] for i in range(0, len(target), 4))
                    for rect in page.search_for(grouped):
                        page.add_redact_annot(rect, fill=(0, 0, 0))
            page.apply_redactions(images=fitz.PDF_REDACT_IMAGE_REMOVE)

            after_text = page.get_text("text") or ""
            compact_after = re.sub(r"[\s\u00a0]+", "", after_text).upper()
            for raw in known_ibans:
                norm = normalize_iban(raw)
                if norm and norm in compact_after:
                    raise ValueError("PDF download blocked: IBAN could not be reliably redacted.")
            for match in _IBAN_ANY_RE.findall(after_text):
                compact = normalize_iban(match)
                if 15 <= len(compact) <= 34 and sum(ch.isdigit() for ch in compact) >= 8:
                    raise ValueError("PDF download blocked: IBAN-shaped text remained after redaction.")

        return doc.tobytes(garbage=4, deflate=True)
    finally:
        doc.close()


def _friendly_error_message(msg: str) -> str:
    """Translate technical backend error strings into clear, plain-English UI messages.

    Called AFTER secret and IBAN redaction so sensitive values can never appear.
    """
    low = msg.lower()
    if low.startswith("cannot move to ready to pay:"):
        return msg
    if "approve_for_payment is allowed only in pending_approval" in low:
        return (
            "This bill cannot be paid yet because it still has open issues (only bills marked Ready to Pay can be paid). "
            "Please fix or resolve every issue listed under Issues Found, then try again."
        )
    if "never be approved for payment" in low:
        return "This is a bank-change letter, not a bill — it can never be approved for payment."
    if "locked for payment safety" in low:
        return (
            "This bill is already approved and locked for payment safety. "
            "Open 'Reopen to edit or change decision' above if you need to change it."
        )
    if "already decided" in low:
        return "This document is already decided. Use 'Reopen to edit or change decision' if you want to make a change."
    if "already the proposed action" in low:
        return "That is already the suggested choice — just click the main button above instead."
    if "differs from the trusted supplier iban" in low or "cannot be resolved by a note alone" in low:
        return (
            "This bank account does not match what we have saved for this supplier. "
            "A written note alone cannot approve it — please complete the two-step phone & OTP check, then click Recheck."
        )
    if "confirmed duplicate" in low:
        return (
            "This bill looks like a duplicate we already received. "
            "Reject it unless you write a clear reason explaining why it is a different bill."
        )
    if "unresolved finding" in low:
        return "Some issues are still open on this bill. Please fix or resolve every issue first before approving payment."
    if "already exists" in low and "supplier" in low:
        return "This supplier already exists on your trusted list. To change their bank account, use the two-step OTP check."
    if "identical to the current trusted iban" in low:
        return "That bank account is identical to the current trusted IBAN — no update is needed."
    if "invalid iban" in low:
        return "Invalid IBAN: please double-check the bank account letters and digits (example test format: DE97 9999 0000 1111 2222 33)."
    if "demo otp mode is off" in low:
        return "Demo OTP mode is OFF by default (no SMS is sent). Set DEMO_OTP_MODE=true in your environment to test verification codes locally."
    if "locked" in low and "otp" in low or "too many wrong" in low or "status is locked" in low:
        return "Too many wrong codes — this check is LOCKED for safety. Please request a new code."
    if "expired" in low:
        return "This confirmation code has expired. Please request a new code and try again."
    if "is required and cannot be empty" in low:
        return "Please fill in the required note or reason before saving."
    if "no recording found" in low or "missing recording" in low:
        return "Offline replay mode has no saved response for this new PDF. Set GEMINI_API_KEY in .env and restart to scan new PDFs live."
    return msg


def _sanitize_display_name(raw_name: str | None) -> str:
    """Return a clean, safe display filename (no directories or special characters)."""
    base = Path((raw_name or "").replace("\\", "/")).name.strip()
    cleaned = re.sub(r"[^A-Za-z0-9._() -]+", "_", base)
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" ._")
    if not cleaned:
        return "uploaded_invoice.pdf"
    if not cleaned.lower().endswith(".pdf"):
        cleaned = f"{cleaned}.pdf"
    return cleaned[:120]


def _safe_error_text(exc: Exception, settings: Settings) -> str:
    """Redact secrets and full IBANs, then convert technical messages to plain English."""
    redacted = mask_ibans_in_text(redact_secrets(str(exc), settings))
    return _friendly_error_message(redacted)


def create_app(
    *,
    settings: Settings | None = None,
    users: dict[str, dict[str, str]] | None = None,
    extractor_factory: Callable[[Settings], Any] | None = None,
    secret_key: str | None = None,
    upload_replay_default: bool = False,
) -> Flask:
    """Create and configure the Flask review app without performing any SQL writes directly.

    Accepts optional settings/users/extractor_factory overrides solely for isolated tests.
    """
    cfg = settings or Settings.from_env()
    _seed_defaults_if_present(cfg.db_path)

    app = Flask(
        __name__,
        template_folder=str(PROJECT_ROOT / "templates"),
        static_folder=str(PROJECT_ROOT / "static"),
    )
    resolved_secret = secret_key or os.getenv("FLASK_SECRET_KEY", "").strip()
    if not resolved_secret:
        resolved_secret = secrets.token_hex(32)
        logger.warning("FLASK_SECRET_KEY not set; using ephemeral local dev key.")

    app.config.update(
        SECRET_KEY=resolved_secret,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        MAX_CONTENT_LENGTH=cfg.max_pdf_bytes,
        WTF_CSRF_ENABLED=True,
        WTF_CSRF_TIME_LIMIT=3600,
    )
    CSRFProtect(app)

    @app.errorhandler(CSRFError)
    def _handle_csrf_error(exc: CSRFError):
        """Re-render a fresh login form (HTTP 400) on stale login CSRF tokens instead of a dead page."""
        if request.endpoint == "login":
            flash("Your login form expired. Please sign in again.", "error")
            return render_template("login.html", configured=bool(configured_users)), 400
        return exc.description, 400

    configured_users = users if users is not None else _load_users_from_env()
    login_failures: dict[tuple[str, str], list[float]] = {}
    mongo_status_cache: dict[str, Any] = {"ts": 0.0, "status": None}
    upload_dir = Path(tempfile.gettempdir()) / "hopn_ui_uploads"

    def _get_mongo_status(*, force: bool = False) -> dict[str, Any]:
        """Return cached (60s) safe MongoDB connection status with zero URI/secret leakage."""
        now = time.monotonic()
        if not force and mongo_status_cache["status"] is not None and (now - mongo_status_cache["ts"]) < 60.0:
            return mongo_status_cache["status"]
        status = MongoRunLogger(cfg).check_status(timeout_ms=1500)
        mongo_status_cache["ts"] = now
        mongo_status_cache["status"] = status
        return status

    @app.after_request
    def _security_headers(response: Response) -> Response:
        """Attach baseline browser hardening headers (same-origin script/style only, no CDNs)."""
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; img-src 'self' data:; style-src 'self'; form-action 'self'; frame-ancestors 'none'"
        )
        return response

    _STATUS_LABELS = {
        "PENDING_APPROVAL": "Ready to Pay",
        "NEEDS_CLARIFICATION": "Needs Review",
        "FLAGGED": "Needs Review",
        "APPROVED": "Approved",
        "APPROVED_FOR_PAYMENT": "Approved",
        "PAID": "Paid",
        "REJECTED": "Rejected",
        "ON_HOLD": "On Hold",
        "AWAITING_SUPPLIER": "Waiting for Supplier",
        "FAILED": "Needs Review",
    }
    _ACTION_LABELS = {
        "APPROVE_FOR_PAYMENT": "Approve to Pay",
        "ASK_SUPPLIER": "Message Supplier",
        "FLAG_AS_SUSPICIOUS": "Put on Hold",
        "REJECT": "Reject",
    }
    _TYPE_LABELS = {
        "invoice": "Invoice",
        "supplier_letter": "Bank Letter",
        "other": "Other",
    }
    _FIELD_LABELS = {
        "supplier_name": "Supplier Name",
        "invoice_number": "Invoice Number",
        "invoice_date": "Invoice Date",
        "due_date": "Due Date",
        "currency": "Currency",
        "subtotal": "Subtotal",
        "discount": "Discount",
        "charges": "Charges",
        "vat_amount": "VAT Amount",
        "total": "Total Amount",
        "iban": "Bank Account (IBAN)",
        "new_iban": "New Bank Account (IBAN)",
        "old_iban": "Old Bank Account (IBAN)",
        "effective_date": "Effective Date",
        "payment_reference": "Payment Reference",
        "description": "Description",
        "quantity": "Quantity",
        "unit_price": "Unit Price",
        "line_total": "Line Total",
        "vat_rate": "VAT Rate",
        "bank_change_letter.new_iban": "New Bank Account (IBAN)",
        "invoice.iban": "Bank Account (IBAN)",
    }
    _CODE_LABELS = {
        "confirmed_duplicate": "Duplicate Invoice",
        "possible_duplicate": "Possible Duplicate",
        "iban_mismatch": "Different Bank Account",
        "invalid_iban": "Invalid Bank Account",
        "shared_iban_other_supplier": "Bank Account Used by Another Supplier",
        "missing_iban": "Missing Bank Account",
        "unsupported_currency": "Unsupported Currency",
        "iban_unique_supplier": "Bank Account Unique to Supplier",
        "single_invoice_in_pdf": "One Invoice Per File",
        "multiple_invoices_in_pdf": "Multiple Invoices in One File",
        "partial_payment": "Partial Payment / Deposit",
        "unknown_supplier": "New Vendor - Not Verified",
        "no_trusted_iban": "No Saved Bank Account",
        "bank_change_announced": "Bank Account Change Request",
        "hidden_text": "Hidden Text Found",
        "reused_number_diff_amount": "Reused Number (Different Amount)",
        "instruction_to_reader": "Suspicious Instructions",
        "instruction_phrase": "Suspicious Instructions",
        "security_check_unavailable": "Security Check Could Not Run",
        "llm_instruction_guard": "AI Security Check",
        "arithmetic_mismatch": "Totals Do Not Match",
        "conflicting_totals": "Two Different Totals",
        "bad_date_order": "Due Date Before Invoice Date",
        "future_invoice_date": "Future Invoice Date",
        "credit_note_or_negative": "Credit Note or Negative Amount",
        "mixed_currencies": "Multiple Currencies",
        "non_two_decimal_currency": "Special Currency Format",
        "missing_required_field": "Missing Information",
        "unverified_evidence": "Could Not Confirm Quote",
        "uncertain_value": "Unclear Value",
        "unknown_document_type": "Unknown Document Type",
        "sum_of_lines_equals_subtotal": "Items Match Subtotal",
        "vat_per_rate_group": "Tax Calculation",
        "total_equation": "Final Total Calculation",
        "duplicate_check": "Duplicate Check",
        "iban_check_digits": "Bank Account Format",
        "iban_trusted_match": "Matches Saved Bank Account",
        "future_invoice_date": "Invoice Date Check",
        "date_order": "Due Date Check",
        "overdue_label": "Overdue Check",
        "instruction_phrases": "Suspicious Text Check",
        "currency_decimals": "Currency Format",
    }

    @app.template_filter("friendly_field")
    def _friendly_field(val: str | None) -> str:
        """Format any extracted or corrected field key into plain English (e.g. Payment Reference)."""
        if not val:
            return "-"
        s = str(val).strip()
        if s in _FIELD_LABELS:
            return _FIELD_LABELS[s]
        if s.startswith("line_items."):
            parts = s.split(".")
            if len(parts) == 3:
                return f"Line {parts[1]} {_FIELD_LABELS.get(parts[2], parts[2].replace('_', ' ').title())}"
        if s.startswith("Line "):
            parts = s.split(" ", 2)
            if len(parts) == 3:
                return f"Line {parts[1]} {_FIELD_LABELS.get(parts[2], parts[2].replace('_', ' ').title())}"
        return s.replace("_", " ").replace(".", " ").title()

    @app.template_filter("friendly_code")
    def _friendly_code(val: str | None) -> str:
        """Format any finding or check identifier into plain English."""
        if not val:
            return "-"
        s = str(val).strip()
        if s in _CODE_LABELS:
            return _CODE_LABELS[s]
        if s.startswith("line_item_"):
            return f"Item {s.replace('line_item_', '')} Check"
        return s.replace("_", " ").title()

    _PLAIN_ENGLISH_REPLACEMENTS = (
        ("Proposed APPROVE_FOR_PAYMENT", "Suggested: Approve to Pay"),
        ("Proposed FLAG_AS_SUSPICIOUS", "Suggested: Put on Hold"),
        ("Proposed ASK_SUPPLIER", "Suggested: Message Supplier"),
        ("Proposed REJECT", "Suggested: Reject"),
        ("APPROVE_FOR_PAYMENT", "Approve to Pay"),
        ("FLAG_AS_SUSPICIOUS", "Put on Hold"),
        ("ASK_SUPPLIER", "Message Supplier"),
        ("APPROVED_FOR_PAYMENT", "Approved"),
        ("PENDING_APPROVAL", "Ready to Pay"),
        ("NEEDS_CLARIFICATION", "Needs Review"),
        ("AWAITING_SUPPLIER", "Waiting"),
        ("ON_HOLD", "On Hold"),
        ("NOT_RUN", "Skipped"),
        ("FLAGGED", "Needs Review"),
        ("due_date", "Due Date"),
        ("invoice_date", "Invoice Date"),
        ("effective_date", "Effective Date"),
        ("supplier_name", "Supplier Name"),
        ("invoice_number", "Invoice Number"),
        ("payment_reference", "Payment Reference"),
        ("vat_amount", "VAT Amount"),
        ("vat_rate", "VAT Rate"),
        ("line_total", "Line Total"),
        ("unit_price", "Unit Price"),
        ("new_iban", "New Bank Account"),
        ("old_iban", "Old Bank Account"),
        ("as_of", "Check Date"),
        ("white_or_near_white", "white or near-white"),
        ("tiny_font", "tiny text"),
        ("invisible_render_mode", "invisible text"),
        ("off_page", "off-page text"),
        ("hold_list.jsonl", "hold list"),
        ("iban_mismatch", "different bank account"),
        ("invalid_iban", "invalid bank account"),
        ("unknown_supplier", "new supplier"),
        ("no_trusted_iban", "no saved bank account"),
        ("bank_change_announced", "bank account change request"),
        ("confirmed_duplicate", "duplicate invoice"),
        ("possible_duplicate", "possible duplicate"),
        ("arithmetic_mismatch", "totals do not match"),
        ("bad_date_order", "due date before invoice date"),
        ("future_invoice_date", "future invoice date"),
        ("credit_note_or_negative", "credit note or negative amount"),
        ("mixed_currencies", "multiple currencies"),
        ("non_two_decimal_currency", "special currency format"),
        ("missing_required_field", "missing information"),
        ("uncertain_required_field", "unclear required value"),
        ("unverified_evidence", "could not confirm quote"),
        ("instruction_to_reader", "suspicious instructions"),
        ("security_check_unavailable", "security check could not run"),
        ("hidden_text", "hidden text"),
        ("audit_log", "Activity Log"),
        ("trusted_suppliers", "trusted supplier list"),
    )

    @app.template_filter("plain_english")
    def _plain_english(val: str | None) -> str:
        """Replace technical enum/snake_case code tokens with clear, plain-English words."""
        if not val:
            return ""
        text = str(val)
        for token, replacement in _PLAIN_ENGLISH_REPLACEMENTS:
            text = re.sub(rf"\b{re.escape(token)}\b", replacement, text)
        text = re.sub(r"payment_doc_(\d+)\.json", r"payment file #\1", text)
        text = re.sub(r"draft_supplier_doc_(\d+)\.txt", r"supplier message draft #\1", text)
        return text

    @app.template_filter("short_status")
    def _short_status(val: str | None) -> str:
        """Format a backend status enum as a concise human-friendly UI label."""
        if not val:
            return "-"
        return _STATUS_LABELS.get(val, val.replace("_", " ").title())

    @app.template_filter("short_action")
    def _short_action(val: str | None) -> str:
        """Format a backend action enum as a concise human-friendly UI label."""
        if not val:
            return "-"
        return _ACTION_LABELS.get(val, val.replace("_", " ").title())

    @app.template_filter("short_type")
    def _short_type(val: str | None) -> str:
        """Format a backend document type as a concise human-friendly UI label."""
        if not val:
            return "-"
        return _TYPE_LABELS.get(val, val.replace("_", " ").title())

    @app.template_filter("short_filename")
    def _short_filename(val: str | None) -> str:
        """Strip numeric prefixes, underscores, and .pdf suffix for compact display."""
        if not val:
            return "-"
        stem = val[:-4] if val.lower().endswith(".pdf") else val
        stem = re.sub(r"^\d+_", "", stem)
        return stem.replace("_", " ").strip().title() or val

    def _is_rate_limited(client_ip: str, username: str) -> bool:
        """Check whether recent failed logins exceed the in-memory lockout threshold."""
        key = (client_ip, username.lower())
        now = time.monotonic()
        recent = [t for t in login_failures.get(key, []) if now - t < _LOGIN_WINDOW_SECONDS]
        login_failures[key] = recent
        return len(recent) >= _MAX_LOGIN_FAILURES

    def _record_login_failure(client_ip: str, username: str) -> None:
        """Record one failed login timestamp for rate limiting."""
        key = (client_ip, username.lower())
        login_failures.setdefault(key, []).append(time.monotonic())

    def _clear_login_failures(client_ip: str, username: str) -> None:
        """Reset failed login attempts after successful authentication."""
        login_failures.pop((client_ip, username.lower()), None)

    def _require_login(fn: Callable) -> Callable:
        """Redirect unauthenticated visitors to the login screen."""
        @wraps(fn)
        def wrapper(*args, **kwargs):
            """Ensure a logged-in session exists before invoking the route handler."""
            if "user" not in session or "role" not in session:
                return redirect(url_for("login"))
            return fn(*args, **kwargs)
        return wrapper

    def _require_approver(fn: Callable) -> Callable:
        """Require authenticated approver role; viewers always receive HTTP 403."""
        @wraps(fn)
        def wrapper(*args, **kwargs):
            """Ensure an authenticated approver session exists before invoking the route handler."""
            if "user" not in session or "role" not in session:
                return redirect(url_for("login"))
            if session.get("role") != "approver":
                abort(403, description="Approver role is required to perform this action.")
            return fn(*args, **kwargs)
        return wrapper

    def _get_extractor():
        """Build the configured extractor for single-PDF upload processing."""
        if extractor_factory is not None:
            return extractor_factory(cfg)
        if upload_replay_default or not cfg.has_gemini_key():
            return ReplayExtractor(cfg)
        return GeminiExtractor(cfg)

    @app.template_filter("short_ts")
    def _short_ts(val: str | None) -> str:
        """Format an ISO UTC timestamp into a clean human-readable string."""
        if not val:
            return "-"
        s = str(val).replace("T", " ")
        return s[:16] + " UTC" if len(s) >= 16 else s

    @app.template_filter("short_event")
    def _short_event(val: str | None) -> str:
        """Format an audit event type into a short plain-English badge label."""
        mapping = {
            "PROPOSED": "Checked",
            "APPROVE_PROPOSED": "Approved",
            "OVERRIDE": "Override",
            "EXECUTED": "Executed",
            "EXECUTION_FAILED": "Exec Failed",
            "FINDING_RESOLVED": "Resolved",
            "CORRECTION": "Corrected",
            "RECHECK": "Rechecked",
            "IBAN_CHANGE_REQUESTED": "IBAN Request",
            "IBAN_CHANGE_VERIFIED": "IBAN Updated",
            "IBAN_CHANGE_FAILED": "IBAN Failed",
            "DOCUMENT_DELETED": "Deleted",
        }
        if not val:
            return "-"
        return mapping.get(val, val.replace("_", " ").title())

    @app.route("/login", methods=["GET", "POST"])
    def login():
        """Authenticate a configured viewer or approver account with rate limiting."""
        if request.method == "POST":
            username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""
            client_ip = request.remote_addr or "127.0.0.1"

            if _is_rate_limited(client_ip, username):
                flash("Too many failed login attempts. Please wait 5 minutes and try again.", "error")
                return render_template("login.html", configured=bool(configured_users)), 429

            account = configured_users.get(username)
            if account and check_password_hash(account["password_hash"], password):
                _clear_login_failures(client_ip, username)
                session.clear()
                session["user"] = username
                session["role"] = account["role"]
                return redirect(url_for("reports"))

            _record_login_failure(client_ip, username)
            flash("Invalid username or password.", "error")
            return render_template("login.html", configured=bool(configured_users)), 401

        return render_template("login.html", configured=bool(configured_users))

    @app.route("/logout", methods=["POST"])
    @_require_login
    def logout():
        """Clear the user session and redirect back to the login screen."""
        session.clear()
        flash("Signed out.", "info")
        return redirect(url_for("login"))

    def _compute_due_meta(doc: dict[str, Any]) -> dict[str, Any]:
        """Compute plain-English due date text, urgency tone, and sort key (most urgent first)."""
        due_raw = (doc.get("due_date_iso") or "").strip()
        if not due_raw:
            return {"due_label": "", "due_tone": "none", "due_days_delta": None, "due_sort_key": (1, 999999, doc.get("id", 0))}
        try:
            due_dt = date.fromisoformat(due_raw)
        except ValueError:
            return {"due_label": "Invalid due date", "due_tone": "overdue", "due_days_delta": None, "due_sort_key": (1, 999998, doc.get("id", 0))}
        ref_raw = (doc.get("as_of_date") or "").strip()
        try:
            ref_dt = date.fromisoformat(ref_raw) if ref_raw else date.today()
        except ValueError:
            ref_dt = date.today()
        delta = (due_dt - ref_dt).days
        if delta < 0:
            days = abs(delta)
            label = f"{days} day overdue" if days == 1 else f"{days} days overdue"
            tone = "overdue"
        elif delta == 0:
            label = "Due today"
            tone = "soon"
        else:
            label = f"Due in {delta} day" if delta == 1 else f"Due in {delta} days"
            tone = "soon" if delta <= 7 else "normal"
        return {"due_label": label, "due_tone": tone, "due_days_delta": delta, "due_sort_key": (0, delta, doc.get("id", 0))}

    def _annotate_and_bucket_docs(docs: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, int]]:
        """Assign every document to EXACTLY ONE tab bucket shared by Documents and Reports."""
        needs_review_statuses = {"FLAGGED", "NEEDS_CLARIFICATION", "FAILED", "ON_HOLD", "AWAITING_SUPPLIER"}
        approved_group_statuses = {"APPROVED", "APPROVED_FOR_PAYMENT"}
        for d in docs:
            st = d["status"]
            d["payment_verified"] = False
            d["is_new_vendor"] = False
            d["payment_hard_blocks"] = []
            d["can_mark_ready"] = False
            d.update(_compute_due_meta(d))
            if st in approved_group_statuses:
                full = get_document(cfg.db_path, d["id"])
                if full is not None:
                    d["payment_verified"] = is_payment_verified(full, cfg.outbox_dir)
                d["bucket"] = "PAID" if d["payment_verified"] else "APPROVED"
            elif st == "PENDING_APPROVAL":
                full = get_document(cfg.db_path, d["id"])
                if full is not None:
                    c_data = json.loads(full["checks_json"]) if full.get("checks_json") else {}
                    d["is_new_vendor"] = bool(c_data.get("is_new_vendor")) or any(
                        f.get("code") == "unknown_supplier" and not f.get("resolved")
                        for f in (full.get("findings") or [])
                    )
                if not d["is_new_vendor"]:
                    d["payment_hard_blocks"] = get_payment_hard_blocks(cfg.db_path, d["id"])
                d["bucket"] = "PENDING" if d["is_new_vendor"] else "READY_TO_PAY"
            elif st == "REJECTED":
                d["bucket"] = "REJECTED"
            else:
                d["bucket"] = "NEEDS_REVIEW"
                if st in ("FLAGGED", "NEEDS_CLARIFICATION"):
                    d["can_mark_ready"] = not get_ready_override_blocks(cfg.db_path, d["id"])

        counts = {
            "total": len(docs),
            "READY_TO_PAY": sum(1 for d in docs if d["bucket"] == "READY_TO_PAY"),
            "PENDING": sum(1 for d in docs if d["bucket"] == "PENDING"),
            "PENDING_APPROVAL": sum(1 for d in docs if d["status"] == "PENDING_APPROVAL"),
            "FLAGGED": sum(1 for d in docs if d["status"] == "FLAGGED"),
            "NEEDS_CLARIFICATION": sum(1 for d in docs if d["status"] == "NEEDS_CLARIFICATION"),
            "FAILED": sum(1 for d in docs if d["status"] == "FAILED"),
            "NEEDS_REVIEW": sum(1 for d in docs if d["bucket"] == "NEEDS_REVIEW"),
            "ON_HOLD": sum(1 for d in docs if d["status"] == "ON_HOLD"),
            "AWAITING_SUPPLIER": sum(1 for d in docs if d["status"] == "AWAITING_SUPPLIER"),
            "APPROVED": sum(1 for d in docs if d["bucket"] == "APPROVED"),
            "PAID": sum(1 for d in docs if d["bucket"] == "PAID"),
            "REJECTED": sum(1 for d in docs if d["bucket"] == "REJECTED"),
            "OVERDUE": sum(1 for d in docs if d.get("overdue") or d.get("due_tone") == "overdue"),
            "DECIDED": sum(
                1
                for d in docs
                if d["status"] in (approved_group_statuses | {"ON_HOLD", "AWAITING_SUPPLIER", "REJECTED"})
            ),
        }
        return docs, counts

    @app.route("/")
    @_require_login
    def index():
        """List processed documents with status, type, supplier, overdue, and issue-date filters."""
        all_docs = list_documents(cfg.db_path)
        status_filter = (request.args.get("status") or "").strip()
        type_filter = (request.args.get("type") or "").strip()
        supplier_filter = (request.args.get("supplier") or "").strip()
        overdue_filter = (request.args.get("overdue") or "").strip()
        issue_date_filter = (request.args.get("issue_date") or "").strip()

        all_docs, counts = _annotate_and_bucket_docs(all_docs)

        filtered = []
        for d in all_docs:
            st = d["status"]
            bucket = d["bucket"]
            if status_filter in ("READY_TO_PAY", "PENDING_APPROVAL"):
                if bucket != "READY_TO_PAY":
                    continue
            elif status_filter == "PENDING":
                if bucket != "PENDING":
                    continue
            elif status_filter == "NEEDS_REVIEW":
                if bucket != "NEEDS_REVIEW":
                    continue
            elif status_filter == "APPROVED":
                if bucket != "APPROVED":
                    continue
            elif status_filter == "PAID":
                if bucket != "PAID":
                    continue
            elif status_filter == "REJECTED":
                if bucket != "REJECTED":
                    continue
            elif status_filter == "ON_HOLD":
                if st != "ON_HOLD":
                    continue
            elif status_filter == "AWAITING_SUPPLIER":
                if st != "AWAITING_SUPPLIER":
                    continue
            elif status_filter and st != status_filter:
                continue
            if type_filter and (d["document_type"] or "") != type_filter:
                continue
            if supplier_filter and (d["supplier_name"] or "").lower() != supplier_filter.lower():
                continue
            if overdue_filter == "1" and not (d.get("overdue") or d.get("due_tone") == "overdue"):
                continue
            if issue_date_filter and (d.get("invoice_date_iso") or "") != issue_date_filter:
                continue
            filtered.append(d)

        # Sort most urgent due date first (overdue -> due today -> soonest due -> undated).
        filtered.sort(key=lambda x: x["due_sort_key"])

        empty_messages = {
            "": "No documents yet. Upload a PDF to get started.",
            "READY_TO_PAY": "No saved-vendor documents are ready to pay right now.",
            "PENDING_APPROVAL": "No saved-vendor documents are ready to pay right now.",
            "PENDING": "No new-vendor documents are waiting for verification right now.",
            "NEEDS_REVIEW": "Nothing needs review right now. Everything looks clear!",
            "ON_HOLD": "No documents are on hold right now.",
            "AWAITING_SUPPLIER": "Not waiting on any suppliers right now.",
            "APPROVED": "No approved documents are waiting for payment verification.",
            "PAID": "No documents have been verified as paid yet.",
            "REJECTED": "No rejected documents.",
        }
        if overdue_filter == "1" and not status_filter:
            empty_message = "No overdue documents right now."
        elif type_filter or supplier_filter or issue_date_filter or overdue_filter == "1":
            empty_message = "No documents match your current filters."
        else:
            empty_message = empty_messages.get(status_filter, "No documents in this view right now.")

        suppliers = sorted({d["supplier_name"] for d in all_docs if d["supplier_name"]})
        doc_types = sorted({d["document_type"] for d in all_docs if d["document_type"]})
        statuses = sorted({d["status"] for d in all_docs if d["status"]})
        has_active_filters = bool(status_filter or type_filter or supplier_filter or overdue_filter or issue_date_filter)

        return render_template(
            "index.html",
            docs=filtered,
            counts=counts,
            suppliers=suppliers,
            doc_types=doc_types,
            statuses=statuses,
            status_filter=status_filter,
            type_filter=type_filter,
            supplier_filter=supplier_filter,
            overdue_filter=overdue_filter,
            issue_date_filter=issue_date_filter,
            has_active_filters=has_active_filters,
            empty_message=empty_message,
            mongo_status=_get_mongo_status(),
        )

    @app.route("/upload", methods=["POST"])
    @_require_approver
    def upload():
        """Ingest 1 to 10 PDFs safely, run Python checks, log to MongoDB, and wait for human approval.

        Never auto-adds unknown suppliers to trusted_suppliers and never auto-executes payments.
        """
        files = [f for f in request.files.getlist("pdf_file") if f and f.filename]
        if not files:
            flash("Please choose at least one PDF file to upload.", "error")
            return redirect(url_for("index"))
        if len(files) > 10:
            flash("Please upload between 1 and 10 PDF files at a time.", "error")
            return redirect(url_for("index"))
        for f in files:
            if not f.filename.lower().endswith(".pdf"):
                flash("Upload refused: only .pdf files are accepted.", "error")
                return redirect(url_for("index"))

        as_of_raw = (request.form.get("as_of") or "").strip()
        try:
            as_of = date.fromisoformat(as_of_raw) if as_of_raw else date.today()
        except ValueError:
            flash("Invalid check date format. Please pick a valid date.", "error")
            return redirect(url_for("index"))

        upload_dir.mkdir(parents=True, exist_ok=True)
        mongo = MongoRunLogger(cfg)
        extractor = _get_extractor()

        summary_counts = {
            "PENDING_APPROVAL": 0,
            "FLAGGED": 0,
            "NEEDS_CLARIFICATION": 0,
            "REJECTED": 0,
            "FAILED": 0,
        }
        last_doc_id: int | None = None
        errors_seen: list[str] = []

        for upload_file in files:
            display_name = _sanitize_display_name(upload_file.filename)
            safe_name = f"{uuid.uuid4().hex}.pdf"
            saved_path = upload_dir / safe_name
            upload_file.save(str(saved_path))

            try:
                res = process_document(
                    saved_path,
                    db_path=cfg.db_path,
                    extractor=extractor,
                    as_of=as_of,
                    settings=cfg,
                    mongo_logger=mongo,
                )
                doc_id = res["document_id"]
                last_doc_id = doc_id
                set_document_display_name(cfg.db_path, doc_id, display_name)
                st = res["status"]
                if st in summary_counts:
                    summary_counts[st] += 1
                if st == "FAILED":
                    raw_err = mask_ibans_in_text(redact_secrets(str(res.get("error") or ""), cfg))
                    errors_seen.append(f"{display_name}: {_friendly_error_message(raw_err)}")
            except Exception as exc:
                err_msg = _safe_error_text(exc, cfg)
                if "No recording found" in err_msg or "missing recording" in err_msg.lower():
                    err_msg = (
                        "Offline replay mode has no saved response for this new PDF. "
                        "Set GEMINI_API_KEY in .env and restart to analyze new PDFs live."
                    )
                errors_seen.append(f"{display_name}: {err_msg}")
                summary_counts["FAILED"] += 1

        mongo_status_cache["ts"] = 0.0

        parts: list[str] = []
        if summary_counts["PENDING_APPROVAL"]:
            parts.append(f"{summary_counts['PENDING_APPROVAL']} Ready to Pay")
        needs_review_upload = summary_counts["FLAGGED"] + summary_counts["NEEDS_CLARIFICATION"]
        if needs_review_upload:
            parts.append(f"{needs_review_upload} Needs Review")
        if summary_counts["REJECTED"]:
            parts.append(f"{summary_counts['REJECTED']} Rejected")
        if summary_counts["FAILED"]:
            parts.append(f"{summary_counts['FAILED']} Failed")

        if errors_seen and not any(v for k, v in summary_counts.items() if k != "FAILED"):
            flash("Upload processing failed: " + " | ".join(errors_seen), "error")
            return redirect(url_for("index"))

        summary_msg = (
            f"Checked {len(files)} PDF(s): " + (", ".join(parts) if parts else "Done")
            + ". Nothing was executed — review and approve each document manually."
        )
        if errors_seen:
            summary_msg += " Issues: " + " | ".join(errors_seen)
        flash(mask_ibans_in_text(summary_msg), "error" if errors_seen else "success")

        if len(files) == 1 and last_doc_id is not None:
            return redirect(url_for("document_detail", doc_id=last_doc_id))
        return redirect(url_for("index"))

    @app.route("/documents/<int:doc_id>")
    @_require_login
    def document_detail(doc_id: int):
        """Show masked extracted evidence, checks, findings, redacted PDF preview, and actions."""
        doc = get_document(cfg.db_path, doc_id)
        if doc is None:
            abort(404)

        ext = json.loads(doc["verified_extraction_json"]) if doc.get("verified_extraction_json") else {}
        checks_data = json.loads(doc["checks_json"]) if doc.get("checks_json") else {"checks": []}
        fields = _collect_field_map(ext) if ext else []
        masked_findings = [
            {
                **f,
                "message": mask_ibans_in_text(f["message"]),
                "evidence": mask_ibans_in_text(f["evidence"] or ""),
                "resolution_note": mask_ibans_in_text(f["resolution_note"] or ""),
            }
            for f in doc["findings"]
        ]
        masked_checks = [
            {
                **c,
                "expected": mask_ibans_in_text(str(c["expected"])) if c.get("expected") is not None else "",
                "found": mask_ibans_in_text(str(c["found"])) if c.get("found") is not None else "",
                "detail": mask_ibans_in_text(str(c.get("detail") or "")),
            }
            for c in checks_data.get("checks", [])
        ]
        masked_corrections = [
            {
                **cor,
                "original_value": mask_ibans_in_text(str(cor["original_value"] or "")),
                "corrected_value": mask_ibans_in_text(str(cor["corrected_value"] or "")),
                "reason": mask_ibans_in_text(str(cor["reason"] or "")),
            }
            for cor in doc["corrections"]
        ]
        override_options = sorted(a for a in ALLOWED_ACTIONS if a != doc.get("proposed_action"))
        selected_field = (request.args.get("highlight") or "").strip()
        preview_page = request.args.get("page", default=1, type=int) or 1
        sup_name, verified_iban, iban_field_label = _extract_verified_iban_from_doc(doc)
        has_iban_mismatch = any(
            f.get("code") == "iban_mismatch" and not f.get("resolved")
            for f in masked_findings
        )
        # Only show two-step bank-change UI for bank-change letters or open IBAN mismatches — never normal invoices.
        has_iban_change_flow = bool(
            verified_iban
            and sup_name
            and (doc.get("document_type") == "supplier_letter" or has_iban_mismatch)
        )
        old_trusted_iban_masked = None
        if has_iban_change_flow:
            for sup in get_trusted_suppliers(cfg.db_path):
                if (sup.get("name") or "").lower() == sup_name.lower() and sup.get("trusted_iban"):
                    old_trusted_iban_masked = mask_iban(sup["trusted_iban"])
                    break

        check_counts = {
            "passed": sum(1 for c in masked_checks if c.get("status") == "PASSED"),
            "failed": sum(1 for c in masked_checks if c.get("status") == "FAILED"),
            "not_run": sum(1 for c in masked_checks if c.get("status") not in ("PASSED", "FAILED")),
        }

        output_filename = None
        output_preview = None
        execution = doc.get("execution")
        if execution and execution.get("status") == "SUCCEEDED" and execution.get("output_path"):
            out_path = Path(execution["output_path"]).resolve()
            allowed_roots = (cfg.outbox_dir.resolve(), cfg.hold_dir.resolve())
            if out_path.exists() and any(out_path.is_relative_to(root) for root in allowed_roots):
                output_filename = out_path.name
                raw_out = out_path.read_text(encoding="utf-8", errors="replace")[:4000]
                output_preview = mask_ibans_in_text(raw_out)

        if doc.get("document_type") == "supplier_letter":
            editable_fields = [
                ("supplier_name", "Supplier Name"),
                ("new_iban", "New IBAN"),
                ("old_iban", "Old IBAN"),
                ("effective_date", "Effective Date"),
            ]
        elif doc.get("document_type") == "invoice":
            editable_fields = [
                ("total", "Total Amount"),
                ("subtotal", "Subtotal"),
                ("discount", "Discount"),
                ("charges", "Charges"),
                ("vat_amount", "VAT Amount"),
                ("supplier_name", "Supplier Name"),
                ("invoice_number", "Invoice Number"),
                ("invoice_date", "Invoice Date"),
                ("due_date", "Due Date"),
                ("currency", "Currency"),
                ("iban", "IBAN / Bank Account"),
                ("payment_reference", "Payment Reference"),
            ]
        else:
            editable_fields = []

        has_unknown_supplier = any(
            f.get("code") == "unknown_supplier" and not f.get("resolved")
            for f in masked_findings
        )
        is_new_vendor = bool(
            doc.get("status") == "PENDING_APPROVAL"
            and (checks_data.get("is_new_vendor") or has_unknown_supplier)
        )

        # Full editable values for the always-available Edit form (IBAN kept blank/masked so raw IBAN never leaks!).
        raw_vals = extract_all_editable_values(doc)
        all_field_values = {
            k: ("" if "iban" in k.lower() else mask_ibans_in_text(str(v or "")))
            for k, v in raw_vals.items()
        }
        failed_checks = [c for c in masked_checks if c.get("status") == "FAILED"]
        skipped_checks = [c for c in masked_checks if c.get("status") == "NOT_RUN"]
        missing_payment_fields = get_missing_payment_fields(doc)
        payment_hard_blocks = get_payment_hard_blocks(cfg.db_path, doc_id)
        ready_override_blocks = get_ready_override_blocks(cfg.db_path, doc_id)
        can_mark_ready = (doc.get("status") in ("FLAGGED", "NEEDS_CLARIFICATION")) and not ready_override_blocks
        payment_verified = is_payment_verified(doc, cfg.outbox_dir)
        due_meta = _compute_due_meta(doc)
        has_security_outage = any(
            f.get("code") == "security_check_unavailable" and not f.get("resolved")
            for f in masked_findings
        )
        _conn = connect(cfg.db_path)
        try:
            payment_file_exists = has_existing_payment_instruction(_conn, doc_id, cfg.outbox_dir)
        finally:
            _conn.close()
        has_check_warnings = bool(
            failed_checks
            or skipped_checks
            or doc.get("status") != "PENDING_APPROVAL"
            or doc.get("decided_action") is not None
        )
        return render_template(
            "detail.html",
            doc=doc,
            fields=fields,
            checks=masked_checks,
            check_counts=check_counts,
            findings=masked_findings,
            corrections=masked_corrections,
            override_options=override_options,
            editable_fields=editable_fields,
            all_field_values=all_field_values,
            failed_checks=failed_checks,
            skipped_checks=skipped_checks,
            missing_payment_fields=missing_payment_fields,
            payment_hard_blocks=payment_hard_blocks,
            ready_override_blocks=ready_override_blocks,
            can_mark_ready=can_mark_ready,
            payment_verified=payment_verified,
            payment_file_exists=payment_file_exists,
            has_check_warnings=has_check_warnings,
            selected_field=selected_field,
            preview_page=preview_page,
            has_iban_change_flow=has_iban_change_flow,
            has_unknown_supplier=has_unknown_supplier,
            is_new_vendor=is_new_vendor,
            due_meta=due_meta,
            has_security_outage=has_security_outage,
            iban_field_label=iban_field_label,
            old_trusted_iban_masked=old_trusted_iban_masked,
            verified_iban_masked=mask_iban(verified_iban) if verified_iban else None,
            output_filename=output_filename,
            output_preview=output_preview,
            demo_otp_mode=cfg.demo_otp_mode,
        )

    def _collect_known_ibans_for_doc(doc: dict[str, Any]) -> tuple[list[str], dict[str, Any]]:
        """Collect all trusted and extracted IBAN strings for one document's redaction."""
        known_ibans: list[str] = []
        for sup in get_trusted_suppliers(cfg.db_path):
            if sup.get("trusted_iban"):
                known_ibans.append(sup["trusted_iban"])
        ext = json.loads(doc["verified_extraction_json"]) if doc.get("verified_extraction_json") else {}
        if ext:
            for sec_name in ("invoice", "bank_change_letter"):
                sec = ext.get(sec_name) or {}
                for k, v in sec.items():
                    if "iban" in k.lower() and isinstance(v, dict) and v.get("value"):
                        known_ibans.append(str(v["value"]))
        return known_ibans, ext

    @app.route("/documents/<int:doc_id>/redacted.pdf")
    @_require_login
    def document_redacted_pdf(doc_id: int):
        """Serve a memory-redacted copy of the PDF with all IBANs permanently blacked out."""
        doc = get_document(cfg.db_path, doc_id)
        if doc is None:
            abort(404)
        known_ibans, _ = _collect_known_ibans_for_doc(doc)
        try:
            pdf_bytes = _render_redacted_pdf_bytes(Path(doc["file_path"]), known_ibans=known_ibans)
            disposition = "attachment" if request.args.get("download") == "1" else "inline"
            safe_name = f"redacted_doc_{doc_id}.pdf"
            return Response(
                pdf_bytes,
                mimetype="application/pdf",
                headers={"Content-Disposition": f'{disposition}; filename="{safe_name}"'},
            )
        except ValueError as exc:
            return Response(mask_ibans_in_text(str(exc)), status=422, mimetype="text/plain")

    @app.route("/documents/<int:doc_id>/output")
    @_require_login
    def document_output_file(doc_id: int):
        """Download the mock payment/draft/hold JSON generated after human approval (IBAN-masked)."""
        doc = get_document(cfg.db_path, doc_id)
        if doc is None:
            abort(404)
        execution = doc.get("execution")
        if not execution or execution.get("status") != "SUCCEEDED" or not execution.get("output_path"):
            abort(404)
        out_path = Path(execution["output_path"]).resolve()
        allowed_roots = (cfg.outbox_dir.resolve(), cfg.hold_dir.resolve())
        if not out_path.exists() or not any(out_path.is_relative_to(root) for root in allowed_roots):
            abort(404)
        safe_body = mask_ibans_in_text(out_path.read_text(encoding="utf-8", errors="replace"))
        return Response(
            safe_body,
            mimetype="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{out_path.name}"'},
        )

    @app.route("/documents/<int:doc_id>/preview/<int:page_num>.png")
    @_require_login
    def document_preview(doc_id: int, page_num: int):
        """Serve a redacted PNG preview of one PDF page with IBANs blacked out."""
        doc = get_document(cfg.db_path, doc_id)
        if doc is None:
            abort(404)

        known_ibans, ext = _collect_known_ibans_for_doc(doc)

        field_key = (request.args.get("field") or "").strip()
        bbox, is_iban = _find_highlight_box(ext, field_key, page_num) if ext else (None, False)
        try:
            png_bytes = _render_redacted_preview_png(
                Path(doc["file_path"]),
                page_num=page_num,
                known_ibans=known_ibans,
                highlight_box=bbox,
                highlight_is_iban=is_iban,
            )
            return Response(png_bytes, mimetype="image/png")
        except ValueError as exc:
            return Response(mask_ibans_in_text(str(exc)), status=422, mimetype="text/plain")

    @app.route("/documents/<int:doc_id>/approve", methods=["POST"])
    @_require_approver
    def action_approve(doc_id: int):
        """Approve the document's proposed action via src.approval.approve_document."""
        try:
            res = approve_document(
                cfg.db_path,
                doc_id,
                user=session["user"],
                outbox_dir=cfg.outbox_dir,
                hold_dir=cfg.hold_dir,
            )
            flash(
                mask_ibans_in_text(
                    f"Saved: {_short_action(res['action'])}. Status is now {_short_status(res['new_status'])}."
                ),
                "success",
            )
        except (ApprovalError, ExecutionRefusedError, ExecutionFailedError) as exc:
            flash(_safe_error_text(exc, cfg), "error")
        return redirect(url_for("document_detail", doc_id=doc_id))

    @app.route("/documents/<int:doc_id>/override", methods=["POST"])
    @_require_approver
    def action_override(doc_id: int):
        """Override the document's proposed action with a written reason."""
        action = (request.form.get("action") or "").strip()
        reason = (request.form.get("reason") or "").strip()
        try:
            res = override_document(
                cfg.db_path,
                doc_id,
                action=action,
                user=session["user"],
                reason=reason,
                outbox_dir=cfg.outbox_dir,
                hold_dir=cfg.hold_dir,
            )
            flash(
                mask_ibans_in_text(
                    f"Decision changed to {_short_action(res['action'])}. Status is now {_short_status(res['new_status'])}."
                ),
                "success",
            )
        except (ApprovalError, ExecutionRefusedError, ExecutionFailedError) as exc:
            flash(_safe_error_text(exc, cfg), "error")
        return redirect(url_for("document_detail", doc_id=doc_id))

    @app.route("/documents/<int:doc_id>/findings/<int:finding_id>/resolve", methods=["POST"])
    @_require_approver
    def action_resolve_finding(doc_id: int, finding_id: int):
        """Resolve one non-iban_mismatch finding with a required note."""
        note = (request.form.get("note") or "").strip()
        try:
            res = resolve_finding(cfg.db_path, doc_id, finding_id, user=session["user"], note=note)
            rem = res["remaining_unresolved"]
            rem_msg = "All issues resolved." if rem == 0 else f"{rem} issue(s) left."
            flash(f"Issue resolved. {rem_msg} Status: {_short_status(res['new_status'])}.", "success")
        except ApprovalError as exc:
            flash(_safe_error_text(exc, cfg), "error")
        return redirect(url_for("document_detail", doc_id=doc_id))

    @app.route("/documents/<int:doc_id>/correct", methods=["POST"])
    @_require_approver
    def action_correct_field(doc_id: int):
        """Store a human correction beside the original extraction and rerun checks."""
        field_path = (request.form.get("field_path") or "").strip()
        new_value = (request.form.get("new_value") or "").strip()
        reason = (request.form.get("reason") or "").strip()
        try:
            res = correct_field(
                cfg.db_path,
                doc_id,
                field_path=field_path,
                new_value=new_value,
                user=session["user"],
                reason=reason,
            )
            flash(
                mask_ibans_in_text(
                    f"Updated {_friendly_field(res['field_path'])}. Status is now {_short_status(res['new_status'])}."
                ),
                "success",
            )
        except ApprovalError as exc:
            flash(_safe_error_text(exc, cfg), "error")
        return redirect(url_for("document_detail", doc_id=doc_id))

    @app.route("/documents/<int:doc_id>/edit-all", methods=["POST"])
    @_require_approver
    def action_edit_all(doc_id: int):
        """Allow an approver to edit any field on any document (any status) and rerun all checks."""
        field_keys = (
            "supplier_name", "invoice_number", "invoice_date", "due_date",
            "currency", "subtotal", "discount", "charges", "vat_amount",
            "total", "iban", "payment_reference",
            "new_iban", "old_iban", "effective_date",
        )
        fields = {k: (request.form.get(k) or "").strip() for k in field_keys if k in request.form}
        reason = (request.form.get("reason") or "").strip()
        confirm_replace = request.form.get("confirm_replace_payment") == "1"
        try:
            res = update_document_fields_override(
                cfg.db_path,
                doc_id,
                fields=fields,
                user=session["user"],
                reason=reason,
                outbox_dir=cfg.outbox_dir,
                hold_dir=cfg.hold_dir,
                confirm_replace_payment=confirm_replace,
            )
            labels = ", ".join(_friendly_field(k) for k in res["changed_fields"])
            msg = f"Saved edits ({labels}) and ran all checks. Status is now {_short_status(res['new_status'])}."
            if res.get("archived_output_path"):
                msg += " Previous payment instruction archived to prevent double payment."
            flash(mask_ibans_in_text(msg), "success")
        except ApprovalError as exc:
            flash(_safe_error_text(exc, cfg), "error")
        return redirect(url_for("document_detail", doc_id=doc_id))

    @app.route("/documents/<int:doc_id>/decide", methods=["POST"])
    @_require_approver
    def action_decide(doc_id: int):
        """Record an approver decision enforcing hard payment blocks and second confirmation server-side."""
        action = (request.form.get("action") or "").strip()
        reason = (request.form.get("reason") or "").strip()
        confirm_replace = request.form.get("confirm_replace_payment") == "1"
        confirm_override = request.form.get("confirm_override") == "1"
        try:
            res = decide_document_override(
                cfg.db_path,
                doc_id,
                action=action,
                user=session["user"],
                reason=reason,
                outbox_dir=cfg.outbox_dir,
                hold_dir=cfg.hold_dir,
                confirm_replace_payment=confirm_replace,
                confirm_override=confirm_override,
            )
            if res["action"] == "APPROVE_FOR_PAYMENT":
                if res["payment_instruction_created"]:
                    msg = "Approved — mock payment instruction created (Paid)."
                else:
                    msg = "Approved (no payment instruction verified yet)."
            else:
                msg = f"Saved decision: {_short_action(res['action'])}. Status is now {_short_status(res['new_status'])}."
            if res.get("archived_output_path"):
                msg += " Previous payment instruction archived to prevent double payment."
            flash(mask_ibans_in_text(msg), "success")
        except (ApprovalError, ExecutionRefusedError, ExecutionFailedError) as exc:
            flash(_safe_error_text(exc, cfg), "error")
        return redirect(url_for("document_detail", doc_id=doc_id))

    @app.route("/documents/<int:doc_id>/delete", methods=["POST"])
    @_require_approver
    def action_delete_document(doc_id: int):
        """Soft-delete one document from the dashboard while keeping Activity Log intact."""
        try:
            res = delete_document_record(
                cfg.db_path,
                doc_id,
                user=session["user"],
                outbox_dir=cfg.outbox_dir,
                hold_dir=cfg.hold_dir,
            )
            extra = " Previous payment file archived." if res.get("archived_output_path") else ""
            flash(f"Deleted document #{doc_id}.{extra}", "success")
        except ApprovalError as exc:
            flash(_safe_error_text(exc, cfg), "error")
        return redirect(url_for("index"))

    @app.route("/documents/delete-all", methods=["POST"])
    @_require_approver
    def action_delete_all():
        """Soft-delete all active documents after explicit confirmation checkbox."""
        if request.form.get("confirm_delete_all") != "1":
            flash("Please check the confirmation box before deleting all documents.", "error")
            return redirect(url_for("index"))
        try:
            res = delete_all_documents(
                cfg.db_path,
                user=session["user"],
                outbox_dir=cfg.outbox_dir,
                hold_dir=cfg.hold_dir,
            )
            extra = f" Archived {res['archived_count']} payment file(s)." if res["archived_count"] else ""
            flash(f"Deleted {res['deleted_count']} document(s) from the dashboard.{extra}", "success")
        except ApprovalError as exc:
            flash(_safe_error_text(exc, cfg), "error")
        return redirect(url_for("index"))

    @app.route("/documents/<int:doc_id>/mark-ready", methods=["POST"])
    @_require_approver
    def action_mark_ready(doc_id: int):
        """Manually move an eligible Needs Review invoice to Ready to Pay (requires reason + confirmation)."""
        reason = (request.form.get("reason") or "").strip()
        confirm_override = request.form.get("confirm_ready_override") == "1"
        try:
            res = move_to_ready_to_pay(
                cfg.db_path,
                doc_id,
                user=session["user"],
                reason=reason,
                confirm_override=confirm_override,
            )
            dest = "Pending (New Vendor - Not Verified)" if res["is_new_vendor"] else "Ready to Pay"
            flash(
                mask_ibans_in_text(f"Manually moved document #{doc_id} to {dest} (logged in Activity Log)."),
                "success",
            )
        except ApprovalError as exc:
            flash(_safe_error_text(exc, cfg), "error")
        return redirect(url_for("document_detail", doc_id=doc_id))

    @app.route("/documents/<int:doc_id>/reopen", methods=["POST"])
    @_require_approver
    def action_reopen(doc_id: int):
        """Explicitly reopen a decided document (including APPROVED) with a required reason."""
        reason = (request.form.get("reason") or "").strip()
        try:
            res = reopen_document(
                cfg.db_path,
                doc_id,
                user=session["user"],
                reason=reason,
                outbox_dir=cfg.outbox_dir,
                hold_dir=cfg.hold_dir,
            )
            extra = " Previous record archived safely." if res.get("archived_output_path") else ""
            flash(
                f"Reopened from {_short_status(res['old_status'])} to {_short_status(res['new_status'])}.{extra}",
                "success",
            )
        except ApprovalError as exc:
            flash(_safe_error_text(exc, cfg), "error")
        return redirect(url_for("document_detail", doc_id=doc_id))

    @app.route("/documents/<int:doc_id>/recheck", methods=["POST"])
    @_require_approver
    def action_recheck(doc_id: int):
        """Rerun deterministic checks on an undecided document against current trusted records."""
        try:
            res = recheck_document(cfg.db_path, doc_id, user=session["user"])
            flash(f"Checked again. Status: {_short_status(res['new_status'])}.", "success")
        except ApprovalError as exc:
            flash(_safe_error_text(exc, cfg), "error")
        return redirect(url_for("document_detail", doc_id=doc_id))

    @app.route("/documents/<int:doc_id>/add-supplier", methods=["POST"])
    @_require_approver
    def action_add_supplier(doc_id: int):
        """Verify and add a NEW supplier from a flagged invoice, then rerun all checks."""
        doc = get_document(cfg.db_path, doc_id)
        if doc is None:
            abort(404)
        supplier_name = (request.form.get("supplier_name") or doc.get("supplier_name") or "").strip()
        email = (request.form.get("email") or "").strip()
        phone = (request.form.get("phone") or "").strip() or None
        iban = (request.form.get("iban") or "").strip()
        note = (request.form.get("note") or "").strip()
        try:
            added = add_trusted_supplier(
                cfg.db_path,
                supplier_name=supplier_name,
                email=email,
                phone=phone,
                iban=iban,
                user=session["user"],
                note=note,
                document_id=doc_id,
            )
            msg = f"Added verified supplier {added['name']} ({added['iban_masked']})."
            if doc.get("decided_action") is None:
                rch = recheck_document(cfg.db_path, doc_id, user=session["user"])
                msg += f" Status is now {_short_status(rch['new_status'])}."
            flash(mask_ibans_in_text(msg), "success")
        except ApprovalError as exc:
            flash(_safe_error_text(exc, cfg), "error")
        return redirect(url_for("document_detail", doc_id=doc_id))

    @app.route("/documents/<int:doc_id>/verify-and-approve", methods=["POST"])
    @_require_approver
    def action_verify_and_approve(doc_id: int):
        """Server-enforced flow: verify a new vendor via trusted contact, save it, then approve payment."""
        email = (request.form.get("email") or "").strip()
        phone = (request.form.get("phone") or "").strip() or None
        note = (request.form.get("note") or "").strip()
        confirm = request.form.get("confirm_trusted_contact") == "1"
        try:
            res = verify_new_vendor_and_approve(
                cfg.db_path,
                doc_id,
                email=email,
                phone=phone,
                note=note,
                confirm_trusted_contact=confirm,
                user=session["user"],
                outbox_dir=cfg.outbox_dir,
                hold_dir=cfg.hold_dir,
            )
            flash(
                mask_ibans_in_text(
                    f"Verified & saved {res['supplier']['name']} ({res['supplier']['iban_masked']}), "
                    "and created mock payment instruction (Paid)."
                ),
                "success",
            )
        except (ApprovalError, ExecutionRefusedError, ExecutionFailedError) as exc:
            flash(_safe_error_text(exc, cfg), "error")
        return redirect(url_for("document_detail", doc_id=doc_id))

    @app.route("/documents/<int:doc_id>/retry-exec", methods=["POST"])
    @_require_approver
    def action_retry_exec(doc_id: int):
        """Retry a FAILED execution for an existing approval (never executes twice after success)."""
        try:
            res = retry_execution(cfg.db_path, doc_id, outbox_dir=cfg.outbox_dir, hold_dir=cfg.hold_dir)
            flash(mask_ibans_in_text(f"Execution retried: {res['result']}"), "success")
        except (ExecutionRefusedError, ExecutionFailedError) as exc:
            flash(_safe_error_text(exc, cfg), "error")
        return redirect(url_for("document_detail", doc_id=doc_id))

    @app.route("/documents/<int:doc_id>/iban-change", methods=["GET", "POST"])
    @_require_approver
    def iban_change(doc_id: int):
        """Document-linked two-step OTP trusted-IBAN change screen.

        The proposed new IBAN is ALWAYS pulled from the document's verified extracted field,
        never from form input. DEMO_OTP_MODE is off by default and labeled 'Demo only, no SMS is sent'.
        """
        doc = get_document(cfg.db_path, doc_id)
        if doc is None:
            abort(404)

        sup_name, verified_iban, iban_field_label = _extract_verified_iban_from_doc(doc)
        matched_sup = None
        if doc.get("matched_supplier_id") is not None:
            matched_sup = next((s for s in get_trusted_suppliers(cfg.db_path) if s["id"] == doc["matched_supplier_id"]), None)
        old_iban_masked = mask_iban(matched_sup["trusted_iban"]) if (matched_sup and matched_sup.get("trusted_iban")) else "(none)"
        new_iban_masked = mask_iban(verified_iban) if verified_iban else "(none)"

        active_challenge: dict[str, Any] | None = None
        demo_code: str | None = None
        challenge_id_param = request.args.get("challenge_id", type=int)
        if challenge_id_param:
            active_challenge = get_iban_challenge(cfg.db_path, challenge_id_param)
            if active_challenge and session.get("last_demo_challenge_id") == challenge_id_param:
                demo_code = session.get("last_demo_otp")

        if request.method == "POST":
            step = (request.form.get("step") or "").strip()
            if step == "request":
                if not verified_iban or not sup_name:
                    flash("Refused: this document has no verified extracted IBAN to propose.", "error")
                    return redirect(url_for("iban_change", doc_id=doc_id))
                channel = (request.form.get("channel") or "").strip() or None
                note = (request.form.get("note") or "").strip()
                try:
                    ch = create_iban_change_challenge(
                        cfg.db_path,
                        supplier_name=sup_name,
                        new_iban=verified_iban,
                        user=session["user"],
                        note=note,
                        demo_otp_mode=cfg.demo_otp_mode,
                        ttl_seconds=cfg.otp_ttl_seconds,
                        max_attempts=cfg.otp_max_attempts,
                        channel=channel,
                    )
                    # Store demo code briefly in the server-signed session solely for the confirmation screen.
                    session["last_demo_challenge_id"] = ch["challenge_id"]
                    session["last_demo_otp"] = ch.get("demo_otp")
                    flash("OTP challenge created (Demo only, no SMS is sent).", "info")
                    return redirect(url_for("iban_change", doc_id=doc_id, challenge_id=ch["challenge_id"]))
                except IbanVerificationError as exc:
                    flash(_safe_error_text(exc, cfg), "error")
                    return redirect(url_for("iban_change", doc_id=doc_id))

            if step == "verify":
                challenge_id = request.form.get("challenge_id", type=int) or 0
                otp_value = (request.form.get("otp") or "").strip()
                try:
                    res = verify_iban_change_challenge(
                        cfg.db_path,
                        challenge_id=challenge_id,
                        otp=otp_value,
                        user=session["user"],
                    )
                    session.pop("last_demo_challenge_id", None)
                    session.pop("last_demo_otp", None)
                    flash(
                        mask_ibans_in_text(
                            f"Trusted IBAN updated for {res['supplier']} ({res['old_iban_masked']} -> {res['new_iban_masked']}). "
                            "Run Recheck below to clear any matching invoice finding."
                        ),
                        "success",
                    )
                    return redirect(url_for("document_detail", doc_id=doc_id))
                except IbanVerificationError as exc:
                    flash(_safe_error_text(exc, cfg), "error")
                    return redirect(url_for("iban_change", doc_id=doc_id, challenge_id=challenge_id))

        return render_template(
            "iban_change.html",
            doc=doc,
            supplier_name=sup_name,
            matched_sup=matched_sup,
            old_iban_masked=old_iban_masked,
            new_iban_masked=new_iban_masked,
            iban_field_label=iban_field_label,
            verified_iban_present=bool(verified_iban),
            demo_otp_mode=cfg.demo_otp_mode,
            active_challenge=active_challenge,
            demo_code=demo_code,
        )

    def _safe_csv_cell(value: Any) -> str:
        """Neutralize CSV formula injection (Excel/Sheets) for exported report cells."""
        text = mask_ibans_in_text(str(value if value is not None else ""))
        if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
            return "'" + text
        return text

    def _parse_money(raw: Any) -> Decimal:
        """Parse a normalized decimal string safely for read-only report totals."""
        if raw is None:
            return Decimal("0.00")
        try:
            return Decimal(str(raw).replace(",", "").strip())
        except (InvalidOperation, ValueError):
            return Decimal("0.00")

    def _month_label(ym: str) -> str:
        """Format YYYY-MM into a friendly short label such as 'Dec 2026'."""
        try:
            return datetime.strptime(ym, "%Y-%m").strftime("%b %Y")
        except ValueError:
            return ym

    def _build_monthly_report(selected_month: str = "") -> dict[str, Any]:
        """Aggregate read-only monthly, status, and supplier analytics from SQLite documents."""
        docs, _all_counts = _annotate_and_bucket_docs(list_documents(cfg.db_path))
        all_months: set[str] = set()
        for d in docs:
            src_date = (d.get("invoice_date_iso") or d.get("created_at") or "")[:7]
            if re.match(r"^\d{4}-\d{2}$", src_date):
                all_months.add(src_date)
        sorted_months = sorted(all_months)
        active_docs = [
            d for d in docs
            if not selected_month or (d.get("invoice_date_iso") or d.get("created_at") or "")[:7] == selected_month
        ]

        monthly_map: dict[str, dict[str, Any]] = {}
        for d in docs:
            ym = (d.get("invoice_date_iso") or d.get("created_at") or "Unknown")[:7]
            if not re.match(r"^\d{4}-\d{2}$", ym):
                ym = "Unknown"
            bucket = monthly_map.setdefault(
                ym,
                {
                    "month": ym,
                    "label": _month_label(ym),
                    "total_docs": 0,
                    "invoices": 0,
                    "letters": 0,
                    "approved_count": 0,
                    "pending_count": 0,
                    "flagged_count": 0,
                    "rejected_count": 0,
                    "overdue_count": 0,
                    "spend_total": Decimal("0.00"),
                    "approved_spend": Decimal("0.00"),
                },
            )
            bucket["total_docs"] += 1
            if d.get("document_type") == "invoice":
                bucket["invoices"] += 1
            elif d.get("document_type") == "supplier_letter":
                bucket["letters"] += 1
            st = d.get("status") or ""
            amt = _parse_money(d.get("total"))
            if d.get("document_type") == "invoice":
                bucket["spend_total"] += amt
            if st in ("APPROVED", "APPROVED_FOR_PAYMENT"):
                bucket["approved_count"] += 1
                bucket["approved_spend"] += amt
            elif st == "PENDING_APPROVAL":
                bucket["pending_count"] += 1
            elif st in ("FLAGGED", "NEEDS_CLARIFICATION", "FAILED"):
                bucket["flagged_count"] += 1
            elif st == "REJECTED":
                bucket["rejected_count"] += 1
            if d.get("overdue"):
                bucket["overdue_count"] += 1

        monthly_rows = [monthly_map[k] for k in sorted(monthly_map.keys())]
        max_spend = max((r["spend_total"] for r in monthly_rows), default=Decimal("0.00"))
        for r in monthly_rows:
            r["bar_pct"] = int((r["spend_total"] / max_spend * 100)) if max_spend > 0 else 0
            r["approved_bar_pct"] = int((r["approved_spend"] / max_spend * 100)) if max_spend > 0 else 0
            r["spend_str"] = f"{r['spend_total']:.2f}"
            r["approved_spend_str"] = f"{r['approved_spend']:.2f}"

        # Status breakdown using the EXACT same 6 mutually exclusive buckets as Documents tabs.
        status_groups = [
            ("READY_TO_PAY", "Ready to Pay", "tone-blue", "#2563eb"),
            ("PENDING", "Pending", "tone-amber", "#d97706"),
            ("NEEDS_REVIEW", "Needs Review", "tone-orange", "#ea580c"),
            ("REJECTED", "Rejected", "tone-red", "#dc2626"),
            ("APPROVED", "Approved", "tone-indigo", "#4f46e5"),
            ("PAID", "Paid", "tone-slate", "#1e3a8a"),
        ]
        total_active = len(active_docs)
        circumference = 263.89
        offset_acc = 0.0
        status_bars = []
        donut_segments = []
        for bucket_key, lbl, tone, color in status_groups:
            cnt = sum(1 for d in active_docs if d.get("bucket") == bucket_key)
            pct = round((cnt / total_active) * 100) if total_active else 0
            status_bars.append({"code": bucket_key, "label": lbl, "count": cnt, "pct": pct, "tone": tone, "color": color})
            if cnt > 0 and total_active > 0:
                seg_len = (cnt / total_active) * circumference
                donut_segments.append({
                    "label": lbl,
                    "count": cnt,
                    "pct": pct,
                    "color": color,
                    "dasharray": f"{seg_len:.2f} {circumference:.2f}",
                    "dashoffset": f"{-offset_acc:.2f}",
                })
                offset_acc += seg_len

        # Top suppliers spend aggregation
        sup_map: dict[str, dict[str, Any]] = {}
        currencies: set[str] = set()
        for d in active_docs:
            if d.get("currency"):
                currencies.add(d["currency"])
            name = d.get("supplier_name") or "Unknown Supplier"
            sb = sup_map.setdefault(name, {"supplier": name, "count": 0, "spend": Decimal("0.00"), "flagged": 0})
            sb["count"] += 1
            if d.get("document_type") == "invoice":
                sb["spend"] += _parse_money(d.get("total"))
            if d.get("status") == "FLAGGED":
                sb["flagged"] += 1
        sup_rows = sorted(sup_map.values(), key=lambda x: (x["spend"], x["count"]), reverse=True)
        max_sup = max((s["spend"] for s in sup_rows), default=Decimal("0.00"))
        total_spend_all = sum((s["spend"] for s in sup_rows), Decimal("0.00"))
        for idx, s in enumerate(sup_rows, start=1):
            s["rank"] = idx
            s["bar_pct"] = int((s["spend"] / max_sup * 100)) if max_sup > 0 else 0
            s["share_pct"] = round(float(s["spend"] / total_spend_all * 100)) if total_spend_all > 0 else 0
            s["spend_str"] = f"{s['spend']:.2f}"

        total_spend = sum((_parse_money(d.get("total")) for d in active_docs if d.get("document_type") == "invoice"), Decimal("0.00"))
        approved_spend = sum((_parse_money(d.get("total")) for d in active_docs if d.get("status") in ("APPROVED", "APPROVED_FOR_PAYMENT")), Decimal("0.00"))
        pending_spend = sum((_parse_money(d.get("total")) for d in active_docs if d.get("status") == "PENDING_APPROVAL"), Decimal("0.00"))
        ready_count = sum(1 for d in active_docs if d.get("status") in ("PENDING_APPROVAL", "APPROVED", "APPROVED_FOR_PAYMENT"))
        ready_pct = round((ready_count / total_active) * 100) if total_active else 0
        attention_count = sum(1 for d in active_docs if d.get("status") in ("FLAGGED", "NEEDS_CLARIFICATION", "FAILED", "ON_HOLD", "AWAITING_SUPPLIER") or d.get("overdue"))
        currency_label = next(iter(currencies)) if len(currencies) == 1 else ("Mixed" if currencies else "")

        return {
            "months": sorted_months,
            "month_options": [{"value": m, "label": _month_label(m)} for m in sorted_months],
            "selected_month": selected_month,
            "monthly_rows": monthly_rows,
            "status_bars": status_bars,
            "donut_segments": donut_segments,
            "supplier_rows": sup_rows,
            "kpis": {
                "doc_count": total_active,
                "total_spend": f"{total_spend:.2f}",
                "approved_spend": f"{approved_spend:.2f}",
                "pending_spend": f"{pending_spend:.2f}",
                "ready_count": ready_count,
                "ready_pct": ready_pct,
                "attention_count": attention_count,
                "currency": currency_label,
                "mixed_currency": len(currencies) > 1,
            },
        }

    @app.route("/reports")
    @_require_login
    def reports():
        """Render the read-only local monthly BI report (pure SVG/CSS, no external Power BI/CDN)."""
        selected_month = (request.args.get("month") or "").strip()
        report = _build_monthly_report(selected_month)
        return render_template("reports.html", report=report, mongo_status=_get_mongo_status())

    @app.route("/reports/export.csv")
    @_require_login
    def reports_export_csv():
        """Download the monthly summary table as a formula-safe CSV with no full IBANs."""
        report = _build_monthly_report()
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "Month", "Documents", "Invoices", "Bank Letters",
            "Approved Count", "Pending Count", "Flagged Count",
            "Rejected Count", "Overdue Count", "Invoice Total", "Approved Total",
        ])
        for r in report["monthly_rows"]:
            writer.writerow([
                _safe_csv_cell(r["label"]),
                r["total_docs"],
                r["invoices"],
                r["letters"],
                r["approved_count"],
                r["pending_count"],
                r["flagged_count"],
                r["rejected_count"],
                r["overdue_count"],
                _safe_csv_cell(r["spend_str"]),
                _safe_csv_cell(r["approved_spend_str"]),
            ])
        return Response(
            buf.getvalue(),
            mimetype="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="hopn_monthly_report.csv"'},
        )

    @app.route("/audit")
    @_require_login
    def audit():
        """Render the read-only chronological UTC activity log with filters and masked IBANs."""
        event_filter = (request.args.get("event") or "").strip().lower()
        doc_map = {d["id"]: d for d in list_documents(cfg.db_path)}
        all_entries = []
        for e in get_audit_log(cfg.db_path):
            ev = e["event_type"] or ""
            if ev == "PROPOSED":
                group = "checked"
            elif ev in ("APPROVE_PROPOSED", "OVERRIDE", "MANUAL_READY_OVERRIDE"):
                group = "decisions"
            elif ev == "EXECUTED":
                group = "executed"
            elif "FAIL" in ev:
                group = "failed"
            else:
                group = "other"

            doc_info = doc_map.get(e.get("document_id"))
            new_st = e.get("new_status") or ""
            is_pending_or_issue = new_st in ("PENDING_APPROVAL", "FLAGGED", "NEEDS_CLARIFICATION") or bool(
                doc_info and doc_info.get("overdue")
            )
            parsed_details: dict[str, Any] = {}
            if e.get("details_json"):
                try:
                    raw_d = json.loads(e["details_json"])
                    if isinstance(raw_d, dict):
                        parsed_details = raw_d
                except ValueError:
                    parsed_details = {}
            change_lines: list[str] = []
            for ck, cpair in (parsed_details.get("changes") or {}).items():
                if isinstance(cpair, dict):
                    old_v = mask_iban(str(cpair.get("old") or "")) if "iban" in ck.lower() else mask_ibans_in_text(str(cpair.get("old") or ""))
                    new_v = mask_iban(str(cpair.get("new") or "")) if "iban" in ck.lower() else mask_ibans_in_text(str(cpair.get("new") or ""))
                    change_lines.append(f"{_friendly_field(ck)}: {old_v or '(empty)'} -> {new_v or '(empty)'}")
            failed_list = [_friendly_code(x) for x in (parsed_details.get("failed_checks") or [])]
            skipped_list = [_friendly_code(x) for x in (parsed_details.get("skipped_checks") or [])]
            missing_pay = [str(x) for x in (parsed_details.get("missing_payment_fields") or [])]
            all_entries.append(
                {
                    **e,
                    "group": group,
                    "is_pending_or_issue": is_pending_or_issue,
                    "doc_filename": (doc_info.get("display_name") or doc_info["filename"]) if doc_info else None,
                    "doc_supplier": doc_info["supplier_name"] if doc_info else None,
                    "doc_invoice_number": doc_info["invoice_number"] if doc_info else None,
                    "doc_type": doc_info["document_type"] if doc_info else None,
                    "doc_total": doc_info["total"] if doc_info else None,
                    "doc_currency": doc_info["currency"] if doc_info else None,
                    "doc_issue_date": doc_info["invoice_date_iso"] if doc_info else None,
                    "doc_due_date": doc_info["due_date_iso"] if doc_info else None,
                    "doc_overdue": bool(doc_info.get("overdue")) if doc_info else False,
                    "doc_overdue_days": doc_info.get("overdue_days", 0) if doc_info else 0,
                    "reason": mask_ibans_in_text(str(e["reason"] or "")),
                    "override_reason": mask_ibans_in_text(str(e["override_reason"] or "")),
                    "execution_result": mask_ibans_in_text(str(e["execution_result"] or "")),
                    "change_lines": change_lines,
                    "failed_checks_labels": failed_list,
                    "skipped_checks_labels": skipped_list,
                    "missing_payment_fields": missing_pay,
                }
            )

        audit_stats = {
            "total": len(all_entries),
            "pending_issues": sum(1 for x in all_entries if x["is_pending_or_issue"]),
            "checked": sum(1 for x in all_entries if x["group"] == "checked"),
            "decisions": sum(1 for x in all_entries if x["group"] == "decisions"),
            "executed": sum(1 for x in all_entries if x["group"] == "executed"),
            "failed": sum(1 for x in all_entries if x["group"] == "failed"),
        }
        if event_filter == "issues":
            filtered = [x for x in all_entries if x["is_pending_or_issue"]]
        elif event_filter:
            filtered = [x for x in all_entries if x["group"] == event_filter]
        else:
            filtered = list(all_entries)
        # Show newest activity first for easier human scanning.
        filtered.reverse()
        return render_template(
            "audit.html",
            entries=filtered,
            audit_stats=audit_stats,
            event_filter=event_filter,
        )

    return app


def main() -> int:
    """Run the local-only Flask development server (127.0.0.1, debug=False) or hash a password."""
    parser = argparse.ArgumentParser(description="HOPn local Flask review UI (127.0.0.1 only, debug off).")
    parser.add_argument("--hash-password", action="store_true", help="Interactively generate a Werkzeug password hash.")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()

    if args.hash_password:
        pw = getpass.getpass("Enter password to hash: ")
        print(generate_password_hash(pw))
        return 0

    app = create_app()
    # Explicitly bind loopback only with debug disabled.
    app.run(host="127.0.0.1", port=args.port, debug=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
