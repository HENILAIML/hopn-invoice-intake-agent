"""SQLite storage layer (the ONLY source of truth).

Uses standard-library sqlite3 for simplicity and explicit transaction control.
The audit_log table is protected by SQLite BEFORE UPDATE / BEFORE DELETE triggers
so entries are strictly append-only.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.checks import normalize_iban, normalize_supplier_name

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS trusted_suppliers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    normalized_name TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL,
    phone TEXT,
    trusted_iban TEXT,
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    update_note TEXT
);

CREATE TABLE IF NOT EXISTS documents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename TEXT NOT NULL,
    file_path TEXT NOT NULL,
    sha256 TEXT,
    size_bytes INTEGER,
    page_count INTEGER,
    as_of_date TEXT NOT NULL,
    document_type TEXT,
    status TEXT NOT NULL,
    proposed_action TEXT,
    proposal_reason TEXT,
    confidence TEXT,
    overdue INTEGER NOT NULL DEFAULT 0,
    overdue_days INTEGER NOT NULL DEFAULT 0,
    supplier_name TEXT,
    normalized_supplier TEXT,
    invoice_number TEXT,
    normalized_invoice_number TEXT,
    invoice_date_iso TEXT,
    due_date_iso TEXT,
    currency TEXT,
    total TEXT,
    extracted_iban_masked TEXT,
    visible_text TEXT,
    hidden_spans_json TEXT,
    verified_extraction_json TEXT,
    checks_json TEXT,
    matched_supplier_id INTEGER REFERENCES trusted_suppliers(id),
    error_message TEXT,
    model TEXT,
    prompt_version TEXT,
    extraction_mode TEXT,
    decided_action TEXT,
    decided_by TEXT,
    decided_at TEXT,
    executed_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    document_id INTEGER NOT NULL REFERENCES documents(id),
    code TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    message TEXT NOT NULL,
    evidence TEXT,
    related_document_id INTEGER REFERENCES documents(id),
    resolved INTEGER NOT NULL DEFAULT 0,
    resolved_by TEXT,
    resolved_at TEXT,
    resolution_note TEXT
);

CREATE TABLE IF NOT EXISTS corrections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    document_id INTEGER NOT NULL REFERENCES documents(id),
    field_path TEXT NOT NULL,
    original_value TEXT,
    corrected_value TEXT,
    corrected_by TEXT NOT NULL,
    corrected_at TEXT NOT NULL,
    reason TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    document_id INTEGER NOT NULL UNIQUE REFERENCES documents(id),
    approver_name TEXT NOT NULL,
    decision_type TEXT NOT NULL,
    action TEXT NOT NULL,
    override_reason TEXT,
    old_status TEXT NOT NULL,
    new_status TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS executions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    document_id INTEGER NOT NULL UNIQUE REFERENCES documents(id),
    approval_id INTEGER NOT NULL REFERENCES approvals(id),
    action TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'SUCCEEDED',
    result TEXT NOT NULL,
    error_message TEXT,
    output_path TEXT,
    executed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    document_id INTEGER REFERENCES documents(id),
    event_type TEXT NOT NULL,
    proposal TEXT,
    reason TEXT,
    confidence TEXT,
    approver_name TEXT,
    decision TEXT,
    override_reason TEXT,
    timestamp TEXT NOT NULL,
    old_status TEXT,
    new_status TEXT,
    execution_result TEXT,
    details_json TEXT
);

CREATE TABLE IF NOT EXISTS iban_change_challenges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    supplier_id INTEGER NOT NULL REFERENCES trusted_suppliers(id),
    supplier_name TEXT NOT NULL,
    old_iban_masked TEXT NOT NULL,
    new_iban TEXT NOT NULL,
    new_iban_masked TEXT NOT NULL,
    contact_channel TEXT NOT NULL,
    trusted_contact TEXT NOT NULL,
    otp_salt TEXT NOT NULL,
    otp_hash TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    status TEXT NOT NULL DEFAULT 'PENDING',
    requested_by TEXT NOT NULL,
    verified_by TEXT,
    note TEXT NOT NULL,
    demo_mode INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    verified_at TEXT
);

CREATE TRIGGER IF NOT EXISTS audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only and cannot be updated');
END;

CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only and cannot be deleted');
END;
"""


def utc_now_iso() -> str:
    """ISO-8601 UTC timestamp with explicit timezone offset."""
    return datetime.now(timezone.utc).isoformat()


def connect(db_path: Path) -> sqlite3.Connection:
    """Open SQLite with foreign keys enabled and explicit transaction control (autocommit off)."""
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=10.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: Path) -> None:
    """Create tables/triggers idempotently and migrate older executions columns without data loss."""
    conn = connect(db_path)
    try:
        conn.executescript(SCHEMA_SQL)
        # Non-destructive schema migration for older local databases
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(executions)").fetchall()}
        if "status" not in cols:
            conn.execute("ALTER TABLE executions ADD COLUMN status TEXT NOT NULL DEFAULT 'SUCCEEDED'")
        if "error_message" not in cols:
            conn.execute("ALTER TABLE executions ADD COLUMN error_message TEXT")
        doc_cols = {r["name"] for r in conn.execute("PRAGMA table_info(documents)").fetchall()}
        if "display_name" not in doc_cols:
            conn.execute("ALTER TABLE documents ADD COLUMN display_name TEXT")
        if "deleted_at" not in doc_cols:
            conn.execute("ALTER TABLE documents ADD COLUMN deleted_at TEXT")
        if "deleted_by" not in doc_cols:
            conn.execute("ALTER TABLE documents ADD COLUMN deleted_by TEXT")
    finally:
        conn.close()


def set_document_display_name(db_path: Path, doc_id: int, display_name: str) -> None:
    """Persist a sanitized human-facing filename without altering the random UUID file path on disk."""
    conn = connect(db_path)
    try:
        conn.execute("UPDATE documents SET display_name = ? WHERE id = ?", (display_name, doc_id))
    finally:
        conn.close()


def seed_trusted_suppliers(
    db_path: Path,
    suppliers: list[dict[str, Any]],
    *,
    seeded_by: str = "system_seed",
) -> None:
    """Idempotently seed trusted suppliers without overwriting existing IBANs."""
    init_db(db_path)
    now = utc_now_iso()
    conn = connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        for sup in suppliers:
            norm = normalize_supplier_name(sup["name"])
            iban_norm = normalize_iban(sup.get("iban") or sup.get("trusted_iban"))
            conn.execute(
                """
                INSERT OR IGNORE INTO trusted_suppliers
                    (name, normalized_name, email, phone, trusted_iban, updated_at, updated_by, update_note)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sup["name"],
                    norm,
                    sup["email"],
                    sup.get("phone"),
                    iban_norm or None,
                    now,
                    seeded_by,
                    "Initial synthetic seed",
                ),
            )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def get_trusted_suppliers(db_path: Path) -> list[dict[str, Any]]:
    """Return all trusted supplier rows ordered by id; does not mask IBANs (used for matching)."""
    conn = connect(db_path)
    try:
        rows = conn.execute("SELECT * FROM trusted_suppliers ORDER BY id").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_earlier_documents_for_dup_check(
    conn: sqlite3.Connection,
    *,
    exclude_document_id: int | None = None,
) -> list[dict[str, Any]]:
    """Return active non-FAILED docs plus any soft-deleted doc that was ALREADY executed for payment.

    Ensures deleting and re-uploading a paid invoice can never bypass duplicate detection.
    """
    if exclude_document_id is None:
        rows = conn.execute(
            """
            SELECT id, sha256, document_type, status, supplier_name, normalized_supplier,
                   invoice_number, normalized_invoice_number, invoice_date_iso,
                   currency, total, extracted_iban_masked, verified_extraction_json,
                   executed_at, deleted_at
            FROM documents
            WHERE status != 'FAILED'
              AND (
                deleted_at IS NULL
                OR EXISTS (
                    SELECT 1 FROM executions e
                    WHERE e.document_id = documents.id
                      AND e.action = 'APPROVE_FOR_PAYMENT'
                      AND e.status = 'SUCCEEDED'
                )
              )
            ORDER BY id
            """
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT id, sha256, document_type, status, supplier_name, normalized_supplier,
                   invoice_number, normalized_invoice_number, invoice_date_iso,
                   currency, total, extracted_iban_masked, verified_extraction_json,
                   executed_at, deleted_at
            FROM documents
            WHERE status != 'FAILED' AND id != ?
              AND (
                (id < ? AND deleted_at IS NULL)
                OR EXISTS (
                    SELECT 1 FROM executions e
                    WHERE e.document_id = documents.id
                      AND e.action = 'APPROVE_FOR_PAYMENT'
                      AND e.status = 'SUCCEEDED'
                )
              )
            ORDER BY id
            """,
            (exclude_document_id, exclude_document_id),
        ).fetchall()
    return [dict(r) for r in rows]


def find_executed_payment_duplicate(
    conn: sqlite3.Connection,
    *,
    sha256: str | None,
    norm_sup: str | None,
    norm_num: str | None,
    exclude_doc_id: int,
) -> int | None:
    """Return the document ID if an identical file or supplier+invoice number already executed payment."""
    if sha256:
        row = conn.execute(
            """
            SELECT d.id FROM documents d
            JOIN executions e ON e.document_id = d.id
            WHERE d.id != ? AND d.sha256 = ?
              AND e.action = 'APPROVE_FOR_PAYMENT' AND e.status = 'SUCCEEDED'
            LIMIT 1
            """,
            (exclude_doc_id, sha256),
        ).fetchone()
        if row is not None:
            return int(row["id"])
    if norm_sup and norm_num:
        row = conn.execute(
            """
            SELECT d.id FROM documents d
            JOIN executions e ON e.document_id = d.id
            WHERE d.id != ? AND d.document_type = 'invoice'
              AND d.normalized_supplier = ? AND d.normalized_invoice_number = ?
              AND e.action = 'APPROVE_FOR_PAYMENT' AND e.status = 'SUCCEEDED'
            LIMIT 1
            """,
            (exclude_doc_id, norm_sup, norm_num),
        ).fetchone()
        if row is not None:
            return int(row["id"])
    return None


def append_audit(
    conn: sqlite3.Connection,
    *,
    document_id: int | None,
    event_type: str,
    proposal: str | None = None,
    reason: str | None = None,
    confidence: str | None = None,
    approver_name: str | None = None,
    decision: str | None = None,
    override_reason: str | None = None,
    old_status: str | None = None,
    new_status: str | None = None,
    execution_result: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Append one immutable UTC audit entry; callers must pass masked IBANs and no secrets."""
    conn.execute(
        """
        INSERT INTO audit_log (
            document_id, event_type, proposal, reason, confidence,
            approver_name, decision, override_reason, timestamp,
            old_status, new_status, execution_result, details_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            document_id,
            event_type,
            proposal,
            reason,
            confidence,
            approver_name,
            decision,
            override_reason,
            utc_now_iso(),
            old_status,
            new_status,
            execution_result,
            json.dumps(details) if details is not None else None,
        ),
    )


def get_document(db_path: Path, doc_id: int, *, include_deleted: bool = False) -> dict[str, Any] | None:
    """Load one document with findings, corrections, approval, and execution; returns None if absent/deleted."""
    conn = connect(db_path)
    try:
        if include_deleted:
            row = conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
        else:
            row = conn.execute(
                "SELECT * FROM documents WHERE id = ? AND deleted_at IS NULL", (doc_id,)
            ).fetchone()
        if row is None:
            return None
        doc = dict(row)
        findings = conn.execute(
            "SELECT * FROM findings WHERE document_id = ? ORDER BY id", (doc_id,)
        ).fetchall()
        corrections = conn.execute(
            "SELECT * FROM corrections WHERE document_id = ? ORDER BY id", (doc_id,)
        ).fetchall()
        approval = conn.execute(
            "SELECT * FROM approvals WHERE document_id = ?", (doc_id,)
        ).fetchone()
        execution = conn.execute(
            "SELECT * FROM executions WHERE document_id = ?", (doc_id,)
        ).fetchone()
        doc["findings"] = [dict(f) for f in findings]
        doc["corrections"] = [dict(c) for c in corrections]
        doc["approval"] = dict(approval) if approval else None
        doc["execution"] = dict(execution) if execution else None
        return doc
    finally:
        conn.close()


def list_documents(db_path: Path) -> list[dict[str, Any]]:
    """Return summary rows for all active (non-deleted) documents without raw extracted text or full IBANs."""
    conn = connect(db_path)
    try:
        rows = conn.execute(
            """
            SELECT id, filename, COALESCE(display_name, filename) AS display_name,
                   document_type, status, proposed_action, proposal_reason,
                   confidence, overdue, overdue_days, as_of_date, supplier_name,
                   invoice_number, invoice_date_iso, due_date_iso, currency, total, decided_action, decided_by,
                   error_message, created_at
            FROM documents
            WHERE deleted_at IS NULL
            ORDER BY id
            """
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_audit_log(db_path: Path, document_id: int | None = None) -> list[dict[str, Any]]:
    """Return append-only audit log rows ordered chronologically, optionally filtered by document id."""
    conn = connect(db_path)
    try:
        if document_id is not None:
            rows = conn.execute(
                "SELECT * FROM audit_log WHERE document_id = ? ORDER BY id",
                (document_id,),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()
