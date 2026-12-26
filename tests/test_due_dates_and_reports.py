"""Tests for due-date urgency labels, sorting, impossible dates, and matching Documents/Reports counts."""

from __future__ import annotations

import re
from datetime import date
from pathlib import Path

from werkzeug.security import generate_password_hash

from src.checks import parse_date_strict
from src.config import Settings
from src.db import connect, init_db, seed_trusted_suppliers
from web_app import create_app


def _login(client, username: str, password: str) -> None:
    html = client.get("/login").get_data(as_text=True)
    tok = re.search(r'name="csrf_token"\s+value="([^"]+)"', html).group(1)
    client.post("/login", data={"csrf_token": tok, "username": username, "password": password})


def test_impossible_date_returns_none_never_crashes() -> None:
    assert parse_date_strict("30/02/2026") is None
    assert parse_date_strict("02/30/2026") is None
    assert parse_date_strict("29/02/2026") is None  # 2026 is not a leap year
    assert parse_date_strict("29/02/2024") == date(2024, 2, 29)  # leap year works


def test_due_date_labels_sorting_and_matching_counts(tmp_path: Path) -> None:
    db = tmp_path / "due.db"
    init_db(db)
    seed_trusted_suppliers(
        db,
        [{"name": "Saved Co", "email": "ap@saved.example", "phone": "+31-20-555-0100", "iban": "DE97999900001111222233"}],
    )
    conn = connect(db)
    try:
        rows = [
            # Intentionally inserted out of urgency order!
            ("later.pdf", "PENDING_APPROVAL", "2027-01-20", "2026-12-26", 0, 0, '{"is_new_vendor": false}'),
            ("soon.pdf", "PENDING_APPROVAL", "2026-12-29", "2026-12-26", 0, 0, '{"is_new_vendor": false}'),
            ("today.pdf", "PENDING_APPROVAL", "2026-12-26", "2026-12-26", 0, 0, '{"is_new_vendor": true}'),
            ("overdue.pdf", "PENDING_APPROVAL", "2026-12-21", "2026-12-26", 1, 5, '{"is_new_vendor": false}'),
            ("nodate.pdf", "REJECTED", None, "2026-12-26", 0, 0, "{}"),
        ]
        for fname, st, due_iso, as_of, od, od_days, cjson in rows:
            conn.execute(
                """
                INSERT INTO documents (
                    filename, file_path, as_of_date, document_type, status,
                    overdue, overdue_days, supplier_name, due_date_iso, checks_json, created_at
                ) VALUES (?, ?, ?, 'invoice', ?, ?, ?, 'Saved Co', ?, ?, '2026-12-26T00:00:00+00:00')
                """,
                (fname, str(tmp_path / fname), as_of, st, od, od_days, due_iso, cjson),
            )
        conn.execute("COMMIT") if conn.in_transaction else None
    finally:
        conn.close()

    app = create_app(
        settings=Settings(db_path=db, outbox_dir=tmp_path / "outbox", hold_dir=tmp_path / "hold", mongodb_uri=""),
        users={"alice": {"password_hash": generate_password_hash("pw"), "role": "approver"}},
        secret_key="due-key",
    )
    app.config["TESTING"] = True
    c = app.test_client()
    _login(c, "alice", "pw")

    home = c.get("/").get_data(as_text=True)
    # Plain-English due date labels + urgency CSS classes
    assert "5 days overdue" in home and "due-overdue" in home
    assert "Due today" in home and "due-soon" in home
    assert "Due in 3 days" in home
    assert "Due in 25 days" in home and "due-normal" in home

    # Sorted most urgent first: overdue -> today -> soon (+3d) -> later (+25d) -> undated
    pos = [home.index(n) for n in ("overdue.pdf", "today.pdf", "soon.pdf", "later.pdf", "nodate.pdf")]
    assert pos == sorted(pos), f"Not sorted most urgent first: {pos}"

    # Documents tab counts match Reports counts exactly
    tabs = {
        lbl.strip(): int(cnt)
        for lbl, cnt in re.findall(r'<a class="pill-tab[^"]*"[^>]*>.*?([A-Za-z ]+?)\s*<span class="pill-count">(\d+)</span>', home, re.S)
    }
    assert tabs == {
        "All": 5,
        "Ready to Pay": 3,
        "Pending": 1,
        "Needs Review": 0,
        "Rejected": 1,
        "Approved": 0,
        "Paid": 0,
    }
    rep = c.get("/reports").get_data(as_text=True)
    for k in ("Ready to Pay", "Pending", "Needs Review", "Rejected", "Approved", "Paid"):
        assert f'<span class="hbar-name">{k}</span>' in rep
        assert f'<span class="hbar-val">{tabs[k]} (' in rep
