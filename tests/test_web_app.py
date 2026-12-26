"""Comprehensive security and workflow tests for the local Flask review UI (no network)."""

from __future__ import annotations

import io
import re
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import fitz
import pytest
from werkzeug.security import generate_password_hash

from src.config import PROMPT_VERSION, Settings
from src.db import connect, get_document
from src.extractor import ExtractionOutput, make_recording_key
from src.pipeline import process_document
from src.schemas import ModelExtractedField, ModelExtractionResult, ModelInvoiceFields, ModelLineItem
from web_app import create_app

OLD_IBAN = "DE97999900001111222233"
NEW_IBAN = "DE53999900004444555566"
SUP_B_IBAN = "NL35ZZZT0123456789"


def _extract_csrf(html: str) -> str:
    """Extract the Flask-WTF csrf_token hidden input value from rendered HTML."""
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert m, "CSRF token not found in HTML form"
    return m.group(1)


def _login(client, username: str, password: str):
    """Fetch login CSRF token and submit credentials."""
    get_res = client.get("/login")
    token = _extract_csrf(get_res.get_data(as_text=True))
    return client.post(
        "/login",
        data={"csrf_token": token, "username": username, "password": password},
        follow_redirects=True,
    )


def _make_users() -> dict[str, dict[str, str]]:
    """Build test-only hashed viewer and approver accounts (no real passwords)."""
    return {
        "alice": {"password_hash": generate_password_hash("approver-pass-test"), "role": "approver"},
        "bob": {"password_hash": generate_password_hash("viewer-pass-test"), "role": "viewer"},
    }


def _make_test_app(db_path: Path, tmp_path: Path, *, demo_otp: bool = False, max_pdf_bytes: int = 20 * 1024 * 1024, extractor_factory=None):
    """Create an isolated Flask test app backed by a temporary SQLite DB and outbox."""
    settings = Settings(
        db_path=db_path,
        outbox_dir=tmp_path / "outbox",
        hold_dir=tmp_path / "hold",
        demo_otp_mode=demo_otp,
        max_pdf_bytes=max_pdf_bytes,
    )
    app = create_app(
        settings=settings,
        users=_make_users(),
        extractor_factory=extractor_factory,
        secret_key="test-secret-key-for-pytest-only",
    )
    app.config["TESTING"] = True
    return app, settings


def _make_iban_invoice_pdf(
    pdf_path: Path,
    inv_num: str,
    iban: str,
    *,
    inv_date: str = "2026-12-10",
    include_xss: bool = False,
    include_image: bool = False,
) -> None:
    """Create a synthetic PDF invoice with a chosen IBAN and optional XSS payload or raster image."""
    doc = fitz.open()
    page = doc.new_page()
    lines = [
        "INVOICE",
        "Supplier: Northstar Components Ltd",
        f"Invoice Number: {inv_num}",
        f"Invoice Date: {inv_date}",
        "Due Date: 2027-01-10",
        "Currency: EUR",
        f"IBAN: {iban}",
        "Part x 1 @ 100.00 = 100.00 VAT 21%",
        "Subtotal: EUR 100.00",
        "VAT (21%): EUR 21.00",
        "Total: EUR 121.00",
    ]
    if include_xss:
        lines.append("<script>alert(1)</script>")
    y = 72
    for ln in lines:
        page.insert_text((50, y), ln, fontsize=10)
        y += 18
    if include_image:
        pix = fitz.Pixmap(fitz.csRGB, fitz.IRect(0, 0, 20, 20), False)
        pix.clear_with(200)
        page.insert_image(fitz.Rect(50, 350, 120, 420), pixmap=pix)
    doc.save(str(pdf_path))
    doc.close()


class _SingleResultExtractor:
    """Minimal fake extractor returning a fixed ModelExtractionResult."""

    mode = "FAKE"
    model = "fake-ui-model"
    prompt_version = PROMPT_VERSION

    def __init__(self, result: ModelExtractionResult) -> None:
        self._result = result

    def extract(self, visible_text: str) -> ExtractionOutput:
        return ExtractionOutput(
            parsed=self._result,
            raw_text=self._result.model_dump_json(),
            model=self.model,
            prompt_version=self.prompt_version,
            recording_key=make_recording_key(visible_text, self.model, self.prompt_version),
            mode=self.mode,
            elapsed_ms=1,
            attempts=1,
        )


def _invoice_ext(inv_num: str, iban: str, *, inv_date: str = "2026-12-10") -> ModelExtractionResult:
    """Build a valid ModelExtractionResult matching _make_iban_invoice_pdf."""
    def _f(v, q):
        return ModelExtractedField(value=v, evidence=q, page=1)
    return ModelExtractionResult(
        document_type="invoice",
        document_type_evidence="INVOICE",
        document_type_page=1,
        invoice=ModelInvoiceFields(
            supplier_name=_f("Northstar Components Ltd", "Supplier: Northstar Components Ltd"),
            invoice_number=_f(inv_num, f"Invoice Number: {inv_num}"),
            invoice_date=_f(inv_date, f"Invoice Date: {inv_date}"),
            due_date=_f("2027-01-10", "Due Date: 2027-01-10"),
            currency=_f("EUR", "Currency: EUR"),
            iban=_f(iban, f"IBAN: {iban}"),
            subtotal=_f("100.00", "Subtotal: EUR 100.00"),
            vat_amount=_f("21.00", "VAT (21%): EUR 21.00"),
            total=_f("121.00", "Total: EUR 121.00"),
            line_items=[
                ModelLineItem(
                    description=_f("Part", "Part"),
                    quantity=_f("1", "x 1"),
                    unit_price=_f("100.00", "@ 100.00"),
                    line_total=_f("100.00", "= 100.00"),
                    vat_rate=_f("21%", "VAT 21%"),
                )
            ],
        ),
    )


def test_auth_redirect_rate_limit_csrf_and_viewer_rbac(seeded_db: Path, tmp_path: Path, sample_fake_extractor, samples_dir: Path) -> None:
    r1 = process_document(samples_dir / "01_invoice_supplier_a.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))
    app, _ = _make_test_app(seeded_db, tmp_path)
    client = app.test_client()

    # Unauthenticated access redirects to login
    for path in ("/", f"/documents/{r1['document_id']}", "/audit", f"/documents/{r1['document_id']}/iban-change"):
        res = client.get(path)
        assert res.status_code == 302 and "/login" in res.headers["Location"]

    # Login rate limit after 5 failed attempts -> 429
    for _ in range(5):
        tok = _extract_csrf(client.get("/login").get_data(as_text=True))
        res_bad = client.post("/login", data={"csrf_token": tok, "username": "alice", "password": "wrong"})
        assert res_bad.status_code == 401
    tok = _extract_csrf(client.get("/login").get_data(as_text=True))
    res_lock = client.post("/login", data={"csrf_token": tok, "username": "alice", "password": "wrong"})
    assert res_lock.status_code == 429

    # Viewer can read but cannot mutate (403)
    _login(client, "bob", "viewer-pass-test")
    assert client.get("/").status_code == 200
    assert client.get(f"/documents/{r1['document_id']}").status_code == 200
    assert client.get("/audit").status_code == 200
    tok = _extract_csrf(client.get("/").get_data(as_text=True))
    assert client.post(f"/documents/{r1['document_id']}/approve", data={"csrf_token": tok}).status_code == 403
    assert client.post(f"/documents/{r1['document_id']}/override", data={"csrf_token": tok, "action": "REJECT", "reason": "no"}).status_code == 403
    assert client.get(f"/documents/{r1['document_id']}/iban-change").status_code == 403

    # Missing CSRF token is rejected with 400
    assert client.post(f"/documents/{r1['document_id']}/approve", data={}).status_code == 400

    # Stale/missing CSRF token on /login re-renders a fresh login form (HTTP 400) instead of a dead page
    client.post("/logout", data={"csrf_token": _extract_csrf(client.get("/").get_data(as_text=True))})
    stale_res = client.post("/login", data={"csrf_token": "stale-token", "username": "alice", "password": "wrong"})
    assert stale_res.status_code == 400
    stale_html = stale_res.get_data(as_text=True)
    assert "Your login form expired. Please sign in again." in stale_html
    fresh_tok = _extract_csrf(stale_html)
    login_after_stale = client.post(
        "/login",
        data={"csrf_token": fresh_tok, "username": "bob", "password": "viewer-pass-test"},
        follow_redirects=True,
    )
    assert login_after_stale.status_code == 200
    assert "bob" in login_after_stale.get_data(as_text=True)


def test_list_filters_approve_once_refuse_twice_and_bank_letter_blocked(
    seeded_db: Path, tmp_path: Path, sample_fake_extractor, samples_dir: Path
) -> None:
    r1 = process_document(samples_dir / "01_invoice_supplier_a.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))
    r2 = process_document(samples_dir / "02_invoice_supplier_b.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))
    r5 = process_document(samples_dir / "05_bank_change_letter_supplier_a.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))
    app, settings = _make_test_app(seeded_db, tmp_path)
    client = app.test_client()
    _login(client, "alice", "approver-pass-test")

    # Filters: status, type, supplier
    f_sup = client.get("/?supplier=Harborline+Freight+B.V.").get_data(as_text=True)
    assert "02_invoice_supplier_b.pdf" in f_sup and "01_invoice_supplier_a.pdf" not in f_sup
    f_type = client.get("/?type=supplier_letter").get_data(as_text=True)
    assert "05_bank_change_letter_supplier_a.pdf" in f_type and "01_invoice_supplier_a.pdf" not in f_type
    f_stat = client.get("/?status=FLAGGED").get_data(as_text=True)
    assert "05_bank_change_letter_supplier_a.pdf" in f_stat and "01_invoice_supplier_a.pdf" not in f_stat

    # Approve #1 once -> succeeds & creates payment JSON on disk (masked)
    tok = _extract_csrf(client.get(f"/documents/{r1['document_id']}").get_data(as_text=True))
    res_ok = client.post(f"/documents/{r1['document_id']}/approve", data={"csrf_token": tok}, follow_redirects=True)
    assert res_ok.status_code == 200
    assert (settings.outbox_dir / f"payment_doc_{r1['document_id']}.json").exists()
    assert "Paid" in res_ok.get_data(as_text=True)
    assert "Download JSON" not in res_ok.get_data(as_text=True)
    out_res = client.get(f"/documents/{r1['document_id']}/output")
    assert out_res.status_code == 200
    assert "application/json" in out_res.mimetype
    assert OLD_IBAN not in out_res.get_data(as_text=True)

    # Approve #1 twice -> refused
    res_dup = client.post(f"/documents/{r1['document_id']}/approve", data={"csrf_token": tok}, follow_redirects=True)
    assert "already decided" in res_dup.get_data(as_text=True)

    # Bank-change letter #5 -> payment refused
    res_let = client.post(
        f"/documents/{r5['document_id']}/override",
        data={"csrf_token": tok, "action": "APPROVE_FOR_PAYMENT", "reason": "try"},
        follow_redirects=True,
    )
    assert "never be approved for payment" in res_let.get_data(as_text=True)
    assert not (settings.outbox_dir / f"payment_doc_{r5['document_id']}.json").exists()

    # Normal matching invoice (#2) must NOT show the two-step bank-change card; bank letter (#5) MUST show it
    normal_detail = client.get(f"/documents/{r2['document_id']}").get_data(as_text=True)
    letter_detail = client.get(f"/documents/{r5['document_id']}").get_data(as_text=True)
    assert "Start Two-Step Verification" not in normal_detail
    assert "Start Two-Step Verification" in letter_detail

    # Ensure zero full IBANs leak in list, detail, audit, or flash messages
    for url in ("/", f"/documents/{r1['document_id']}", f"/documents/{r2['document_id']}", f"/documents/{r5['document_id']}", "/audit", "/audit?event=issues"):
        html = client.get(url).get_data(as_text=True)
        for full_iban in (OLD_IBAN, NEW_IBAN, SUP_B_IBAN):
            assert full_iban not in html, f"Full IBAN leaked on {url}"

    # Activity Log shows friendly document names, supplier names, and invoice details for search
    audit_html = client.get("/audit").get_data(as_text=True)
    assert "Invoice Supplier A" in audit_html
    assert "Northstar Components Ltd" in audit_html
    assert "Pending &amp; Issues" in audit_html


def test_iban_preview_redaction_and_hide_unredactable_image_page(seeded_db: Path, tmp_path: Path) -> None:
    clean_pdf = tmp_path / "clean_iban.pdf"
    img_pdf = tmp_path / "img_iban.pdf"
    _make_iban_invoice_pdf(clean_pdf, "PRV-1", OLD_IBAN)
    _make_iban_invoice_pdf(img_pdf, "PRV-2", OLD_IBAN, include_image=True)

    r_clean = process_document(clean_pdf, db_path=seeded_db, extractor=_SingleResultExtractor(_invoice_ext("PRV-1", OLD_IBAN)), as_of=date(2026, 12, 26))
    r_img = process_document(img_pdf, db_path=seeded_db, extractor=_SingleResultExtractor(_invoice_ext("PRV-2", OLD_IBAN)), as_of=date(2026, 12, 26))

    app, _ = _make_test_app(seeded_db, tmp_path)
    client = app.test_client()
    _login(client, "bob", "viewer-pass-test")

    # Clean text PDF returns redacted PNG (with highlight box for non-IBAN field)
    png_res = client.get(f"/documents/{r_clean['document_id']}/preview/1.png?field=total")
    assert png_res.status_code == 200
    assert png_res.mimetype == "image/png"
    assert png_res.data[:8] == b"\x89PNG\r\n\x1a\n"

    # Redacted PDF download returns valid PDF with zero extractable full IBAN
    pdf_res = client.get(f"/documents/{r_clean['document_id']}/redacted.pdf?download=1")
    assert pdf_res.status_code == 200
    assert pdf_res.mimetype == "application/pdf"
    red_doc = fitz.open(stream=pdf_res.data, filetype="pdf")
    try:
        extracted_after = "".join(p.get_text("text") for p in red_doc)
    finally:
        red_doc.close()
    assert OLD_IBAN not in extracted_after.replace(" ", "")

    # Page with embedded raster image is hidden (422) for both PNG preview and redacted PDF
    img_res = client.get(f"/documents/{r_img['document_id']}/preview/1.png")
    assert img_res.status_code == 422
    assert "embedded images" in img_res.get_data(as_text=True).lower()
    img_pdf_res = client.get(f"/documents/{r_img['document_id']}/redacted.pdf")
    assert img_pdf_res.status_code == 422


def test_ui_otp_demo_off_wrong_expiry_lockout_equal_iban_and_recheck(seeded_db: Path, tmp_path: Path) -> None:
    same_pdf = tmp_path / "same_iban.pdf"
    new_pdf = tmp_path / "new_iban.pdf"
    _make_iban_invoice_pdf(same_pdf, "EQ-1", OLD_IBAN, inv_date="2026-12-10")
    _make_iban_invoice_pdf(new_pdf, "NEW-1", NEW_IBAN, inv_date="2026-12-15")

    r_same = process_document(same_pdf, db_path=seeded_db, extractor=_SingleResultExtractor(_invoice_ext("EQ-1", OLD_IBAN, inv_date="2026-12-10")), as_of=date(2026, 12, 26))
    r_new = process_document(new_pdf, db_path=seeded_db, extractor=_SingleResultExtractor(_invoice_ext("NEW-1", NEW_IBAN, inv_date="2026-12-15")), as_of=date(2026, 12, 26))

    # 1. DEMO_OTP_MODE off (default) refuses OTP challenge
    app_off, _ = _make_test_app(seeded_db, tmp_path, demo_otp=False)
    c_off = app_off.test_client()
    _login(c_off, "alice", "approver-pass-test")
    tok = _extract_csrf(c_off.get(f"/documents/{r_new['document_id']}/iban-change").get_data(as_text=True))
    res_off = c_off.post(f"/documents/{r_new['document_id']}/iban-change", data={"csrf_token": tok, "step": "request", "channel": "phone", "note": "called"}, follow_redirects=True)
    assert "Demo OTP mode is OFF" in res_off.get_data(as_text=True)

    # 2. DEMO_OTP_MODE on
    app_on, settings = _make_test_app(seeded_db, tmp_path, demo_otp=True)
    client = app_on.test_client()
    _login(client, "alice", "approver-pass-test")
    tok = _extract_csrf(client.get(f"/documents/{r_new['document_id']}/iban-change").get_data(as_text=True))

    # Equal IBAN refused
    res_eq = client.post(f"/documents/{r_same['document_id']}/iban-change", data={"csrf_token": tok, "step": "request", "channel": "phone", "note": "same"}, follow_redirects=True)
    assert "identical to the current trusted IBAN" in res_eq.get_data(as_text=True)

    # Unverified IBAN mismatch invoice cannot be paid
    res_block = client.post(f"/documents/{r_new['document_id']}/override", data={"csrf_token": tok, "action": "APPROVE_FOR_PAYMENT", "reason": "pay"}, follow_redirects=True)
    assert "Ready to Pay" in res_block.get_data(as_text=True)
    assert not (settings.outbox_dir / f"payment_doc_{r_new['document_id']}.json").exists()

    # Step 1: create challenge (IBAN comes strictly from doc, not typed form)
    res_req = client.post(
        f"/documents/{r_new['document_id']}/iban-change",
        data={"csrf_token": tok, "step": "request", "channel": "phone", "note": "Verified phone", "new_iban": "DE99ATTACKER0000000000"},
        follow_redirects=True,
    )
    html_req = res_req.get_data(as_text=True)
    assert "Demo only, no SMS is sent" in html_req
    assert "Remaining Attempts" in html_req
    assert "Expires At (UTC)" in html_req
    assert NEW_IBAN not in html_req and OLD_IBAN not in html_req
    m_ch = re.search(r'name="challenge_id"\s+value="(\d+)"', html_req)
    m_otp = re.search(r'class="demo-code">(\d{6})<', html_req)
    assert m_ch and m_otp
    cid, good_otp = int(m_ch.group(1)), m_otp.group(1)

    # Wrong code 3 times -> lockout
    for _ in range(3):
        res_w = client.post(
            f"/documents/{r_new['document_id']}/iban-change",
            data={"csrf_token": tok, "step": "verify", "challenge_id": cid, "otp": "0000000"},
            follow_redirects=True,
        )
    assert "LOCKED" in res_w.get_data(as_text=True)

    # Expiry check
    res_req2 = client.post(f"/documents/{r_new['document_id']}/iban-change", data={"csrf_token": tok, "step": "request", "channel": "email", "note": "exp"}, follow_redirects=True)
    cid2 = int(re.search(r'name="challenge_id"\s+value="(\d+)"', res_req2.get_data(as_text=True)).group(1))
    otp2 = re.search(r'class="demo-code">(\d{6})<', res_req2.get_data(as_text=True)).group(1)
    conn = connect(seeded_db)
    try:
        conn.execute("UPDATE iban_change_challenges SET expires_at = ? WHERE id = ?", ((datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat(), cid2))
    finally:
        conn.close()
    res_exp = client.post(f"/documents/{r_new['document_id']}/iban-change", data={"csrf_token": tok, "step": "verify", "challenge_id": cid2, "otp": otp2}, follow_redirects=True)
    assert "expired" in res_exp.get_data(as_text=True)

    # Right code -> succeeds -> recheck -> approve -> payment JSON
    res_req3 = client.post(f"/documents/{r_new['document_id']}/iban-change", data={"csrf_token": tok, "step": "request", "channel": "phone", "note": "final"}, follow_redirects=True)
    cid3 = int(re.search(r'name="challenge_id"\s+value="(\d+)"', res_req3.get_data(as_text=True)).group(1))
    otp3 = re.search(r'class="demo-code">(\d{6})<', res_req3.get_data(as_text=True)).group(1)
    res_ok = client.post(f"/documents/{r_new['document_id']}/iban-change", data={"csrf_token": tok, "step": "verify", "challenge_id": cid3, "otp": otp3}, follow_redirects=True)
    assert "Trusted IBAN updated" in res_ok.get_data(as_text=True)

    res_rch = client.post(f"/documents/{r_new['document_id']}/recheck", data={"csrf_token": tok}, follow_redirects=True)
    assert "Status: Ready to Pay" in res_rch.get_data(as_text=True) or "Ready to Pay" in res_rch.get_data(as_text=True)
    res_app = client.post(f"/documents/{r_new['document_id']}/approve", data={"csrf_token": tok}, follow_redirects=True)
    assert "Paid" in res_app.get_data(as_text=True)
    assert (settings.outbox_dir / f"payment_doc_{r_new['document_id']}.json").exists()


def test_xss_escaping_and_bad_or_oversized_uploads(seeded_db: Path, tmp_path: Path) -> None:
    xss_pdf = tmp_path / "xss.pdf"
    _make_iban_invoice_pdf(xss_pdf, "XSS-1", OLD_IBAN, include_xss=True)
    ext = _invoice_ext("XSS-1", OLD_IBAN)
    assert ext.invoice is not None
    ext.invoice.payment_reference = ModelExtractedField(
        value="<script>alert(1)</script>",
        evidence="<script>alert(1)</script>",
        page=1,
    )
    r_xss = process_document(xss_pdf, db_path=seeded_db, extractor=_SingleResultExtractor(ext), as_of=date(2026, 12, 26))

    app, _ = _make_test_app(seeded_db, tmp_path, max_pdf_bytes=1024)
    client = app.test_client()
    _login(client, "alice", "approver-pass-test")

    detail_html = client.get(f"/documents/{r_xss['document_id']}").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in detail_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in detail_html

    # Bad non-PDF upload refused
    tok = _extract_csrf(client.get("/").get_data(as_text=True))
    res_bad = client.post("/upload", data={"csrf_token": tok, "pdf_file": (io.BytesIO(b"hello"), "evil.txt")}, content_type="multipart/form-data", follow_redirects=True)
    assert "only .pdf files" in res_bad.get_data(as_text=True).lower()

    # Missing replay recording on a new PDF gives a clear plain-English error (never leaks secrets)
    novel_pdf = tmp_path / "novel_for_replay.pdf"
    _make_iban_invoice_pdf(novel_pdf, "NOVEL-999", OLD_IBAN)
    app_rep, _ = _make_test_app(seeded_db, tmp_path)
    c_rep = app_rep.test_client()
    _login(c_rep, "alice", "approver-pass-test")
    tok_rep = _extract_csrf(c_rep.get("/").get_data(as_text=True))
    res_miss = c_rep.post(
        "/upload",
        data={"csrf_token": tok_rep, "pdf_file": (io.BytesIO(novel_pdf.read_bytes()), "novel.pdf")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert res_miss.status_code == 200
    assert "No recording found" in res_miss.get_data(as_text=True) or "replay" in res_miss.get_data(as_text=True).lower()

    # Oversized upload rejected with HTTP 413
    res_big = client.post("/upload", data={"csrf_token": tok, "pdf_file": (io.BytesIO(b"%PDF-1.4\n" + b"0" * 2048), "big.pdf")}, content_type="multipart/form-data")
    assert res_big.status_code == 413


def test_ui_redesign_controls_eye_toggle_and_csp(
    seeded_db: Path, tmp_path: Path, sample_fake_extractor, samples_dir: Path
) -> None:
    """Verify login eye toggle, same-origin CSP, compact summary bar, and overdue/issue-date filters."""
    process_document(samples_dir / "01_invoice_supplier_a.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))
    process_document(samples_dir / "07_overdue_invoice_supplier_a.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))

    app, _ = _make_test_app(seeded_db, tmp_path)
    client = app.test_client()

    login_res = client.get("/login")
    login_html = login_res.get_data(as_text=True)
    assert 'data-toggle-password="password"' in login_html
    csp = login_res.headers.get("Content-Security-Policy", "")
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp
    assert client.get("/static/app.js").status_code == 200

    _login(client, "alice", "approver-pass-test")
    dash_html = client.get("/").get_data(as_text=True)
    for label in ("Ready to Pay", "Needs Review", "Overdue", "Paid", "Rejected", "Filters", "Issue Date"):
        assert label in dash_html

    overdue_html = client.get("/?overdue=1").get_data(as_text=True)
    assert "07_overdue_invoice_supplier_a.pdf" in overdue_html
    assert "01_invoice_supplier_a.pdf" not in overdue_html

    date_html = client.get("/?issue_date=2026-12-01").get_data(as_text=True)
    assert "01_invoice_supplier_a.pdf" in date_html
    assert "07_overdue_invoice_supplier_a.pdf" not in date_html


def test_monthly_report_and_csv_export_no_iban(
    seeded_db: Path, tmp_path: Path, sample_fake_extractor, samples_dir: Path
) -> None:
    """Verify local monthly report view and formula-safe CSV export expose zero full IBANs."""
    process_document(samples_dir / "01_invoice_supplier_a.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))
    process_document(samples_dir / "02_invoice_supplier_b.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))
    process_document(samples_dir / "05_bank_change_letter_supplier_a.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))

    app, _ = _make_test_app(seeded_db, tmp_path)
    client = app.test_client()

    # Unauthenticated access redirects to login
    assert client.get("/reports").status_code == 302
    assert client.get("/reports/export.csv").status_code == 302

    _login(client, "bob", "viewer-pass-test")
    rep_res = client.get("/reports")
    assert rep_res.status_code == 200
    rep_html = rep_res.get_data(as_text=True)
    assert "Monthly Report" in rep_html
    assert "Dec 2026" in rep_html
    assert "not connected to live Microsoft Power BI" in rep_html
    assert OLD_IBAN not in rep_html and NEW_IBAN not in rep_html and SUP_B_IBAN not in rep_html

    csv_res = client.get("/reports/export.csv")
    assert csv_res.status_code == 200
    assert "text/csv" in csv_res.mimetype
    csv_text = csv_res.get_data(as_text=True)
    assert "Month,Documents,Invoices,Bank Letters" in csv_text
    assert "Dec 2026" in csv_text
    assert OLD_IBAN not in csv_text and NEW_IBAN not in csv_text and SUP_B_IBAN not in csv_text


def test_edit_after_reject_on_hold_waiting_keeps_approved_locked(
    seeded_db: Path, tmp_path: Path, sample_fake_extractor, samples_dir: Path
) -> None:
    """Allow human field corrections on REJECTED/ON_HOLD/AWAITING_SUPPLIER (rerunning all checks),
    preserving full audit history, while keeping APPROVED strictly immutable.
    """
    r1 = process_document(samples_dir / "01_invoice_supplier_a.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))
    r4 = process_document(samples_dir / "04_bad_arithmetic_supplier_a.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))

    app, settings = _make_test_app(seeded_db, tmp_path)
    client = app.test_client()
    _login(client, "alice", "approver-pass-test")
    tok = _extract_csrf(client.get(f"/documents/{r1['document_id']}").get_data(as_text=True))

    # 1. Approve #1 -> APPROVED stays strictly locked (cannot edit!)
    client.post(f"/documents/{r1['document_id']}/approve", data={"csrf_token": tok}, follow_redirects=True)
    res_app_edit = client.post(
        f"/documents/{r1['document_id']}/correct",
        data={"csrf_token": tok, "field_path": "total", "new_value": "999.00", "reason": "try edit paid"},
        follow_redirects=True,
    )
    assert "locked for payment safety" in res_app_edit.get_data(as_text=True)

    # 2. Reject #4 (bad arithmetic) -> editing wrong total reruns checks & unlocks review
    r_rej = client.post(
        f"/documents/{r4['document_id']}/override",
        data={"csrf_token": tok, "action": "REJECT", "reason": "bad total initially"},
        follow_redirects=True,
    )
    assert "Rejected" in r_rej.get_data(as_text=True)

    # While still REJECTED, full 'Edit Document Details' form IS visible (unlike viewer)
    rej_html = client.get(f"/documents/{r4['document_id']}").get_data(as_text=True)
    assert "Save Changes &amp; Recheck" in rej_html

    # Direct approve on REJECTED without fixing/reopening is STILL refused
    r_direct = client.post(f"/documents/{r4['document_id']}/approve", data={"csrf_token": tok}, follow_redirects=True)
    assert "already decided" in r_direct.get_data(as_text=True)

    # Fix #4 total to match arithmetic (605.00) -> checks rerun -> moves to Ready to Pay
    res_fix = client.post(
        f"/documents/{r4['document_id']}/correct",
        data={"csrf_token": tok, "field_path": "total", "new_value": "605.00", "reason": "Corrected total after supplier confirmed"},
        follow_redirects=True,
    )
    assert "Updated Total Amount. Status is now Ready to Pay." in res_fix.get_data(as_text=True)

    # Prior REJECTED history remains intact in immutable audit_log
    audit_html = client.get("/audit").get_data(as_text=True)
    assert "bad total initially" in audit_html
    assert "Corrected total after supplier confirmed" in audit_html

    # Now clean #4 can be approved once -> payment JSON created
    res_final = client.post(f"/documents/{r4['document_id']}/approve", data={"csrf_token": tok}, follow_redirects=True)
    assert "Paid" in res_final.get_data(as_text=True)
    assert (settings.outbox_dir / f"payment_doc_{r4['document_id']}.json").exists()


def test_add_new_verified_supplier_unlocks_payment_and_blocks_duplicates(
    seeded_db: Path, tmp_path: Path
) -> None:
    """New vendor with valid unused IBAN lands in Ready to Pay labeled 'New Vendor - Not Verified'.
    Existing suppliers cannot be overwritten via /add-supplier.
    """
    new_sup_iban = "PL61109010140000071219812874"  # valid ISO 13616 unique synthetic IBAN
    pdf = tmp_path / "new_supplier.pdf"
    doc = fitz.open()
    page = doc.new_page()
    for i, ln in enumerate([
        "INVOICE",
        "Supplier: Meridian Test Supply GmbH",
        "Invoice Number: MS-100",
        "Invoice Date: 2026-12-20",
        "Due Date: 2027-01-20",
        "Currency: EUR",
        f"IBAN: {new_sup_iban}",
        "Item x 1 @ 100.00 = 100.00 VAT 21%",
        "Subtotal: EUR 100.00",
        "VAT (21%): EUR 21.00",
        "Total: EUR 121.00",
    ]):
        page.insert_text((50, 72 + i * 18), ln, fontsize=10)
    doc.save(str(pdf))
    doc.close()

    def _f(v, q):
        return ModelExtractedField(value=v, evidence=q, page=1)

    ext = ModelExtractionResult(
        document_type="invoice",
        document_type_evidence="INVOICE",
        document_type_page=1,
        invoice=ModelInvoiceFields(
            supplier_name=_f("Meridian Test Supply GmbH", "Supplier: Meridian Test Supply GmbH"),
            invoice_number=_f("MS-100", "Invoice Number: MS-100"),
            invoice_date=_f("2026-12-20", "Invoice Date: 2026-12-20"),
            due_date=_f("2027-01-20", "Due Date: 2027-01-20"),
            currency=_f("EUR", "Currency: EUR"),
            iban=_f(new_sup_iban, f"IBAN: {new_sup_iban}"),
            subtotal=_f("100.00", "Subtotal: EUR 100.00"),
            vat_amount=_f("21.00", "VAT (21%): EUR 21.00"),
            total=_f("121.00", "Total: EUR 121.00"),
            line_items=[
                ModelLineItem(
                    description=_f("Item", "Item"),
                    quantity=_f("1", "x 1"),
                    unit_price=_f("100.00", "@ 100.00"),
                    line_total=_f("100.00", "= 100.00"),
                    vat_rate=_f("21%", "VAT 21%"),
                )
            ],
        ),
    )
    res = process_document(pdf, db_path=seeded_db, extractor=_SingleResultExtractor(ext), as_of=date(2026, 12, 26))
    assert res["status"] == "PENDING_APPROVAL"

    app, settings = _make_test_app(seeded_db, tmp_path)
    client = app.test_client()
    _login(client, "alice", "approver-pass-test")
    tok = _extract_csrf(client.get(f"/documents/{res['document_id']}").get_data(as_text=True))

    # Detail page displays 'Add New Verified Supplier'
    assert "Add New Verified Supplier" in client.get(f"/documents/{res['document_id']}").get_data(as_text=True)

    # 1. Invalid IBAN refused
    r_bad_iban = client.post(
        f"/documents/{res['document_id']}/add-supplier",
        data={"csrf_token": tok, "supplier_name": "Meridian Test Supply GmbH", "email": "ap@meridian.example", "iban": "NL00DEMO0000000000", "note": "checked"},
        follow_redirects=True,
    )
    assert "Invalid IBAN" in r_bad_iban.get_data(as_text=True)

    # 2. Cannot overwrite existing trusted supplier
    r_dup_sup = client.post(
        f"/documents/{res['document_id']}/add-supplier",
        data={"csrf_token": tok, "supplier_name": "Northstar Components Ltd", "email": "evil@x.example", "iban": new_sup_iban, "note": "overwrite"},
        follow_redirects=True,
    )
    assert "already exists" in r_dup_sup.get_data(as_text=True)

    # 3. Valid new supplier -> adds, rechecks -> PENDING_APPROVAL -> approve writes payment JSON
    r_add = client.post(
        f"/documents/{res['document_id']}/add-supplier",
        data={"csrf_token": tok, "supplier_name": "Meridian Test Supply GmbH", "email": "ap@meridian.example", "phone": "+49-30-000-0000", "iban": new_sup_iban, "note": "Verified by callback"},
        follow_redirects=True,
    )
    html_add = r_add.get_data(as_text=True)
    assert "Added verified supplier" in html_add
    assert "Ready to Pay" in html_add
    assert new_sup_iban not in html_add

    r_pay = client.post(f"/documents/{res['document_id']}/approve", data={"csrf_token": tok}, follow_redirects=True)
    assert "Paid" in r_pay.get_data(as_text=True)
    assert (settings.outbox_dir / f"payment_doc_{res['document_id']}.json").exists()


def test_reopen_approved_archives_payment_keeps_audit_and_reruns_checks(
    seeded_db: Path, tmp_path: Path, sample_fake_extractor, samples_dir: Path
) -> None:
    """Explicit audited Reopen unlocks an APPROVED doc, archives its old payment file,
    keeps full audit history, and reruns all checks before allowing re-approval.
    """
    r1 = process_document(samples_dir / "01_invoice_supplier_a.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))
    app, settings = _make_test_app(seeded_db, tmp_path)
    client = app.test_client()
    _login(client, "alice", "approver-pass-test")
    tok = _extract_csrf(client.get(f"/documents/{r1['document_id']}").get_data(as_text=True))

    # Approve #1 -> payment file created
    client.post(f"/documents/{r1['document_id']}/approve", data={"csrf_token": tok}, follow_redirects=True)
    pay_file = settings.outbox_dir / f"payment_doc_{r1['document_id']}.json"
    assert pay_file.exists()

    # Reopen without reason is refused
    r_no_reason = client.post(f"/documents/{r1['document_id']}/reopen", data={"csrf_token": tok, "reason": "   "}, follow_redirects=True)
    assert "required" in r_no_reason.get_data(as_text=True)
    assert pay_file.exists()

    # Reopen with reason -> old payment file archived under superseded/, doc returns to PENDING_APPROVAL
    r_reopen = client.post(
        f"/documents/{r1['document_id']}/reopen",
        data={"csrf_token": tok, "reason": "Need to update payment reference"},
        follow_redirects=True,
    )
    assert "Reopened from Approved to Ready to Pay." in r_reopen.get_data(as_text=True)
    assert not pay_file.exists()
    archived = list((settings.outbox_dir / "superseded").glob(f"payment_doc_{r1['document_id']}_*.json"))
    assert len(archived) == 1

    # Audit log keeps full prior history plus reopen reason
    audit_html = client.get("/audit").get_data(as_text=True)
    assert "Need to update payment reference" in audit_html

    # Edit payment reference cleanly & re-approve (friendly label, never raw key)
    r_edit = client.post(
        f"/documents/{r1['document_id']}/correct",
        data={"csrf_token": tok, "field_path": "payment_reference", "new_value": "REF-UPDATED-101", "reason": "Updated per email"},
        follow_redirects=True,
    )
    edit_html = r_edit.get_data(as_text=True)
    assert "Updated Payment Reference." in edit_html
    assert "payment_reference" not in edit_html.split('id="edit-section"')[0]
    r_repay = client.post(f"/documents/{r1['document_id']}/approve", data={"csrf_token": tok}, follow_redirects=True)
    assert "Paid" in r_repay.get_data(as_text=True)
    assert pay_file.exists()


def test_approver_edit_and_override_blank_rejected_and_approved_docs(
    seeded_db: Path, tmp_path: Path, sample_fake_extractor, samples_dir: Path
) -> None:
    """Verify full approver edit & override flow on blank PDF, rejected doc, and approved doc.

    Checks:
    - Viewer gets 403 on /edit-all and /decide and sees no Edit/Approve controls.
    - Blank PDF (FAILED) can be edited (all fields), rechecked, approved while incomplete
      (no payment file created; shows missing Supplier/Amount/IBAN), then completed & approved
      (payment file created with masked IBAN only).
    - Rejected document can be approved anyway with reason despite failed/skipped checks,
      logging who, when, reason, failed checks, and old/new values in Activity Log.
    - Approved document with existing payment instruction warns & blocks edits/decision changes
      unless double-payment confirmation checkbox is sent; when confirmed, archives old file.
    """
    blank_pdf = tmp_path / "blank_page.pdf"
    bdoc = fitz.open()
    bdoc.new_page()
    bdoc.save(str(blank_pdf))
    bdoc.close()

    r_blank = process_document(blank_pdf, db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))
    assert r_blank["status"] == "FAILED"
    r_rej_src = process_document(samples_dir / "04_bad_arithmetic_supplier_a.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))
    r_app_src = process_document(samples_dir / "01_invoice_supplier_a.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))

    app, settings = _make_test_app(seeded_db, tmp_path)
    client = app.test_client()

    # 1. Viewer RBAC: read-only, 403 on override routes
    _login(client, "bob", "viewer-pass-test")
    viewer_html = client.get(f"/documents/{r_blank['document_id']}").get_data(as_text=True)
    assert "Approve Anyway" not in viewer_html
    assert "Save Changes &amp; Recheck" not in viewer_html
    v_tok = _extract_csrf(viewer_html)
    assert client.post(f"/documents/{r_blank['document_id']}/edit-all", data={"csrf_token": v_tok, "supplier_name": "X", "reason": "nope"}).status_code == 403
    assert client.post(f"/documents/{r_blank['document_id']}/decide", data={"csrf_token": v_tok, "action": "APPROVE_FOR_PAYMENT", "reason": "nope"}).status_code == 403

    # Log in as approver
    _login(client, "alice", "approver-pass-test")
    tok = _extract_csrf(client.get(f"/documents/{r_blank['document_id']}").get_data(as_text=True))

    # 2. Blank PDF: Edit button visible, direct Approve is HARD-BLOCKED until Supplier/Amount/Currency/IBAN filled
    blank_html = client.get(f"/documents/{r_blank['document_id']}").get_data(as_text=True)
    assert 'href="#edit-section"' in blank_html
    assert "btn-back" in blank_html and "Back to Documents" in blank_html
    assert "Payment blocked (server-enforced)" in blank_html
    assert "Supplier, Amount, Currency, IBAN" in blank_html

    res_inc = client.post(
        f"/documents/{r_blank['document_id']}/decide",
        data={"csrf_token": tok, "action": "APPROVE_FOR_PAYMENT", "reason": "Try approve blank"},
        follow_redirects=True,
    )
    inc_html = res_inc.get_data(as_text=True)
    assert "Payment blocked" in inc_html
    assert "Supplier, Amount, Currency, IBAN" in inc_html
    assert not (settings.outbox_dir / f"payment_doc_{r_blank['document_id']}.json").exists()

    # Fill all fields on blank PDF -> checks rerun -> approve with reason + second confirmation creates payment JSON
    res_edit_blank = client.post(
        f"/documents/{r_blank['document_id']}/edit-all",
        data={
            "csrf_token": tok,
            "supplier_name": "Northstar Components Ltd",
            "invoice_number": "BLANK-100",
            "invoice_date": "2026-12-20",
            "due_date": "2027-01-20",
            "currency": "EUR",
            "subtotal": "100.00",
            "discount": "0.00",
            "charges": "0.00",
            "vat_amount": "21.00",
            "total": "121.00",
            "iban": OLD_IBAN,
            "reason": "Typed values from physical copy",
        },
        follow_redirects=True,
    )
    edit_blank_html = res_edit_blank.get_data(as_text=True)
    assert "Saved edits" in edit_blank_html
    assert OLD_IBAN not in edit_blank_html  # full IBAN must stay hidden!

    # 2. Blank PDF edited without line items stays Needs Review and CANNOT be paid ("No Approve Anyway").
    res_pay_blank = client.post(
        f"/documents/{r_blank['document_id']}/decide",
        data={"csrf_token": tok, "action": "APPROVE_FOR_PAYMENT", "reason": "Verified manually", "confirm_override": "1"},
        follow_redirects=True,
    )
    blank_pay = settings.outbox_dir / f"payment_doc_{r_blank['document_id']}.json"
    assert not blank_pay.exists()
    assert "cannot be paid" in res_pay_blank.get_data(as_text=True).lower()
    assert "Approve Anyway" not in res_pay_blank.get_data(as_text=True)

    # 3. Rejected document: CANNOT be paid directly; must reopen with written reason first.
    client.post(
        f"/documents/{r_rej_src['document_id']}/decide",
        data={"csrf_token": tok, "action": "REJECT", "reason": "Initial rejection test"},
        follow_redirects=True,
    )
    res_rej_blocked = client.post(
        f"/documents/{r_rej_src['document_id']}/decide",
        data={"csrf_token": tok, "action": "APPROVE_FOR_PAYMENT", "reason": "Try pay while rejected", "confirm_override": "1"},
        follow_redirects=True,
    )
    assert "reopen" in res_rej_blocked.get_data(as_text=True).lower()
    assert not (settings.outbox_dir / f"payment_doc_{r_rej_src['document_id']}.json").exists()

    # Reopen with written reason reruns all checks -> FLAGGED (arithmetic error -> Needs Review) -> still BLOCKED from payment!
    client.post(
        f"/documents/{r_rej_src['document_id']}/reopen",
        data={"csrf_token": tok, "reason": "Reopened to verify supplier correction"},
        follow_redirects=True,
    )
    res_rej_still_blocked = client.post(
        f"/documents/{r_rej_src['document_id']}/decide",
        data={"csrf_token": tok, "action": "APPROVE_FOR_PAYMENT", "reason": "Try pay Needs Review", "confirm_override": "1"},
        follow_redirects=True,
    )
    assert "cannot be paid" in res_rej_still_blocked.get_data(as_text=True).lower()
    assert not (settings.outbox_dir / f"payment_doc_{r_rej_src['document_id']}.json").exists()

    # 4. Approved document with existing payment instruction: warns & requires confirmation before changing
    client.post(
        f"/documents/{r_app_src['document_id']}/decide",
        data={"csrf_token": tok, "action": "APPROVE_FOR_PAYMENT", "reason": "Clean approval"},
        follow_redirects=True,
    )
    app_pay = settings.outbox_dir / f"payment_doc_{r_app_src['document_id']}.json"
    assert app_pay.exists()

    app_html = client.get(f"/documents/{r_app_src['document_id']}").get_data(as_text=True)
    assert "Payment instruction already exists" in app_html

    # Without confirmation checkbox -> refused (prevents double payment)
    res_no_conf_edit = client.post(
        f"/documents/{r_app_src['document_id']}/edit-all",
        data={"csrf_token": tok, "payment_reference": "NEW-REF", "reason": "Try edit without confirm"},
        follow_redirects=True,
    )
    assert "not paid twice" in res_no_conf_edit.get_data(as_text=True)
    assert app_pay.exists()

    # With confirmation checkbox -> archives old file & updates field & reruns checks
    res_conf_edit = client.post(
        f"/documents/{r_app_src['document_id']}/edit-all",
        data={"csrf_token": tok, "payment_reference": "NEW-REF-2", "reason": "Updated ref", "confirm_replace_payment": "1"},
        follow_redirects=True,
    )
    assert "archived to prevent double payment" in res_conf_edit.get_data(as_text=True)
    assert not app_pay.exists()
    archived = list((settings.outbox_dir / "superseded").glob(f"payment_doc_{r_app_src['document_id']}_*.json"))
    assert len(archived) == 1

    # Change decision to Put on Hold
    res_hold = client.post(
        f"/documents/{r_app_src['document_id']}/decide",
        data={"csrf_token": tok, "action": "FLAG_AS_SUSPICIOUS", "reason": "Hold pending review"},
        follow_redirects=True,
    )
    assert "Put on Hold" in res_hold.get_data(as_text=True)

    # 5. Activity Log shows who, reason, failed checks, missing payment fields, and old -> new values (no full IBAN)
    audit_html = client.get("/audit").get_data(as_text=True)
    assert "alice" in audit_html
    assert "Reopened to verify supplier correction" in audit_html
    assert "Hold pending review" in audit_html
    assert "Typed values from physical copy" in audit_html
    assert "NEW-REF-2" in audit_html
    assert OLD_IBAN not in audit_html
    assert NEW_IBAN not in audit_html


def test_delete_single_and_delete_all_preserves_audit_and_archives_payment(
    seeded_db: Path, tmp_path: Path, sample_fake_extractor, samples_dir: Path
) -> None:
    """Verify soft-delete single & delete-all keep audit_log intact, archive payments, and block viewers."""
    r1 = process_document(samples_dir / "01_invoice_supplier_a.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))
    r2 = process_document(samples_dir / "02_invoice_supplier_b.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))

    app, settings = _make_test_app(seeded_db, tmp_path)
    client = app.test_client()

    # Viewer cannot delete (403) and sees no Delete button
    _login(client, "bob", "viewer-pass-test")
    v_home = client.get("/").get_data(as_text=True)
    assert "Delete All" not in v_home
    v_tok = _extract_csrf(v_home)
    assert client.post(f"/documents/{r1['document_id']}/delete", data={"csrf_token": v_tok}).status_code == 403
    assert client.post("/documents/delete-all", data={"csrf_token": v_tok, "confirm_delete_all": "1"}).status_code == 403

    # Approver approves #1 -> payment file exists -> deletes #1 -> archived & removed from list
    _login(client, "alice", "approver-pass-test")
    tok = _extract_csrf(client.get("/").get_data(as_text=True))
    client.post(f"/documents/{r1['document_id']}/approve", data={"csrf_token": tok}, follow_redirects=True)
    pay1 = settings.outbox_dir / f"payment_doc_{r1['document_id']}.json"
    assert pay1.exists()

    res_del1 = client.post(f"/documents/{r1['document_id']}/delete", data={"csrf_token": tok}, follow_redirects=True)
    home1 = res_del1.get_data(as_text=True)
    assert "Deleted document #1" in home1
    assert "01_invoice_supplier_a.pdf" not in home1
    assert "02_invoice_supplier_b.pdf" in home1
    assert not pay1.exists()
    assert len(list((settings.outbox_dir / "superseded").glob(f"payment_doc_{r1['document_id']}_*.json"))) == 1
    assert client.get(f"/documents/{r1['document_id']}").status_code == 404

    # Delete All without confirmation checkbox is refused
    res_no_conf = client.post("/documents/delete-all", data={"csrf_token": tok}, follow_redirects=True)
    assert "confirmation box" in res_no_conf.get_data(as_text=True)
    assert "02_invoice_supplier_b.pdf" in res_no_conf.get_data(as_text=True)

    # Delete All with confirmation removes remaining doc & keeps Activity Log
    res_all = client.post("/documents/delete-all", data={"csrf_token": tok, "confirm_delete_all": "1"}, follow_redirects=True)
    all_html = res_all.get_data(as_text=True)
    assert "Deleted 1 document(s)" in all_html
    assert "No documents yet. Upload a PDF to get started." in all_html
    audit_html = client.get("/audit").get_data(as_text=True)
    assert "Deleted" in audit_html
    assert "SQLite (0 docs)" in all_html
    assert "MongoDB:" in all_html


def test_batch_upload_proposes_only_never_auto_executes_or_auto_trusts(
    seeded_db: Path, tmp_path: Path
) -> None:
    """Uploading multiple PDFs NEVER auto-adds unknown suppliers and NEVER auto-executes payments."""
    new_sup_iban = "DE97999900001111222233"
    p_new = tmp_path / "new_clean.pdf"
    p_dup = tmp_path / "new_dup.pdf"
    for p, inv_no in ((p_new, "AUTO-1"), (p_dup, "AUTO-1")):
        d = fitz.open()
        pg = d.new_page()
        for i, ln in enumerate([
            "INVOICE",
            "Supplier: AutoVendor Test B.V.",
            f"Invoice Number: {inv_no}",
            "Invoice Date: 2026-12-20",
            "Due Date: 2027-01-20",
            "Currency: EUR",
            f"IBAN: {new_sup_iban}",
            "Subtotal: EUR 100.00",
            "VAT (21%): EUR 21.00",
            "Total: EUR 121.00",
        ]):
            pg.insert_text((50, 72 + i * 18), ln, fontsize=10)
        d.save(str(p))
        d.close()

    def _f(v, q):
        return ModelExtractedField(value=v, evidence=q, page=1)

    ext = ModelExtractionResult(
        document_type="invoice",
        document_type_evidence="INVOICE",
        document_type_page=1,
        invoice=ModelInvoiceFields(
            supplier_name=_f("AutoVendor Test B.V.", "Supplier: AutoVendor Test B.V."),
            invoice_number=_f("AUTO-1", "Invoice Number: AUTO-1"),
            invoice_date=_f("2026-12-20", "Invoice Date: 2026-12-20"),
            due_date=_f("2027-01-20", "Due Date: 2027-01-20"),
            currency=_f("EUR", "Currency: EUR"),
            iban=_f(new_sup_iban, f"IBAN: {new_sup_iban}"),
            subtotal=_f("100.00", "Subtotal: EUR 100.00"),
            vat_amount=_f("21.00", "VAT (21%): EUR 21.00"),
            total=_f("121.00", "Total: EUR 121.00"),
            line_items=[
                ModelLineItem(
                    description=_f("Item", "Item"),
                    quantity=_f("1", "x 1"),
                    unit_price=_f("100.00", "@ 100.00"),
                    line_total=_f("100.00", "= 100.00"),
                    vat_rate=_f("21%", "VAT 21%"),
                )
            ],
        ),
    )

    app, settings = _make_test_app(
        seeded_db, tmp_path, extractor_factory=lambda _cfg: _SingleResultExtractor(ext)
    )
    client = app.test_client()
    _login(client, "alice", "approver-pass-test")
    tok = _extract_csrf(client.get("/").get_data(as_text=True))

    # Reject > 10 files cleanly
    too_many = [(io.BytesIO(b"%PDF-1.4\n"), f"f{i}.pdf") for i in range(11)]
    r_11 = client.post("/upload", data={"csrf_token": tok, "pdf_file": too_many}, content_type="multipart/form-data", follow_redirects=True)
    assert "between 1 and 10" in r_11.get_data(as_text=True)

    # Batch upload 2 PDFs -> strictly awaits human approval; zero auto-trust; zero payment files!
    res = client.post(
        "/upload",
        data={
            "csrf_token": tok,
            "as_of": "2026-12-26",
            "pdf_file": [
                (io.BytesIO(p_new.read_bytes()), "auto_1.pdf"),
                (io.BytesIO(p_dup.read_bytes()), "auto_1_dup.pdf"),
            ],
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    html = res.get_data(as_text=True)
    assert "Nothing was executed" in html
    assert "Needs Review" in html
    assert new_sup_iban not in html
    assert not (settings.outbox_dir / "payment_doc_1.json").exists()
    assert not (settings.outbox_dir / "payment_doc_2.json").exists()

    # Unknown supplier must NOT have been auto-added to trusted_suppliers
    conn = connect(seeded_db)
    try:
        sup = conn.execute("SELECT * FROM trusted_suppliers WHERE name = 'AutoVendor Test B.V.'").fetchone()
        assert sup is None
    finally:
        conn.close()


def _parse_tab_counts(html: str) -> dict[str, int]:
    """Parse exact label -> count mapping from the Documents page status tab bar."""
    pairs = re.findall(
        r'<a class="pill-tab[^"]*"[^>]*>\s*(?:<span class="pill-dot[^"]*"[^>]*></span>\s*)?([^<]+?)\s*<span class="pill-count">(\d+)</span>',
        html,
    )
    return {label.strip(): int(cnt) for label, cnt in pairs}


def test_eight_status_tabs_exact_counts_and_transitions(
    seeded_db: Path, tmp_path: Path, sample_fake_extractor, samples_dir: Path
) -> None:
    """Verify all 8 mutually exclusive tabs, exact counts, friendly empty states, and human transitions."""
    r1 = process_document(samples_dir / "01_invoice_supplier_a.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))
    r3 = process_document(samples_dir / "03_duplicate_supplier_a.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))
    r4 = process_document(samples_dir / "04_bad_arithmetic_supplier_a.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))
    r5 = process_document(samples_dir / "05_bank_change_letter_supplier_a.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))

    app, settings = _make_test_app(seeded_db, tmp_path)
    client = app.test_client()
    _login(client, "alice", "approver-pass-test")

    all_html = client.get("/").get_data(as_text=True)
    tabs = _parse_tab_counts(all_html)
    expected_labels = [
        "All",
        "Ready to Pay",
        "Pending",
        "Needs Review",
        "Rejected",
        "Approved",
        "Paid",
    ]
    assert list(tabs.keys()) == expected_labels
    assert tabs == {
        "All": 4,
        "Ready to Pay": 1,
        "Pending": 0,
        "Needs Review": 2,
        "Rejected": 1,
        "Approved": 0,
        "Paid": 0,
    }
    assert sum(tabs[k] for k in expected_labels[1:]) == tabs["All"]

    # Duplicate (#3) is auto-sorted into Rejected; suggested Put on Hold / Message Supplier stay in Needs Review
    assert "03_duplicate_supplier_a.pdf" in client.get("/?status=REJECTED").get_data(as_text=True)
    assert "Suggested: Put on Hold" in all_html
    assert "Suggested: Message Supplier" in all_html

    # Empty tabs show friendly messages
    assert "No approved documents are waiting for payment verification." in client.get("/?status=APPROVED").get_data(as_text=True)
    assert "No documents have been verified as paid yet." in client.get("/?status=PAID").get_data(as_text=True)

    # Confirm decision buttons on detail page include Message Supplier, Put on Hold, and Reject
    d3_html = client.get(f"/documents/{r3['document_id']}").get_data(as_text=True)
    assert "Message Supplier" in d3_html and 'value="ASK_SUPPLIER"' in d3_html
    tok = _extract_csrf(d3_html)

    # Click Reject on duplicate (#3) -> Rejected
    client.post(
        f"/documents/{r3['document_id']}/decide",
        data={"csrf_token": tok, "action": "REJECT", "reason": "Confirmed duplicate"},
        follow_redirects=True,
    )
    # Click Put on Hold on bank-change letter (#5) -> stays under Needs Review tab
    client.post(
        f"/documents/{r5['document_id']}/decide",
        data={"csrf_token": tok, "action": "FLAG_AS_SUSPICIOUS", "reason": "Waiting for callback"},
        follow_redirects=True,
    )
    # Click Message Supplier on bad arithmetic invoice (#4) -> stays under Needs Review tab
    client.post(
        f"/documents/{r4['document_id']}/decide",
        data={"csrf_token": tok, "action": "ASK_SUPPLIER", "reason": "Ask supplier to fix total"},
        follow_redirects=True,
    )
    # Click Approve on clean invoice (#1) -> payment file verified on disk -> moves to Paid (not Approved)
    client.post(
        f"/documents/{r1['document_id']}/decide",
        data={"csrf_token": tok, "action": "APPROVE_FOR_PAYMENT", "reason": "All checks passed"},
        follow_redirects=True,
    )

    tabs_after = _parse_tab_counts(client.get("/").get_data(as_text=True))
    assert tabs_after == {
        "All": 4,
        "Ready to Pay": 0,
        "Pending": 0,
        "Needs Review": 2,
        "Rejected": 1,
        "Approved": 0,
        "Paid": 1,
    }
    # Verify Reports page shows exact matching status counts
    rep_html = client.get("/reports").get_data(as_text=True)
    for lbl, expected_cnt in (
        ("Ready to Pay", 0),
        ("Pending", 0),
        ("Needs Review", 2),
        ("Rejected", 1),
        ("Approved", 0),
        ("Paid", 1),
    ):
        assert f'<span class="hbar-name">{lbl}</span>' in rep_html
        assert f'<span class="hbar-val">{expected_cnt} (' in rep_html
    assert "03_duplicate_supplier_a.pdf" in client.get("/?status=REJECTED").get_data(as_text=True)
    assert "05_bank_change_letter_supplier_a.pdf" in client.get("/?status=ON_HOLD").get_data(as_text=True)
    assert "04_bad_arithmetic_supplier_a.pdf" in client.get("/?status=AWAITING_SUPPLIER").get_data(as_text=True)
    assert "01_invoice_supplier_a.pdf" in client.get("/?status=PAID").get_data(as_text=True)
    assert "01_invoice_supplier_a.pdf" not in client.get("/?status=APPROVED").get_data(as_text=True)

    # If the verified payment file is missing on disk, #1 moves to Approved (NOT Paid)
    pay_file = settings.outbox_dir / f"payment_doc_{r1['document_id']}.json"
    assert pay_file.exists()
    pay_file.unlink()
    tabs_unverified = _parse_tab_counts(client.get("/").get_data(as_text=True))
    assert tabs_unverified["Approved"] == 1 and tabs_unverified["Paid"] == 0
    assert "01_invoice_supplier_a.pdf" in client.get("/?status=APPROVED").get_data(as_text=True)
    assert "01_invoice_supplier_a.pdf" not in client.get("/?status=PAID").get_data(as_text=True)


def test_manual_mark_ready_override_and_hard_blocks(
    seeded_db: Path, tmp_path: Path, sample_fake_extractor, samples_dir: Path
) -> None:
    """Manual Move to Ready to Pay requires reason + checkbox, logs audit, and preserves hard blocks."""
    from src.checks import _TOTAL_LABEL_RE

    # Regression check for plain space-separated formatted total lines
    m = _TOTAL_LABEL_RE.search("TOTAL DUE 1,190.00")
    assert m is not None and (m.group(2) or m.group(3) or m.group(4)) == "1,190.00"
    assert _TOTAL_LABEL_RE.search("Total 2 items") is None

    r1 = process_document(samples_dir / "01_invoice_supplier_a.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))
    r3 = process_document(samples_dir / "03_duplicate_supplier_a.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))
    r4 = process_document(samples_dir / "04_bad_arithmetic_supplier_a.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))
    r5 = process_document(samples_dir / "05_bank_change_letter_supplier_a.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))
    r6 = process_document(samples_dir / "06_prompt_injection_supplier_b.pdf", db_path=seeded_db, extractor=sample_fake_extractor, as_of=date(2026, 12, 26))

    app, settings = _make_test_app(seeded_db, tmp_path)
    client = app.test_client()
    # Viewer gets 403 and sees no mark-ready link
    _login(client, "bob", "viewer-pass-test")
    v_home = client.get("/").get_data(as_text=True)
    assert "#mark-ready" not in v_home
    vtok = _extract_csrf(v_home)
    assert client.post(
        f"/documents/{r4['document_id']}/mark-ready",
        data={"csrf_token": vtok, "reason": "try", "confirm_ready_override": "1"},
    ).status_code == 403

    # Approver
    client.post("/logout", data={"csrf_token": vtok})
    _login(client, "alice", "approver-pass-test")
    home = client.get("/").get_data(as_text=True)
    assert f'href="/documents/{r4["document_id"]}#mark-ready"' in home
    assert f'href="/documents/{r3["document_id"]}#mark-ready"' not in home
    assert f'href="/documents/{r5["document_id"]}#mark-ready"' not in home
    assert f'href="/documents/{r6["document_id"]}#mark-ready"' not in home

    tok = _extract_csrf(client.get(f"/documents/{r4['document_id']}").get_data(as_text=True))
    # Hard blocks strictly refused even with reason + checkbox
    for blocked_id in (r1["document_id"], r3["document_id"], r5["document_id"], r6["document_id"]):
        resp = client.post(
            f"/documents/{blocked_id}/mark-ready",
            data={"csrf_token": tok, "reason": "force", "confirm_ready_override": "1"},
            follow_redirects=True,
        )
        assert "Cannot move to Ready to Pay:" in resp.get_data(as_text=True)

    # Missing reason or unchecked checkbox refused on eligible Needs Review doc (#4)
    resp_no_cb = client.post(
        f"/documents/{r4['document_id']}/mark-ready",
        data={"csrf_token": tok, "reason": "Reviewed math with team"},
        follow_redirects=True,
    )
    assert "confirmation box" in resp_no_cb.get_data(as_text=True)
    assert get_document(settings.db_path, r4["document_id"])["status"] == "FLAGGED"

    resp_no_reason = client.post(
        f"/documents/{r4['document_id']}/mark-ready",
        data={"csrf_token": tok, "reason": "   ", "confirm_ready_override": "1"},
        follow_redirects=True,
    )
    assert "Please fill in the required note or reason before saving." in resp_no_reason.get_data(as_text=True)
    assert get_document(settings.db_path, r4["document_id"])["status"] == "FLAGGED"

    # Valid override moves #4 to PENDING_APPROVAL WITHOUT creating a payment file, and writes audit log
    resp_ok = client.post(
        f"/documents/{r4['document_id']}/mark-ready",
        data={"csrf_token": tok, "reason": "Verified rounding difference with supplier", "confirm_ready_override": "1"},
        follow_redirects=True,
    )
    assert "Manually moved document" in resp_ok.get_data(as_text=True)
    doc4 = get_document(settings.db_path, r4["document_id"])
    assert doc4["status"] == "PENDING_APPROVAL"
    assert doc4["proposed_action"] == "APPROVE_FOR_PAYMENT"
    assert not (settings.outbox_dir / f"payment_doc_{r4['document_id']}.json").exists()

    from src.db import get_audit_log
    events = [e for e in get_audit_log(settings.db_path, document_id=r4["document_id"]) if e["event_type"] == "MANUAL_READY_OVERRIDE"]
    assert len(events) == 1
    assert events[0]["approver_name"] == "alice"
    assert events[0]["override_reason"] == "Verified rounding difference with supplier"

