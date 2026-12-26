"""Tests for the 5 targeted fixes:
1. Credit-note / negative / zero / positive VAT & discount checks (main + fallback branches).
2. Zero, negative, and credit-note invoices are never payable (server-blocked, Approve button hidden).
3. Missing IBAN, unknown supplier, changed IBAN, and confirmed duplicates are server-blocked and hide Approve.
4. Any skipped required check (NOT_RUN) keeps the document in Needs Review (never Ready to Pay).
"""

from __future__ import annotations

from datetime import date
from pathlib import Path

import fitz
import pytest
from werkzeug.security import generate_password_hash

from src.approval import ApprovalError, decide_document_override, get_payment_hard_blocks
from src.checks import CheckResult, ChecksSummary, run_all_checks
from src.config import PROMPT_VERSION, Settings
from src.db import seed_trusted_suppliers
from src.executor import ExecutionRefusedError, execute_approved_action
from src.extractor import ExtractionOutput, make_recording_key
from src.pdf_reader import DocumentReadResult
from src.pipeline import process_document
from src.proposer import propose_action
from src.schemas import (
    ModelExtractedField,
    ModelExtractionResult,
    ModelInvoiceFields,
    ModelLineItem,
    VerifiedExtractionResult,
    VerifiedField,
    VerifiedInvoiceFields,
    VerifiedLineItem,
)
from web_app import create_app

TRUSTED_IBAN = "DE97999900001111222233"
CHANGED_IBAN = "DE53999900004444555566"


def _vf(val: str | None) -> VerifiedField:
    if val is None:
        return VerifiedField()
    return VerifiedField(value=val, evidence=val, page=1, verified=True)


def _dr(text: str) -> DocumentReadResult:
    return DocumentReadResult(pages=[], visible_text_for_model=text, hidden_spans=[], has_hidden_text=False)


def _trusted() -> list[dict]:
    return [{"id": 1, "name": "Apex Supplies B.V.", "email": "ap@apex.example", "trusted_iban": TRUSTED_IBAN}]


def _make_pdf(path: Path, lines: list[str]) -> None:
    doc = fitz.open()
    page = doc.new_page()
    y = 72
    for ln in lines:
        page.insert_text((50, y), ln, fontsize=10)
        y += 18
    doc.save(str(path))
    doc.close()


class _FixedExt:
    model = "fake-test"
    prompt_version = PROMPT_VERSION
    mode = "FAKE"

    def __init__(self, parsed: ModelExtractionResult) -> None:
        self._parsed = parsed

    def extract(self, visible_text: str) -> ExtractionOutput:
        return ExtractionOutput(
            raw_text="{}",
            parsed=self._parsed,
            model=self.model,
            prompt_version=self.prompt_version,
            recording_key=make_recording_key(visible_text, self.model, self.prompt_version),
            mode=self.mode,
            elapsed_ms=1,
            attempts=1,
        )


def _login(client, username: str, password: str) -> None:
    page = client.get("/login").get_data(as_text=True)
    import re
    tok = re.search(r'name="csrf_token"\s+value="([^"]+)"', page).group(1)
    client.post("/login", data={"csrf_token": tok, "username": username, "password": password}, follow_redirects=True)


def _csrf(html: str) -> str:
    import re
    return re.search(r'name="csrf_token"\s+value="([^"]+)"', html).group(1)


def _build_invoice_ext(
    *,
    qty: str,
    unit_price: str,
    line_total: str,
    subtotal: str,
    discount: str | None,
    vat_amount: str,
    total: str,
    line_vat_rate: str | None,
    inv_num: str = "INV-1",
    iban: str | None = TRUSTED_IBAN,
) -> VerifiedExtractionResult:
    return VerifiedExtractionResult(
        document_type="invoice",
        invoice=VerifiedInvoiceFields(
            supplier_name=_vf("Apex Supplies B.V."),
            invoice_number=_vf(inv_num),
            invoice_date=_vf("2026-12-20"),
            due_date=_vf("2027-01-20"),
            currency=_vf("EUR"),
            iban=_vf(iban),
            subtotal=_vf(subtotal),
            discount=_vf(discount),
            vat_amount=_vf(vat_amount),
            total=_vf(total),
            line_items=[
                VerifiedLineItem(
                    description=_vf("Service"),
                    quantity=_vf(qty),
                    unit_price=_vf(unit_price),
                    line_total=_vf(line_total),
                    vat_rate=_vf(line_vat_rate),
                )
            ],
        ),
    )


def _check_map(summary: ChecksSummary) -> dict[str, object]:
    return {c.name: c for c in summary.checks}


@pytest.mark.parametrize("use_fallback", [False, True], ids=["main_line_rate", "fallback_invoice_rate"])
def test_negative_invoice_no_discount_valid_and_too_large_discount(use_fallback: bool) -> None:
    line_rate = None if use_fallback else "21%"
    vat_label = "VAT (21%)" if use_fallback else "Tax"

    # 1. Negative invoice, NO discount (matches W06_credit_note.pdf: -36.00 + -7.56 = -43.56)
    ext_no_disc = _build_invoice_ext(
        qty="-4", unit_price="9.00", line_total="-36.00",
        subtotal="-36.00", discount=None, vat_amount="-7.56", total="-43.56",
        line_vat_rate=line_rate, inv_num="CN-1",
    )
    s = run_all_checks(
        sha256="neg1",
        extraction=ext_no_disc,
        doc_read=_dr(f"CREDIT NOTE\n{vat_label}: EUR -7.56\nTotal: EUR -43.56"),
        trusted_suppliers=_trusted(),
        earlier_documents=[],
        as_of=date(2026, 12, 26),
    )
    cm = _check_map(s)
    assert cm["vat_per_rate_group"].status == "PASSED"
    assert cm["vat_per_rate_group"].expected == "-7.56"
    assert cm["total_equation"].status == "PASSED"
    assert not any(f.code == "arithmetic_mismatch" for f in s.findings)
    assert any(f.code == "credit_note_or_negative" for f in s.findings)
    prop = propose_action(ext_no_disc, s)
    assert prop.status != "PENDING_APPROVAL"

    # 2. Negative invoice with a small discount (5.00) -> MUST go to Needs Review
    ext_disc = _build_invoice_ext(
        qty="-4", unit_price="9.00", line_total="-36.00",
        subtotal="-36.00", discount="5.00", vat_amount="-7.56", total="-48.56",
        line_vat_rate=line_rate, inv_num="CN-2",
    )
    s_disc = run_all_checks(
        sha256="neg2",
        extraction=ext_disc,
        doc_read=_dr(f"CREDIT NOTE\nDiscount: 5.00\n{vat_label}: EUR -7.56\nTotal: EUR -48.56"),
        trusted_suppliers=_trusted(),
        earlier_documents=[],
        as_of=date(2026, 12, 26),
    )
    assert _check_map(s_disc)["vat_per_rate_group"].status == "FAILED"
    assert any(f.code == "arithmetic_mismatch" for f in s_disc.findings)
    assert propose_action(ext_disc, s_disc).status != "PENDING_APPROVAL"

    # 3. Negative invoice with a too-large discount (50.00) -> MUST go to Needs Review
    ext_big = _build_invoice_ext(
        qty="-4", unit_price="9.00", line_total="-36.00",
        subtotal="-36.00", discount="50.00", vat_amount="-7.56", total="-93.56",
        line_vat_rate=line_rate, inv_num="CN-3",
    )
    s_big = run_all_checks(
        sha256="neg3",
        extraction=ext_big,
        doc_read=_dr(f"CREDIT NOTE\nDiscount: 50.00\n{vat_label}: EUR -7.56\nTotal: EUR -93.56"),
        trusted_suppliers=_trusted(),
        earlier_documents=[],
        as_of=date(2026, 12, 26),
    )
    assert _check_map(s_big)["vat_per_rate_group"].status == "FAILED"
    assert any(f.code == "arithmetic_mismatch" for f in s_big.findings)
    assert propose_action(ext_big, s_big).status != "PENDING_APPROVAL"


@pytest.mark.parametrize("use_fallback", [False, True], ids=["main_line_rate", "fallback_invoice_rate"])
def test_zero_invoice_no_discount_valid_and_too_large_discount(use_fallback: bool) -> None:
    line_rate = None if use_fallback else "21%"
    vat_label = "VAT (21%)" if use_fallback else "Tax"

    # 1. Zero invoice, NO discount -> VAT passes (0.00), total equation passes, STILL NOT Ready to Pay
    ext_zero = _build_invoice_ext(
        qty="1", unit_price="0.00", line_total="0.00",
        subtotal="0.00", discount=None, vat_amount="0.00", total="0.00",
        line_vat_rate=line_rate, inv_num="Z-1",
    )
    s = run_all_checks(
        sha256="zero1",
        extraction=ext_zero,
        doc_read=_dr(f"INVOICE\n{vat_label}: EUR 0.00\nTotal: EUR 0.00"),
        trusted_suppliers=_trusted(),
        earlier_documents=[],
        as_of=date(2026, 12, 26),
    )
    cm = _check_map(s)
    assert cm["vat_per_rate_group"].status == "PASSED"
    assert cm["total_equation"].status == "PASSED"
    assert propose_action(ext_zero, s).status != "PENDING_APPROVAL"

    # 2. Zero invoice with valid-looking small discount (5.00 > 0.00) -> FAILED & Needs Review
    ext_disc = _build_invoice_ext(
        qty="1", unit_price="0.00", line_total="0.00",
        subtotal="0.00", discount="5.00", vat_amount="0.00", total="-5.00",
        line_vat_rate=line_rate, inv_num="Z-2",
    )
    s_disc = run_all_checks(
        sha256="zero2",
        extraction=ext_disc,
        doc_read=_dr(f"INVOICE\nDiscount: 5.00\n{vat_label}: EUR 0.00\nTotal: EUR -5.00"),
        trusted_suppliers=_trusted(),
        earlier_documents=[],
        as_of=date(2026, 12, 26),
    )
    assert _check_map(s_disc)["vat_per_rate_group"].status == "FAILED"
    assert any(f.code == "arithmetic_mismatch" for f in s_disc.findings)
    assert propose_action(ext_disc, s_disc).status != "PENDING_APPROVAL"

    # 3. Zero invoice with too-large discount (100.00) -> FAILED & Needs Review
    ext_big = _build_invoice_ext(
        qty="1", unit_price="0.00", line_total="0.00",
        subtotal="0.00", discount="100.00", vat_amount="0.00", total="-100.00",
        line_vat_rate=line_rate, inv_num="Z-3",
    )
    s_big = run_all_checks(
        sha256="zero3",
        extraction=ext_big,
        doc_read=_dr(f"INVOICE\nDiscount: 100.00\n{vat_label}: EUR 0.00\nTotal: EUR -100.00"),
        trusted_suppliers=_trusted(),
        earlier_documents=[],
        as_of=date(2026, 12, 26),
    )
    assert _check_map(s_big)["vat_per_rate_group"].status == "FAILED"
    assert any(f.code == "arithmetic_mismatch" for f in s_big.findings)
    assert propose_action(ext_big, s_big).status != "PENDING_APPROVAL"


@pytest.mark.parametrize("use_fallback", [False, True], ids=["main_line_rate", "fallback_invoice_rate"])
def test_positive_invoice_no_discount_valid_and_too_large_discount(use_fallback: bool) -> None:
    line_rate = None if use_fallback else "21%"
    vat_label = "VAT (21%)" if use_fallback else "Tax"

    # 1. Positive invoice, NO discount -> Ready to Pay
    ext_ok = _build_invoice_ext(
        qty="1", unit_price="100.00", line_total="100.00",
        subtotal="100.00", discount=None, vat_amount="21.00", total="121.00",
        line_vat_rate=line_rate, inv_num="P-1",
    )
    s_ok = run_all_checks(
        sha256="pos1",
        extraction=ext_ok,
        doc_read=_dr(f"INVOICE\n{vat_label}: EUR 21.00\nTotal: EUR 121.00"),
        trusted_suppliers=_trusted(),
        earlier_documents=[],
        as_of=date(2026, 12, 26),
    )
    assert _check_map(s_ok)["vat_per_rate_group"].status == "PASSED"
    assert _check_map(s_ok)["total_equation"].status == "PASSED"
    assert propose_action(ext_ok, s_ok).status == "PENDING_APPROVAL"

    # 2. Positive invoice, valid discount (10.00 on 100.00 -> VAT 18.90, total 108.90) -> Ready to Pay
    ext_disc = _build_invoice_ext(
        qty="1", unit_price="100.00", line_total="100.00",
        subtotal="100.00", discount="10.00", vat_amount="18.90", total="108.90",
        line_vat_rate=line_rate, inv_num="P-2",
    )
    s_disc = run_all_checks(
        sha256="pos2",
        extraction=ext_disc,
        doc_read=_dr(f"INVOICE\nDiscount: 10.00\n{vat_label}: EUR 18.90\nTotal: EUR 108.90"),
        trusted_suppliers=_trusted(),
        earlier_documents=[],
        as_of=date(2026, 12, 26),
    )
    assert _check_map(s_disc)["vat_per_rate_group"].status == "PASSED"
    assert _check_map(s_disc)["vat_per_rate_group"].expected == "18.90"
    assert _check_map(s_disc)["total_equation"].status == "PASSED"
    assert propose_action(ext_disc, s_disc).status == "PENDING_APPROVAL"

    # 3. Positive invoice, too-large discount (150.00 on 100.00) -> FAILED & Needs Review
    ext_big = _build_invoice_ext(
        qty="1", unit_price="100.00", line_total="100.00",
        subtotal="100.00", discount="150.00", vat_amount="0.00", total="-50.00",
        line_vat_rate=line_rate, inv_num="P-3",
    )
    s_big = run_all_checks(
        sha256="pos3",
        extraction=ext_big,
        doc_read=_dr(f"INVOICE\nDiscount: 150.00\n{vat_label}: EUR 0.00\nTotal: EUR -50.00"),
        trusted_suppliers=_trusted(),
        earlier_documents=[],
        as_of=date(2026, 12, 26),
    )
    assert _check_map(s_big)["vat_per_rate_group"].status == "FAILED"
    assert any(f.code == "arithmetic_mismatch" for f in s_big.findings)
    assert propose_action(ext_big, s_big).status != "PENDING_APPROVAL"


def test_skipped_required_check_keeps_document_in_needs_review() -> None:
    ext = _build_invoice_ext(
        qty="1", unit_price="100.00", line_total="100.00",
        subtotal="100.00", discount=None, vat_amount="21.00", total="121.00",
        line_vat_rate="21%", inv_num="SKIP-1",
    )
    for skipped_name in ("vat_per_rate_group", "iban_trusted_match", "duplicate_check", "total_equation"):
        summary = ChecksSummary(checks=[CheckResult(skipped_name, "NOT_RUN", detail="Could not run.")])
        prop = propose_action(ext, summary)
        assert prop.status != "PENDING_APPROVAL", f"{skipped_name}=NOT_RUN must not be Ready to Pay"
        assert prop.proposed_action == "ASK_SUPPLIER"
        assert prop.reason.lower().startswith("needs review because ")


def test_hard_blocks_refuse_on_server_and_hide_approve_button(tmp_path: Path) -> None:
    """Credit note, zero total, missing IBAN, unknown supplier, changed IBAN, and confirmed duplicate
    must ALL be blocked on the server AND hide the Approve / Approve Anyway button on the detail page.
    """
    db_path = tmp_path / "hard_blocks.db"
    outbox = tmp_path / "outbox"
    hold = tmp_path / "hold"
    seed_trusted_suppliers(
        db_path,
        [{"name": "Apex Supplies B.V.", "email": "ap@apex.example", "phone": "+31-20-555-0100", "iban": TRUSTED_IBAN}],
    )

    def _f(v: str, q: str) -> ModelExtractedField:
        return ModelExtractedField(value=v, evidence=q, page=1)

    def _ingest(name: str, lines: list[str], *, sup: str, num: str, total: str, sub: str, vat: str, iban: str | None, qty: str = "1", up: str | None = None, lt: str | None = None, header: str = "INVOICE") -> int:
        pdf = tmp_path / name
        _make_pdf(pdf, lines)
        up_v = up if up is not None else sub
        lt_v = lt if lt is not None else sub
        ext = ModelExtractionResult(
            document_type="invoice",
            document_type_evidence=header,
            document_type_page=1,
            invoice=ModelInvoiceFields(
                supplier_name=_f(sup, f"Supplier: {sup}"),
                invoice_number=_f(num, f"Invoice Number: {num}"),
                invoice_date=_f("2026-12-20", "Invoice Date: 2026-12-20"),
                due_date=_f("2027-01-20", "Due Date: 2027-01-20"),
                currency=_f("EUR", "Currency: EUR"),
                iban=_f(iban, f"IBAN: {iban}") if iban else ModelExtractedField(),
                subtotal=_f(sub, f"Subtotal: EUR {sub}"),
                vat_amount=_f(vat, f"VAT (21%): EUR {vat}"),
                total=_f(total, f"Total: EUR {total}"),
                line_items=[
                    ModelLineItem(
                        description=_f("Item", "Item"),
                        quantity=_f(qty, f"Qty {qty}"),
                        unit_price=_f(up_v, f"@ {up_v}"),
                        line_total=_f(lt_v, f"= {lt_v}"),
                        vat_rate=_f("21%", "VAT 21%"),
                    )
                ],
            ),
        )
        return process_document(pdf, db_path=db_path, extractor=_FixedExt(ext), as_of=date(2026, 12, 26))["document_id"]

    common = ["Invoice Date: 2026-12-20", "Due Date: 2027-01-20", "Currency: EUR"]
    id_credit = _ingest(
        "credit.pdf",
        ["CREDIT NOTE", "Supplier: Apex Supplies B.V.", "Invoice Number: CN-10", *common, f"IBAN: {TRUSTED_IBAN}", "Item Qty -4 @ 9.00 = -36.00 VAT 21%", "Subtotal: EUR -36.00", "VAT (21%): EUR -7.56", "Total: EUR -43.56"],
        sup="Apex Supplies B.V.", num="CN-10", total="-43.56", sub="-36.00", vat="-7.56", iban=TRUSTED_IBAN, qty="-4", up="9.00", lt="-36.00", header="CREDIT NOTE",
    )
    id_zero = _ingest(
        "zero.pdf",
        ["INVOICE", "Supplier: Apex Supplies B.V.", "Invoice Number: Z-10", *common, f"IBAN: {TRUSTED_IBAN}", "Item Qty 1 @ 0.00 = 0.00 VAT 21%", "Subtotal: EUR 0.00", "VAT (21%): EUR 0.00", "Total: EUR 0.00"],
        sup="Apex Supplies B.V.", num="Z-10", total="0.00", sub="0.00", vat="0.00", iban=TRUSTED_IBAN,
    )
    id_no_iban = _ingest(
        "no_iban.pdf",
        ["INVOICE", "Supplier: Apex Supplies B.V.", "Invoice Number: NI-10", *common, "Item Qty 1 @ 100.00 = 100.00 VAT 21%", "Subtotal: EUR 100.00", "VAT (21%): EUR 21.00", "Total: EUR 121.00"],
        sup="Apex Supplies B.V.", num="NI-10", total="121.00", sub="100.00", vat="21.00", iban=None,
    )
    id_unknown = _ingest(
        "unknown.pdf",
        ["INVOICE", "Supplier: Stranger Co", "Invoice Number: U-10", *common, f"IBAN: {TRUSTED_IBAN}", "Item Qty 1 @ 100.00 = 100.00 VAT 21%", "Subtotal: EUR 100.00", "VAT (21%): EUR 21.00", "Total: EUR 121.00"],
        sup="Stranger Co", num="U-10", total="121.00", sub="100.00", vat="21.00", iban=TRUSTED_IBAN,
    )
    id_changed = _ingest(
        "changed.pdf",
        ["INVOICE", "Supplier: Apex Supplies B.V.", "Invoice Number: CH-10", *common, f"IBAN: {CHANGED_IBAN}", "Item Qty 1 @ 100.00 = 100.00 VAT 21%", "Subtotal: EUR 100.00", "VAT (21%): EUR 21.00", "Total: EUR 121.00"],
        sup="Apex Supplies B.V.", num="CH-10", total="121.00", sub="100.00", vat="21.00", iban=CHANGED_IBAN,
    )
    _ingest(
        "orig.pdf",
        ["INVOICE", "Supplier: Apex Supplies B.V.", "Invoice Number: DUP-10", *common, f"IBAN: {TRUSTED_IBAN}", "Item Qty 1 @ 100.00 = 100.00 VAT 21%", "Subtotal: EUR 100.00", "VAT (21%): EUR 21.00", "Total: EUR 121.00"],
        sup="Apex Supplies B.V.", num="DUP-10", total="121.00", sub="100.00", vat="21.00", iban=TRUSTED_IBAN,
    )
    id_dup = _ingest(
        "dup.pdf",
        ["INVOICE", "Supplier: Apex Supplies B.V.", "Invoice Number: DUP-10", *common, f"IBAN: {TRUSTED_IBAN}", "Item Qty 1 @ 100.00 = 100.00 VAT 21%", "Subtotal: EUR 100.00", "VAT (21%): EUR 21.00", "Total: EUR 121.00", "Duplicate copy"],
        sup="Apex Supplies B.V.", num="DUP-10", total="121.00", sub="100.00", vat="21.00", iban=TRUSTED_IBAN,
    )

    app = create_app(
        settings=Settings(db_path=db_path, outbox_dir=outbox, hold_dir=hold, mongodb_uri=""),
        users={"alice": {"password_hash": generate_password_hash("pw"), "role": "approver"}},
        secret_key="test-key",
    )
    app.config["TESTING"] = True
    c = app.test_client()
    _login(c, "alice", "pw")

    for label, doc_id in [
        ("credit_note", id_credit),
        ("zero_total", id_zero),
        ("missing_iban", id_no_iban),
        ("unknown_supplier", id_unknown),
        ("changed_iban", id_changed),
        ("confirmed_duplicate", id_dup),
    ]:
        # 1. Server-side hard block list is non-empty
        blocks = get_payment_hard_blocks(db_path, doc_id)
        assert blocks, f"Expected hard block for {label}"

        # 2. Detail HTML MUST hide the Approve / Approve Anyway button completely
        html = c.get(f"/documents/{doc_id}").get_data(as_text=True)
        assert 'value="APPROVE_FOR_PAYMENT"' not in html, f"Approve button leaked for {label}"
        assert "Approve Anyway" not in html, f"Approve Anyway leaked for {label}"

        # 3. Direct POST with override reason + confirm_override MUST be refused server-side
        tok = _csrf(html)
        res = c.post(
            f"/documents/{doc_id}/decide",
            data={"csrf_token": tok, "action": "APPROVE_FOR_PAYMENT", "reason": "Force pay", "confirm_override": "1"},
            follow_redirects=True,
        )
        assert res.status_code == 200
        assert not (outbox / f"payment_doc_{doc_id}.json").exists(), f"Payment file created for {label}!"

        # 4. Direct call to decide_document_override MUST raise ApprovalError
        with pytest.raises(ApprovalError):
            decide_document_override(
                db_path, doc_id, action="APPROVE_FOR_PAYMENT", user="alice", reason="Force",
                outbox_dir=outbox, hold_dir=hold, confirm_override=True,
            )

    # 5. Executor itself refuses zero/credit-note even if called directly with a forged approval row
    from src.db import connect
    for doc_id in (id_credit, id_zero):
        conn = connect(db_path)
        try:
            conn.execute(
                "INSERT INTO approvals (document_id, approver_name, decision_type, action, override_reason, old_status, new_status, created_at) VALUES (?, 'alice', 'OVERRIDE', 'APPROVE_FOR_PAYMENT', 'forged', 'FLAGGED', 'APPROVED', '2026-12-26T00:00:00+00:00')",
                (doc_id,),
            )
        finally:
            conn.close()
        with pytest.raises(ExecutionRefusedError):
            execute_approved_action(db_path, doc_id, expected_action="APPROVE_FOR_PAYMENT", outbox_dir=outbox, hold_dir=hold)
        assert not (outbox / f"payment_doc_{doc_id}.json").exists()
