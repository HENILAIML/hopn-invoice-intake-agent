"""Tests for Step 4 evidence verification and ambiguity detection."""

from __future__ import annotations

from pathlib import Path

from src.evidence import is_ambiguous_date, is_ambiguous_number, verify_extraction
from src.pdf_reader import DocumentReadResult, PageReadResult, TextSpan, read_pdf_document
from src.schemas import ModelExtractedField, ModelExtractionResult, ModelInvoiceFields

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "documents" / "samples"


def _doc_read_two_pages() -> DocumentReadResult:
    p1 = PageReadResult(
        page_number=1,
        visible_text="INVOICE\nInvoice Number: INV-500\nTotal: EUR 121.00",
        visible_spans=[
            TextSpan("Invoice Number: INV-500", 1, [50.0, 100.0, 200.0, 112.0]),
            TextSpan("Total: EUR 121.00", 1, [50.0, 140.0, 180.0, 152.0]),
        ],
    )
    p2 = PageReadResult(
        page_number=2,
        visible_text="IBAN: DE97999900001111222233",
        visible_spans=[TextSpan("IBAN: DE97999900001111222233", 2, [50.0, 80.0, 250.0, 92.0])],
    )
    return DocumentReadResult(
        pages=[p1, p2],
        visible_text_for_model="--- PAGE 1 ---\n" + p1.visible_text + "\n\n--- PAGE 2 ---\n" + p2.visible_text,
        hidden_spans=[],
        has_hidden_text=False,
    )


def test_evidence_on_wrong_page_is_unverified() -> None:
    doc_read = _doc_read_two_pages()
    raw = ModelExtractionResult(
        document_type="invoice",
        invoice=ModelInvoiceFields(
            invoice_number=ModelExtractedField(
                value="INV-500",
                evidence="Invoice Number: INV-500",
                page=2,  # Wrong! It is on page 1.
            )
        ),
    )
    verified = verify_extraction(raw, doc_read)
    assert verified.invoice is not None
    assert verified.invoice.invoice_number.value == "INV-500"  # value kept!
    assert verified.invoice.invoice_number.verified is False
    assert "page 2" in (verified.invoice.invoice_number.verification_note or "").lower()


def test_invented_quote_keeps_value_and_marks_unverified() -> None:
    doc_read = _doc_read_two_pages()
    raw = ModelExtractionResult(
        document_type="invoice",
        invoice=ModelInvoiceFields(
            total=ModelExtractedField(
                value="999.00",
                evidence="Total: EUR 999.00",
                page=1,
            )
        ),
    )
    verified = verify_extraction(raw, doc_read)
    assert verified.invoice is not None
    assert verified.invoice.total.value == "999.00"
    assert verified.invoice.total.verified is False


def test_value_mismatch_with_real_quote_is_unverified() -> None:
    doc_read = _doc_read_two_pages()
    raw = ModelExtractionResult(
        document_type="invoice",
        invoice=ModelInvoiceFields(
            total=ModelExtractedField(
                value="999.00",
                evidence="Total: EUR 121.00",
                page=1,
            )
        ),
    )
    verified = verify_extraction(raw, doc_read)
    assert verified.invoice is not None
    assert verified.invoice.total.verified is False


def test_verified_quote_computes_real_pdf_bbox() -> None:
    pdf = SAMPLES_DIR / "01_invoice_supplier_a.pdf"
    doc_read = read_pdf_document(pdf)
    raw = ModelExtractionResult(
        document_type="invoice",
        invoice=ModelInvoiceFields(
            invoice_number=ModelExtractedField(
                value="INV-101",
                evidence="Invoice Number: INV-101",
                page=1,
            )
        ),
    )
    verified = verify_extraction(raw, doc_read, pdf_path=pdf)
    assert verified.invoice is not None
    fld = verified.invoice.invoice_number
    assert fld.verified is True
    assert fld.location is not None and len(fld.location) == 4
    assert fld.location[2] > fld.location[0]


def test_ambiguous_date_and_number_flagged() -> None:
    assert is_ambiguous_date("03/04/2026") is True
    assert is_ambiguous_date("2026-12-01") is False
    assert is_ambiguous_date("25/04/2026") is False
    assert is_ambiguous_number("1.210") is True
    assert is_ambiguous_number("1,210") is True
    assert is_ambiguous_number("1210.00") is False
    assert is_ambiguous_number("1.250,00") is False
    assert is_ambiguous_number("1,250.00") is False
    assert is_ambiguous_number("1 250,00") is False
    assert is_ambiguous_number("1 250.00") is False
    assert is_ambiguous_number("1\u00a0250,00") is False
    assert is_ambiguous_number("1\u00a0250.00") is False
    assert is_ambiguous_number("262,50") is False
