"""Step 4: Python-side evidence verification and bounding-box calculation.

Normalizes whitespace and Unicode ONLY on a comparison copy.
Never overwrites the extracted value; marks unverified quotes clearly for review.
"""

from __future__ import annotations

import re
import unicodedata
from decimal import Decimal, InvalidOperation
from pathlib import Path

import fitz

from src.pdf_reader import DocumentReadResult, PageReadResult
from src.schemas import (
    ModelBankChangeFields,
    ModelExtractedField,
    ModelExtractionResult,
    ModelInvoiceFields,
    ModelLineItem,
    VerifiedBankChangeFields,
    VerifiedExtractionResult,
    VerifiedField,
    VerifiedInvoiceFields,
    VerifiedLineItem,
)

# Ambiguous numeric date DD/MM/YYYY or MM/DD/YYYY where both parts <= 12
_AMBIGUOUS_DATE_RE = re.compile(r"\b(0?[1-9]|1[0-2])[/\-.](0?[1-9]|1[0-2])[/\-.](\d{4})\b")
# Ambiguous single-separator 3-digit grouping like "1.210" or "1,210"
_AMBIGUOUS_NUM_RE = re.compile(r"^-?\d{1,3}[.,]\d{3}$")


def normalize_for_match(text: str) -> str:
    """Normalize Unicode (NFKC) and collapse whitespace on a copy for matching."""
    nfkc = unicodedata.normalize("NFKC", text)
    return re.sub(r"\s+", " ", nfkc).strip()


def _compact_alnum(text: str) -> str:
    """Strip non-alphanumeric characters on a normalized copy (for IBAN comparison)."""
    return re.sub(r"[^a-z0-9]", "", normalize_for_match(text).lower())


def is_ambiguous_date(value: str) -> bool:
    """Detect slash/dash/dot dates like 03/04/2026 where day and month are both <= 12."""
    m = _AMBIGUOUS_DATE_RE.fullmatch(value.strip())
    if not m:
        return False
    first, second = int(m.group(1)), int(m.group(2))
    return first != second and first <= 12 and second <= 12


def is_ambiguous_number(value: str) -> bool:
    """Detect values like '1.210' or '1,210' that could mean thousands or 3 decimals."""
    # Remove Unicode spaces when checking thousands-grouped numbers like '1 250,00' or '1\u00a0250.00'
    cleaned = re.sub(r"[^\d.,\-]", "", re.sub(r"[ \u00a0\u202f\u2009]+", "", value.strip()))
    return bool(_AMBIGUOUS_NUM_RE.fullmatch(cleaned))


def _value_matches_quote(field_name: str, value: str, evidence: str) -> tuple[bool, str | None]:
    """Check whether the extracted value is honestly supported by its quote."""
    norm_val = normalize_for_match(value)
    norm_ev = normalize_for_match(evidence)

    if not norm_val:
        return False, "Extracted value is empty."

    # Exact case-insensitive substring match on normalized copy
    if norm_val.lower() in norm_ev.lower():
        return True, None

    # IBAN comparison ignoring whitespace and hyphens
    if "iban" in field_name:
        if _compact_alnum(value) and _compact_alnum(value) in _compact_alnum(evidence):
            return True, None
        from src.checks import mask_iban, mask_ibans_in_text

        return False, f"IBAN value {mask_iban(value)!r} does not match quote {mask_ibans_in_text(evidence)!r}."

    # Numeric/rate comparison: strip currency symbols, spaces, trailing '%'
    if field_name in {"quantity", "unit_price", "line_total", "subtotal", "discount", "charges", "vat_amount", "total", "vat_rate"}:
        clean_val = norm_val.replace("%", "").replace(",", "").replace(" ", "")
        # Extract numeric tokens from the quote
        tokens = re.findall(r"-?\d[\d,.\s]*\d|-?\d", norm_ev)
        try:
            dec_val = Decimal(clean_val)
            for tok in tokens:
                tok_clean = tok.replace(" ", "")
                # Try straightforward comma-as-thousands normalization if unambiguous
                if "," in tok_clean and "." in tok_clean:
                    if tok_clean.rfind(",") > tok_clean.rfind("."):
                        tok_norm = tok_clean.replace(".", "").replace(",", ".")
                    else:
                        tok_norm = tok_clean.replace(",", "")
                elif "," in tok_clean:
                    parts = tok_clean.split(",")
                    if len(parts) == 2 and len(parts[1]) == 2:
                        tok_norm = tok_clean.replace(",", ".")
                    else:
                        tok_norm = tok_clean.replace(",", "")
                else:
                    tok_norm = tok_clean
                try:
                    if Decimal(tok_norm) == dec_val:
                        return True, None
                except InvalidOperation:
                    continue
        except InvalidOperation:
            pass
        return False, f"Numeric value {value!r} does not match quote {evidence!r}."

    return False, f"Value {value!r} not found in quote {evidence!r}."


def _find_bbox(page_obj: fitz.Page | None, page_read: PageReadResult, evidence: str) -> list[float] | None:
    """Calculate [x0, y0, x1, y1] bounding box for a verified quote."""
    if page_obj is not None:
        rects = page_obj.search_for(evidence.strip())
        if rects:
            r = rects[0]
            return [round(float(r.x0), 2), round(float(r.y0), 2), round(float(r.x1), 2), round(float(r.y1), 2)]

    # Fallback: match normalized quote across visible spans on the page
    norm_ev = normalize_for_match(evidence).lower()
    if not norm_ev:
        return None
    for span in page_read.visible_spans:
        norm_sp = normalize_for_match(span.text).lower()
        if norm_ev in norm_sp or (len(norm_ev) >= 6 and norm_sp in norm_ev and len(norm_sp) >= 4):
            return list(span.bbox)
    # Union bbox of consecutive spans matching substrings
    matched_boxes = [
        sp.bbox
        for sp in page_read.visible_spans
        if len(normalize_for_match(sp.text)) >= 2
        and normalize_for_match(sp.text).lower() in norm_ev
    ]
    if matched_boxes:
        return [
            round(min(b[0] for b in matched_boxes), 2),
            round(min(b[1] for b in matched_boxes), 2),
            round(max(b[2] for b in matched_boxes), 2),
            round(max(b[3] for b in matched_boxes), 2),
        ]
    return None


def _verify_field(
    field_name: str,
    raw: ModelExtractedField,
    pages_by_num: dict[int, PageReadResult],
    fitz_doc: fitz.Document | None,
) -> VerifiedField:
    """Verify one quote against visible text on the stated page and compute bbox.

    Keeps the extracted value even when unverified; does not prove semantic slot accuracy.
    """
    if raw.value is None:
        return VerifiedField(
            value=None,
            evidence=raw.evidence,
            page=raw.page,
            location=None,
            verified=False,
            uncertain=raw.uncertain,
            uncertainty_reason=raw.uncertainty_reason,
            verification_note=None,
        )

    uncertain = raw.uncertain
    uncertainty_reason = raw.uncertainty_reason

    # Python-side ambiguity checks (never silently resolve ambiguous formats)
    if field_name in {"invoice_date", "due_date", "effective_date"} and is_ambiguous_date(raw.value):
        uncertain = True
        uncertainty_reason = uncertainty_reason or f"Ambiguous date format: {raw.value!r} (DD/MM vs MM/DD)."
    elif field_name in {"subtotal", "vat_amount", "total", "line_total", "unit_price", "discount", "charges"}:
        if is_ambiguous_number(raw.value):
            uncertain = True
            uncertainty_reason = uncertainty_reason or f"Ambiguous number separator: {raw.value!r}."

    if not raw.evidence or raw.page is None:
        return VerifiedField(
            value=raw.value,
            evidence=raw.evidence,
            page=raw.page,
            location=None,
            verified=False,
            uncertain=uncertain,
            uncertainty_reason=uncertainty_reason,
            verification_note="Missing evidence quote or page number.",
        )

    page_read = pages_by_num.get(raw.page)
    if page_read is None:
        return VerifiedField(
            value=raw.value,
            evidence=raw.evidence,
            page=raw.page,
            location=None,
            verified=False,
            uncertain=uncertain,
            uncertainty_reason=uncertainty_reason,
            verification_note=f"Stated page {raw.page} does not exist in document.",
        )

    # Check quote against ONLY the VISIBLE text of the stated page
    norm_page = normalize_for_match(page_read.visible_text).lower()
    norm_quote = normalize_for_match(raw.evidence).lower()
    if not norm_quote or norm_quote not in norm_page:
        return VerifiedField(
            value=raw.value,
            evidence=raw.evidence,
            page=raw.page,
            location=None,
            verified=False,
            uncertain=uncertain,
            uncertainty_reason=uncertainty_reason,
            verification_note=f"Evidence quote not found in visible text on page {raw.page}.",
        )

    value_ok, mismatch_note = _value_matches_quote(field_name, raw.value, raw.evidence)
    if not value_ok:
        return VerifiedField(
            value=raw.value,
            evidence=raw.evidence,
            page=raw.page,
            location=None,
            verified=False,
            uncertain=uncertain,
            uncertainty_reason=uncertainty_reason,
            verification_note=mismatch_note,
        )

    page_obj = fitz_doc[raw.page - 1] if fitz_doc is not None else None
    bbox = _find_bbox(page_obj, page_read, raw.evidence)

    return VerifiedField(
        value=raw.value,
        evidence=raw.evidence,
        page=raw.page,
        location=bbox,
        verified=True,
        uncertain=uncertain,
        uncertainty_reason=uncertainty_reason,
        verification_note=None,
    )


def _verify_line_item(
    raw: ModelLineItem,
    pages_by_num: dict[int, PageReadResult],
    fitz_doc: fitz.Document | None,
) -> VerifiedLineItem:
    """Verify every extracted field inside one invoice line item independently."""
    return VerifiedLineItem(
        description=_verify_field("description", raw.description, pages_by_num, fitz_doc),
        quantity=_verify_field("quantity", raw.quantity, pages_by_num, fitz_doc),
        unit_price=_verify_field("unit_price", raw.unit_price, pages_by_num, fitz_doc),
        line_total=_verify_field("line_total", raw.line_total, pages_by_num, fitz_doc),
        vat_rate=_verify_field("vat_rate", raw.vat_rate, pages_by_num, fitz_doc),
    )


def _verify_invoice(
    raw: ModelInvoiceFields,
    pages_by_num: dict[int, PageReadResult],
    fitz_doc: fitz.Document | None,
) -> VerifiedInvoiceFields:
    """Verify all invoice header, totals, bank, and line-item fields on visible text only."""
    return VerifiedInvoiceFields(
        supplier_name=_verify_field("supplier_name", raw.supplier_name, pages_by_num, fitz_doc),
        invoice_number=_verify_field("invoice_number", raw.invoice_number, pages_by_num, fitz_doc),
        invoice_date=_verify_field("invoice_date", raw.invoice_date, pages_by_num, fitz_doc),
        due_date=_verify_field("due_date", raw.due_date, pages_by_num, fitz_doc),
        currency=_verify_field("currency", raw.currency, pages_by_num, fitz_doc),
        line_items=[_verify_line_item(item, pages_by_num, fitz_doc) for item in raw.line_items],
        subtotal=_verify_field("subtotal", raw.subtotal, pages_by_num, fitz_doc),
        discount=_verify_field("discount", raw.discount, pages_by_num, fitz_doc),
        charges=_verify_field("charges", raw.charges, pages_by_num, fitz_doc),
        vat_amount=_verify_field("vat_amount", raw.vat_amount, pages_by_num, fitz_doc),
        total=_verify_field("total", raw.total, pages_by_num, fitz_doc),
        iban=_verify_field("iban", raw.iban, pages_by_num, fitz_doc),
        payment_reference=_verify_field("payment_reference", raw.payment_reference, pages_by_num, fitz_doc),
    )


def _verify_bank_change(
    raw: ModelBankChangeFields,
    pages_by_num: dict[int, PageReadResult],
    fitz_doc: fitz.Document | None,
) -> VerifiedBankChangeFields:
    """Verify all extracted bank-change letter fields; never updates trusted_suppliers."""
    return VerifiedBankChangeFields(
        supplier_name=_verify_field("supplier_name", raw.supplier_name, pages_by_num, fitz_doc),
        new_iban=_verify_field("new_iban", raw.new_iban, pages_by_num, fitz_doc),
        old_iban=_verify_field("old_iban", raw.old_iban, pages_by_num, fitz_doc),
        effective_date=_verify_field("effective_date", raw.effective_date, pages_by_num, fitz_doc),
    )


def verify_extraction(
    extraction: ModelExtractionResult,
    doc_read: DocumentReadResult,
    pdf_path: Path | None = None,
) -> VerifiedExtractionResult:
    """Verify every quote and compute bbox locations strictly in Python."""
    pages_by_num = {p.page_number: p for p in doc_read.pages}
    fitz_doc: fitz.Document | None = None
    try:
        if pdf_path is not None and Path(pdf_path).exists():
            fitz_doc = fitz.open(pdf_path)

        invoice = (
            _verify_invoice(extraction.invoice, pages_by_num, fitz_doc)
            if extraction.invoice is not None
            else None
        )
        bank_change = (
            _verify_bank_change(extraction.bank_change_letter, pages_by_num, fitz_doc)
            if extraction.bank_change_letter is not None
            else None
        )
        return VerifiedExtractionResult(
            document_type=extraction.document_type,
            document_type_evidence=extraction.document_type_evidence,
            document_type_page=extraction.document_type_page,
            invoice=invoice,
            bank_change_letter=bank_change,
            notes=extraction.notes,
        )
    finally:
        if fitz_doc is not None:
            fitz_doc.close()
