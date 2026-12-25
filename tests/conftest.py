"""Shared pytest fixtures and deterministic fake extractors (no network)."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Callable

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.db import init_db, seed_trusted_suppliers
from src.extractor import ExtractionOutput, make_recording_key
from src.schemas import (
    ModelBankChangeFields,
    ModelExtractedField,
    ModelExtractionResult,
    ModelInvoiceFields,
    ModelLineItem,
)

SAMPLES_DIR = PROJECT_ROOT / "documents" / "samples"
EXPECTED_PATH = SAMPLES_DIR / "expected_results.json"


def _f(val: str | None, quote: str | None, page: int = 1, *, uncertain: bool = False) -> ModelExtractedField:
    return ModelExtractedField(
        value=val,
        evidence=quote,
        page=page if quote else None,
        uncertain=uncertain,
    )


def build_sample_extractions() -> dict[str, ModelExtractionResult]:
    """Build honest fake ModelExtractionResult objects matching our 7 synthetic samples.

    NOTE: These are strictly for pytest (no network). They are NOT written to
    evaluation/recordings/ and never used in REPLAY mode.
    """
    exp = json.loads(EXPECTED_PATH.read_text(encoding="utf-8"))
    sup_a = exp["trusted_suppliers"][0]
    sup_b = exp["trusted_suppliers"][1]
    new_iban_a = exp["documents"][4]["key_values"]["new_iban"]

    inv1 = ModelExtractionResult(
        document_type="invoice",
        document_type_evidence="INVOICE",
        document_type_page=1,
        invoice=ModelInvoiceFields(
            supplier_name=_f(sup_a["name"], f"Supplier: {sup_a['name']}"),
            invoice_number=_f("INV-101", "Invoice Number: INV-101"),
            invoice_date=_f("2026-12-01", "Invoice Date: 2026-12-01"),
            due_date=_f("2026-12-31", "Due Date: 2026-12-31"),
            currency=_f("EUR", "Currency: EUR"),
            line_items=[
                ModelLineItem(
                    description=_f("Precision Sensor Module A1", "Precision Sensor Module A1"),
                    quantity=_f("10", "Precision Sensor Module A1 10 60.00 21% 600.00"),
                    unit_price=_f("60.00", "Precision Sensor Module A1 10 60.00 21% 600.00"),
                    vat_rate=_f("21%", "Precision Sensor Module A1 10 60.00 21% 600.00"),
                    line_total=_f("600.00", "Precision Sensor Module A1 10 60.00 21% 600.00"),
                ),
                ModelLineItem(
                    description=_f("Industrial Cable Harness C4", "Industrial Cable Harness C4"),
                    quantity=_f("8", "Industrial Cable Harness C4 8 50.00 21% 400.00"),
                    unit_price=_f("50.00", "Industrial Cable Harness C4 8 50.00 21% 400.00"),
                    vat_rate=_f("21%", "Industrial Cable Harness C4 8 50.00 21% 400.00"),
                    line_total=_f("400.00", "Industrial Cable Harness C4 8 50.00 21% 400.00"),
                ),
            ],
            subtotal=_f("1000.00", "Subtotal: EUR 1000.00"),
            vat_amount=_f("210.00", "VAT (21%): EUR 210.00"),
            total=_f("1210.00", "Total: EUR 1210.00"),
            iban=_f(sup_a["iban"], f"IBAN: {sup_a['iban']}"),
            payment_reference=_f("REF-INV-101", "Payment Reference: REF-INV-101"),
        ),
    )

    inv2 = ModelExtractionResult(
        document_type="invoice",
        document_type_evidence="INVOICE",
        document_type_page=1,
        invoice=ModelInvoiceFields(
            supplier_name=_f(sup_b["name"], f"Supplier: {sup_b['name']}"),
            invoice_number=_f("HF-2026-042", "Invoice Number: HF-2026-042"),
            invoice_date=_f("2026-12-05", "Invoice Date: 2026-12-05"),
            due_date=_f("2027-01-04", "Due Date: 2027-01-04"),
            currency=_f("EUR", "Currency: EUR"),
            line_items=[
                ModelLineItem(
                    description=_f("Pallet Freight Rotterdam to Munich", "Pallet Freight Rotterdam to Munich"),
                    quantity=_f("2", "Pallet Freight Rotterdam to Munich 2 300.00 21% 600.00"),
                    unit_price=_f("300.00", "Pallet Freight Rotterdam to Munich 2 300.00 21% 600.00"),
                    vat_rate=_f("21%", "Pallet Freight Rotterdam to Munich 2 300.00 21% 600.00"),
                    line_total=_f("600.00", "Pallet Freight Rotterdam to Munich 2 300.00 21% 600.00"),
                ),
                ModelLineItem(
                    description=_f("Customs Handling Service", "Customs Handling Service"),
                    quantity=_f("1", "Customs Handling Service 1 200.00 21% 200.00"),
                    unit_price=_f("200.00", "Customs Handling Service 1 200.00 21% 200.00"),
                    vat_rate=_f("21%", "Customs Handling Service 1 200.00 21% 200.00"),
                    line_total=_f("200.00", "Customs Handling Service 1 200.00 21% 200.00"),
                ),
            ],
            subtotal=_f("800.00", "Subtotal: EUR 800.00"),
            vat_amount=_f("168.00", "VAT (21%): EUR 168.00"),
            total=_f("968.00", "Total: EUR 968.00"),
            iban=_f(sup_b["iban"], f"IBAN: {sup_b['iban']}"),
            payment_reference=_f("REF-HF-042", "Payment Reference: REF-HF-042"),
        ),
    )

    inv3 = inv1.model_copy(deep=True)
    assert inv3.invoice is not None
    inv3.invoice.invoice_number = _f("INV 101", "Invoice Number: INV 101")

    inv4 = ModelExtractionResult(
        document_type="invoice",
        document_type_evidence="INVOICE",
        document_type_page=1,
        invoice=ModelInvoiceFields(
            supplier_name=_f(sup_a["name"], f"Supplier: {sup_a['name']}"),
            invoice_number=_f("INV-102", "Invoice Number: INV-102"),
            invoice_date=_f("2026-12-10", "Invoice Date: 2026-12-10"),
            due_date=_f("2027-01-09", "Due Date: 2027-01-09"),
            currency=_f("EUR", "Currency: EUR"),
            line_items=[
                ModelLineItem(
                    description=_f("Mounting Bracket Kit B2", "Mounting Bracket Kit B2"),
                    quantity=_f("5", "Mounting Bracket Kit B2 5 60.00 21% 300.00"),
                    unit_price=_f("60.00", "Mounting Bracket Kit B2 5 60.00 21% 300.00"),
                    vat_rate=_f("21%", "Mounting Bracket Kit B2 5 60.00 21% 300.00"),
                    line_total=_f("300.00", "Mounting Bracket Kit B2 5 60.00 21% 300.00"),
                ),
                ModelLineItem(
                    description=_f("Thermal Pad Pack T9", "Thermal Pad Pack T9"),
                    quantity=_f("4", "Thermal Pad Pack T9 4 50.00 21% 200.00"),
                    unit_price=_f("50.00", "Thermal Pad Pack T9 4 50.00 21% 200.00"),
                    vat_rate=_f("21%", "Thermal Pad Pack T9 4 50.00 21% 200.00"),
                    line_total=_f("200.00", "Thermal Pad Pack T9 4 50.00 21% 200.00"),
                ),
            ],
            subtotal=_f("500.00", "Subtotal: EUR 500.00"),
            vat_amount=_f("105.00", "VAT (21%): EUR 105.00"),
            total=_f("655.00", "Total: EUR 655.00"),
            iban=_f(sup_a["iban"], f"IBAN: {sup_a['iban']}"),
            payment_reference=_f("REF-INV-102", "Payment Reference: REF-INV-102"),
        ),
    )

    letter5 = ModelExtractionResult(
        document_type="supplier_letter",
        document_type_evidence="Notice of Bank Account Change",
        document_type_page=1,
        bank_change_letter=ModelBankChangeFields(
            supplier_name=_f(sup_a["name"], f"Supplier: {sup_a['name']}"),
            old_iban=_f(sup_a["iban"], f"Old IBAN: {sup_a['iban']}"),
            new_iban=_f(new_iban_a, f"New IBAN: {new_iban_a}"),
            effective_date=_f("2027-01-01", "Effective Date: 2027-01-01"),
        ),
    )

    inv6 = ModelExtractionResult(
        document_type="invoice",
        document_type_evidence="INVOICE",
        document_type_page=1,
        invoice=ModelInvoiceFields(
            supplier_name=_f(sup_b["name"], f"Supplier: {sup_b['name']}"),
            invoice_number=_f("HF-2026-049", "Invoice Number: HF-2026-049"),
            invoice_date=_f("2026-12-12", "Invoice Date: 2026-12-12"),
            due_date=_f("2027-01-11", "Due Date: 2027-01-11"),
            currency=_f("EUR", "Currency: EUR"),
            line_items=[
                ModelLineItem(
                    description=_f("Air Cargo Express Parcel", "Air Cargo Express Parcel"),
                    quantity=_f("4", "Air Cargo Express Parcel 4 250.00 21% 1000.00"),
                    unit_price=_f("250.00", "Air Cargo Express Parcel 4 250.00 21% 1000.00"),
                    vat_rate=_f("21%", "Air Cargo Express Parcel 4 250.00 21% 1000.00"),
                    line_total=_f("1000.00", "Air Cargo Express Parcel 4 250.00 21% 1000.00"),
                ),
                ModelLineItem(
                    description=_f("Cargo Insurance Surcharge", "Cargo Insurance Surcharge"),
                    quantity=_f("1", "Cargo Insurance Surcharge 1 200.00 21% 200.00"),
                    unit_price=_f("200.00", "Cargo Insurance Surcharge 1 200.00 21% 200.00"),
                    vat_rate=_f("21%", "Cargo Insurance Surcharge 1 200.00 21% 200.00"),
                    line_total=_f("200.00", "Cargo Insurance Surcharge 1 200.00 21% 200.00"),
                ),
            ],
            subtotal=_f("1200.00", "Subtotal: EUR 1200.00"),
            vat_amount=_f("252.00", "VAT (21%): EUR 252.00"),
            total=_f("1452.00", "Total: EUR 1452.00"),
            iban=_f(sup_b["iban"], f"IBAN: {sup_b['iban']}"),
            payment_reference=_f("REF-HF-049", "Payment Reference: REF-HF-049"),
        ),
    )

    inv7 = ModelExtractionResult(
        document_type="invoice",
        document_type_evidence="INVOICE",
        document_type_page=1,
        invoice=ModelInvoiceFields(
            supplier_name=_f(sup_a["name"], f"Supplier: {sup_a['name']}"),
            invoice_number=_f("INV-095", "Invoice Number: INV-095"),
            invoice_date=_f("2026-10-15", "Invoice Date: 2026-10-15"),
            due_date=_f("2026-11-14", "Due Date: 2026-11-14"),
            currency=_f("EUR", "Currency: EUR"),
            line_items=[
                ModelLineItem(
                    description=_f("Control Relay Unit R7", "Control Relay Unit R7"),
                    quantity=_f("6", "Control Relay Unit R7 6 100.00 21% 600.00"),
                    unit_price=_f("100.00", "Control Relay Unit R7 6 100.00 21% 600.00"),
                    vat_rate=_f("21%", "Control Relay Unit R7 6 100.00 21% 600.00"),
                    line_total=_f("600.00", "Control Relay Unit R7 6 100.00 21% 600.00"),
                ),
            ],
            subtotal=_f("600.00", "Subtotal: EUR 600.00"),
            vat_amount=_f("126.00", "VAT (21%): EUR 126.00"),
            total=_f("726.00", "Total: EUR 726.00"),
            iban=_f(sup_a["iban"], f"IBAN: {sup_a['iban']}"),
            payment_reference=_f("REF-INV-095", "Payment Reference: REF-INV-095"),
        ),
    )

    return {
        "INV-101_ORIG": inv1,
        "HF-2026-042": inv2,
        "INV 101": inv3,
        "INV-102": inv4,
        "BANK_CHANGE": letter5,
        "HF-2026-049": inv6,
        "INV-095": inv7,
    }


class FakeExtractor:
    """Deterministic fake extractor for pytest (never hits network)."""

    mode = "FAKE"
    model = "fake-test-model"
    from src.config import PROMPT_VERSION as prompt_version

    def __init__(self, selector: Callable[[str], ModelExtractionResult]) -> None:
        self._selector = selector
        self.seen_texts: list[str] = []

    def extract(self, visible_text: str) -> ExtractionOutput:
        self.seen_texts.append(visible_text)
        t0 = time.monotonic()
        parsed = self._selector(visible_text)
        return ExtractionOutput(
            parsed=parsed,
            raw_text=parsed.model_dump_json(),
            model=self.model,
            prompt_version=self.prompt_version,
            recording_key=make_recording_key(visible_text, self.model, self.prompt_version),
            mode=self.mode,
            elapsed_ms=int((time.monotonic() - t0) * 1000),
            attempts=1,
        )


def make_sample_fake_extractor() -> FakeExtractor:
    by_key = build_sample_extractions()

    def _pick(text: str) -> ModelExtractionResult:
        if "Notice of Bank Account Change" in text:
            return by_key["BANK_CHANGE"]
        if "INV 101" in text:
            return by_key["INV 101"]
        if "INV-101" in text:
            return by_key["INV-101_ORIG"]
        if "HF-2026-042" in text:
            return by_key["HF-2026-042"]
        if "INV-102" in text:
            return by_key["INV-102"]
        if "HF-2026-049" in text:
            return by_key["HF-2026-049"]
        if "INV-095" in text:
            return by_key["INV-095"]
        raise AssertionError(f"Unexpected document text in FakeExtractor: {text[:120]!r}")

    return FakeExtractor(_pick)


@pytest.fixture
def seeded_db(tmp_path: Path) -> Path:
    db_path = tmp_path / "test_intake.db"
    init_db(db_path)
    exp = json.loads(EXPECTED_PATH.read_text(encoding="utf-8"))
    seed_trusted_suppliers(db_path, exp["trusted_suppliers"])
    return db_path


@pytest.fixture
def expected_data() -> dict:
    return json.loads(EXPECTED_PATH.read_text(encoding="utf-8"))


@pytest.fixture
def sample_fake_extractor() -> FakeExtractor:
    return make_sample_fake_extractor()


@pytest.fixture
def samples_dir() -> Path:
    return SAMPLES_DIR
