"""Strict Pydantic schemas for document extraction and verification.

Design rule:
- Model-facing schemas (Model*) MUST NOT contain action, status, approval,
  approved, location, or verified fields. All models forbid extra keys.
- Verified schemas (Verified*) are constructed solely by Python after
  checking quotes, pages, value matches, and bounding boxes.
"""

from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


DocumentType = Literal["invoice", "supplier_letter", "other"]


class ModelExtractedField(BaseModel):
    """Raw extracted value + evidence returned by the LLM (no location/verified)."""

    model_config = ConfigDict(extra="forbid")

    value: Optional[str] = None
    evidence: Optional[str] = None
    page: Optional[int] = Field(default=None, ge=1)
    uncertain: bool = False
    uncertainty_reason: Optional[str] = None


class ModelLineItem(BaseModel):
    """Raw invoice line item where every value carries its own evidence."""

    model_config = ConfigDict(extra="forbid")

    description: ModelExtractedField = Field(default_factory=ModelExtractedField)
    quantity: ModelExtractedField = Field(default_factory=ModelExtractedField)
    unit_price: ModelExtractedField = Field(default_factory=ModelExtractedField)
    line_total: ModelExtractedField = Field(default_factory=ModelExtractedField)
    vat_rate: ModelExtractedField = Field(default_factory=ModelExtractedField)


class ModelInvoiceFields(BaseModel):
    """Raw invoice fields. Monetary/date fields remain strings until Python parses them."""

    model_config = ConfigDict(extra="forbid")

    supplier_name: ModelExtractedField = Field(default_factory=ModelExtractedField)
    invoice_number: ModelExtractedField = Field(default_factory=ModelExtractedField)
    invoice_date: ModelExtractedField = Field(default_factory=ModelExtractedField)
    due_date: ModelExtractedField = Field(default_factory=ModelExtractedField)
    currency: ModelExtractedField = Field(default_factory=ModelExtractedField)
    line_items: list[ModelLineItem] = Field(default_factory=list)
    subtotal: ModelExtractedField = Field(default_factory=ModelExtractedField)
    discount: ModelExtractedField = Field(default_factory=ModelExtractedField)
    charges: ModelExtractedField = Field(default_factory=ModelExtractedField)
    vat_amount: ModelExtractedField = Field(default_factory=ModelExtractedField)
    total: ModelExtractedField = Field(default_factory=ModelExtractedField)
    iban: ModelExtractedField = Field(default_factory=ModelExtractedField)
    payment_reference: ModelExtractedField = Field(default_factory=ModelExtractedField)


class ModelBankChangeFields(BaseModel):
    """Raw supplier bank-change letter fields."""

    model_config = ConfigDict(extra="forbid")

    supplier_name: ModelExtractedField = Field(default_factory=ModelExtractedField)
    new_iban: ModelExtractedField = Field(default_factory=ModelExtractedField)
    old_iban: ModelExtractedField = Field(default_factory=ModelExtractedField)
    effective_date: ModelExtractedField = Field(default_factory=ModelExtractedField)


class ModelExtractionResult(BaseModel):
    """Top-level schema sent to Gemini. Contains NO action/status/approval field."""

    model_config = ConfigDict(extra="forbid")

    document_type: DocumentType
    document_type_evidence: Optional[str] = None
    document_type_page: Optional[int] = Field(default=None, ge=1)
    invoice: Optional[ModelInvoiceFields] = None
    bank_change_letter: Optional[ModelBankChangeFields] = None
    notes: Optional[str] = None


# ---------------------------------------------------------------------------
# Python-verified schemas (constructed in src/evidence.py, never by the LLM)
# ---------------------------------------------------------------------------

class VerifiedField(BaseModel):
    """Extracted field after Python evidence verification and bbox calculation."""

    model_config = ConfigDict(extra="forbid")

    value: Optional[str] = None
    evidence: Optional[str] = None
    page: Optional[int] = None
    location: Optional[list[float]] = None  # [x0, y0, x1, y1]
    verified: bool = False
    uncertain: bool = False
    uncertainty_reason: Optional[str] = None
    verification_note: Optional[str] = None


class VerifiedLineItem(BaseModel):
    """Python-verified invoice line item; never populated directly from unverified LLM JSON."""
    model_config = ConfigDict(extra="forbid")

    description: VerifiedField = Field(default_factory=VerifiedField)
    quantity: VerifiedField = Field(default_factory=VerifiedField)
    unit_price: VerifiedField = Field(default_factory=VerifiedField)
    line_total: VerifiedField = Field(default_factory=VerifiedField)
    vat_rate: VerifiedField = Field(default_factory=VerifiedField)


class VerifiedInvoiceFields(BaseModel):
    """Python-verified invoice fields including calculated bounding boxes and verification flags."""
    model_config = ConfigDict(extra="forbid")

    supplier_name: VerifiedField = Field(default_factory=VerifiedField)
    invoice_number: VerifiedField = Field(default_factory=VerifiedField)
    invoice_date: VerifiedField = Field(default_factory=VerifiedField)
    due_date: VerifiedField = Field(default_factory=VerifiedField)
    currency: VerifiedField = Field(default_factory=VerifiedField)
    line_items: list[VerifiedLineItem] = Field(default_factory=list)
    subtotal: VerifiedField = Field(default_factory=VerifiedField)
    discount: VerifiedField = Field(default_factory=VerifiedField)
    charges: VerifiedField = Field(default_factory=VerifiedField)
    vat_amount: VerifiedField = Field(default_factory=VerifiedField)
    total: VerifiedField = Field(default_factory=VerifiedField)
    iban: VerifiedField = Field(default_factory=VerifiedField)
    payment_reference: VerifiedField = Field(default_factory=VerifiedField)


class VerifiedBankChangeFields(BaseModel):
    """Python-verified supplier bank-change letter fields; cannot mutate trusted_suppliers."""
    model_config = ConfigDict(extra="forbid")

    supplier_name: VerifiedField = Field(default_factory=VerifiedField)
    new_iban: VerifiedField = Field(default_factory=VerifiedField)
    old_iban: VerifiedField = Field(default_factory=VerifiedField)
    effective_date: VerifiedField = Field(default_factory=VerifiedField)


class VerifiedExtractionResult(BaseModel):
    """Top-level Python-verified extraction result; still carries no action or approval authority."""
    model_config = ConfigDict(extra="forbid")

    document_type: DocumentType
    document_type_evidence: Optional[str] = None
    document_type_page: Optional[int] = None
    invoice: Optional[VerifiedInvoiceFields] = None
    bank_change_letter: Optional[VerifiedBankChangeFields] = None
    notes: Optional[str] = None


REQUIRED_INVOICE_FIELDS = (
    "supplier_name",
    "invoice_number",
    "invoice_date",
    "due_date",
    "currency",
    "subtotal",
    "vat_amount",
    "total",
)

REQUIRED_BANK_CHANGE_FIELDS = (
    "supplier_name",
    "new_iban",
)
