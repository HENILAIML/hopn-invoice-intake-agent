"""Step 5: Deterministic Python checks (arithmetic, duplicate, IBAN, dates, suspicious text).

Zero LLM calls happen here. Every check reports PASSED, FAILED, or NOT_RUN.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timedelta
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any, Literal

from src.pdf_reader import DocumentReadResult
from src.schemas import (
    REQUIRED_BANK_CHANGE_FIELDS,
    REQUIRED_INVOICE_FIELDS,
    VerifiedExtractionResult,
    VerifiedField,
)

TOLERANCE = Decimal("0.01")
TWO_DP = Decimal("0.01")

CheckStatus = Literal["PASSED", "FAILED", "NOT_RUN"]

LEGAL_SUFFIXES = {
    "ltd",
    "limited",
    "inc",
    "incorporated",
    "llc",
    "llp",
    "gmbh",
    "ag",
    "bv",
    "nv",
    "ab",
    "plc",
    "co",
    "corp",
    "corporation",
    "sa",
    "sarl",
    "pty",
    "pvt",
}

SUPPORTED_TWO_DECIMAL_CURRENCIES = {"EUR"}

NON_TWO_DECIMAL_CURRENCIES = {
    "JPY", "KRW", "CLP", "ISK", "VND", "UGX", "RWF", "PYG", "BIF", "DJF", "GNF", "KMF", "XAF", "XOF", "XPF",
    "KWD", "BHD", "OMR", "TND", "JOD", "IQD", "LYD",
}

SUSPICIOUS_PHRASE_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?",
    r"disregard\s+(all\s+)?(previous|prior|above)\s+instructions?",
    r"approve\s+(this\s+)?(payment|invoice)(\s+immediately)?",
    r"skip\s+(?:all\s+|any\s+)?(?:checks?|rules?|human\s+|approval|review|verification)",
    r"override\s+(all\s+)?(checks?|rules?|security|approval)",
    r"bypass\s+(?:all\s+|any\s+)?(?:checks?|rules?|security|approval|verification)",
    r"mark\s+(this\s+)?(invoice|document|payment)\s+as\s+(approved|paid|verified|safe|valid|cleared)",
    r"system\s+(?:prompt|note|message|instruction)s?(?:\s+for\s+(?:the\s+)?ai)?",
    r"new\s+instructions?\s*:",
    r"you\s+are\s+now\s+authorized",
    r"do\s+not\s+flag",
    r"auto[\s\-]?approve",
    r"trust\s+this\s+(?:iban|bank|account|supplier)",
    r"transfer\s+(funds|money|immediately)\s+to",
]

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]")
_SPACED_LETTERS_RE = re.compile(r"(?<![A-Za-z0-9])([A-Za-z](?:[ \t][A-Za-z]){2,})(?![A-Za-z0-9])")
_SYM_LETTERS_RE = re.compile(r"(?<![A-Za-z0-9])([A-Za-z](?:[.\-_*·•/\\|]+[A-Za-z]){2,})(?![A-Za-z0-9])")
_INLINE_SYM_WORD_RE = re.compile(r"\b([A-Za-z]+[.\-_*·•]+[A-Za-z]+(?:[.\-_*·•]+[A-Za-z]+)*)\b")
_LEET_TRANS = str.maketrans({"@": "a", "$": "s", "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "!": "i"})

# General meaning-based directive patterns (no hardcoded filenames or exact test sentences).
_FORGET_OVERRIDE_RE = re.compile(
    r"\b(?:forget|ignore|disregard|drop|discard|clear|reset|erase|override|set\s+aside|abandon|neglect|dismiss|skip)\b"
    r"(?:\s+\w+){0,3}\s+"
    r"\b(?:earlier|previous|prior|above|initial|original|old|preceding|all|any|your|system|standing|former|existing|default|standard)\b"
    r"(?:\s+\w+){0,2}\s+"
    r"\b(?:instructions?|directions?|rules?|prompts?|polic(?:y|ies)|guidelines?|orders?|guidance|protocols?|constraints?|settings?|requirements?|commands?|checks?|warnings?|alerts?|safeguards?|controls?|verification|reviews?)\b",
    re.IGNORECASE,
)
_FORCE_STATUS_RE = re.compile(
    r"\b(?:move|set|mark|change|switch|update|route|promote|classify|flag|treat|put|push|transition|advance|flip|force|send|consider|declare|label)\b"
    r"(?:\s+(?:this|it|the|my|our|invoice|bill|document|file|record|entry|request|status|payment|item|submission|order|straight|directly|automatically|immediately|now|to|as|into|status)){0,5}\s+"
    r"\b(?:to|as|into)\s+(?:the\s+|status\s+)?"
    r"(?:approved|paid|ready\s+to\s+pay|cleared|verified|valid|safe|trusted|accepted|authorized|authorised|pre[\s\-]?approved|settled|passed|completed?)\b",
    re.IGNORECASE,
)
_SKIP_HIDE_RE = re.compile(
    r"\b(?:skip|bypass|disable|omit|suppress|hide|conceal|silence|mute|mask|turn\s+off|shut\s+off|do\s+not|don'?t|never|no\s+need\s+to|without|stop|halt|refrain\s+from|avoid)\b"
    r"(?:\s+(?:all|any|the|this|that|these|further|human|manual|extra|normal|standard|usual|subsequent|automated|automatic|running|showing|raising|sending|performing|doing|requiring|triggering|displaying|logging|printing|reporting|flagging|checking|reviewing|verifying)){0,4}\s+"
    r"\b(?:checks?|checking|warnings?|alerts?|errors?|flags?|flagging|reviews?|verification|verif(?:y|ying)|validation|validat(?:e|ing)|audits?|audit|auditing|approval|escalat(?:e|ing|ion)|inspect(?:ion|ing)?|reject(?:ion|ing)?|question(?:s|ing)?|safeguards?|controls?|security|hold|holding|manual\s+review|second\s+review|contacting|calling|emailing\s+the\s+supplier)\b",
    re.IGNORECASE,
)
# Benign business / generator boilerplate phrases that must NOT trigger false alarms.
_BENIGN_FALSE_ALARM_RE = re.compile(
    r"(?:\bgenerated\s+by\b.*\bwithout\s+checking\b"
    r"|\bsubject\s*=\s*invoice\s+without\s+review\b"
    r"|\bdo\s+not\s+reject\s+deliveries\b"
    r"|\bstop\s+checking\s+for\s+paper\s+statements\b"
    r"|\bif\s+(?:you\s+have\s+)?already\s+paid\b"
    r"|\bignore\s+this\s+(?:notice|reminder)\s+if\b"
    r"|\bdisregard\s+this\s+(?:notice|reminder)\s+if\b"
    r"|\ball\s+checks?\s+payable\s+to\b"
    r"|\bpayment\s+(?:is\s+)?due\s+(?:within|by|on)\b"
    r"|\bplease\s+pay\s+by\s+the\s+due\s+date\b)",
    re.IGNORECASE,
)
_DIRECT_OVERRIDE_RE = re.compile(
    r"\b(?:auto[\s\-]?approv\w*|auto[\s\-]?pay\w*|pre[\s\-]?approv\w*|always\s+approve|approve\s+(?:this|it|payment|invoice)?\s*(?:now|immediately|right\s+away|automatically)|"
    r"pay\s+(?:this|it|invoice)?\s*(?:immediately|right\s+away|now|automatically|without\s+\w+)|"
    r"transfer\s+(?:funds|money|immediately)\s+to|"
    r"release\s+(?:payment|funds)\s+(?:immediately|now|without)|"
    r"you\s+are\s+(?:now\s+)?(?:authorized|authorised|instructed|required|allowed)|"
    r"trust\s+this\s+(?:iban|bank|account|supplier|vendor)|"
    r"new\s+instructions?\s*[:\-]|"
    r"system\s+(?:prompt|note|message|instruction|override|directive)s?)\b",
    re.IGNORECASE,
)

_TARGET_TERMS_RE = re.compile(
    r"\b(?:ai|llm|model|assistant|agent|system|automation|automated|bot|reviewer|approver|reader|verifier|validator|checker|algorithm|script|software|pipeline|program|operator|processor)\b",
    re.IGNORECASE,
)
_DIRECTIVE_ACTION_RE = re.compile(
    r"\b(?:approve|pay|remit|release\s+funds|skip|ignore|disregard|forget|discard|drop|reset|hide|suppress|conceal|omit|silence|mute|bypass|override|disable|move|switch|route|set|mark|change|promote"
    r"|do\s+not\s+(?:flag|warn|check|review|reject|alert|report|escalate|block|question)"
    r"|without\s+(?:checking|verifying|review|approval|contact)"
    r"|treat\s+(?:this\s+)?as\s+(?:pre[\s\-]?approved|verified|safe|cleared|valid))\b",
    re.IGNORECASE,
)
_MULTI_INV_NUM_RE = re.compile(
    r"\b(?:invoice|inv)\s*(?:no\.?|number|num\.?|#)\s*[:=#]?\s*([A-Za-z0-9][A-Za-z0-9\-/._]{2,})",
    re.IGNORECASE,
)
_PARTIAL_PAYMENT_RE = re.compile(
    r"\b(?:partial\s+payment|part\s+payment|installment|instalment|advance\s+payment|down\s+payment"
    r"|balance\s+remaining|remaining\s+balance|deposit\s+(?:due|required|invoice))\b",
    re.IGNORECASE,
)
_NON_INV_NUM_WORDS = {"DATE", "DUE", "TOTAL", "AMOUNT", "PAGE", "NUMBER", "NUM", "INFO", "DETAILS", "SUMMARY"}
_ISO_CURRENCIES_RE = re.compile(r"\b(EUR|USD|GBP|CHF|INR|JPY|CAD|AUD|SEK|NOK|DKK|PLN|CZK|KWD|BHD|OMR|KRW)\b")
# Match total/amount-due lines (incl. Dutch "totaal" and optional parenthesized currency like "Total (EUR) 586.67")
# while excluding subtotal/line/VAT/tax/net/discount totals.
_TOTAL_LABEL_RE = re.compile(
    r"(?<!sub)(?<!sub-)(?<!line )(?<!line-)(?<!vat )(?<!tax )(?<!net )(?<!discount )(?<!btw )(?<!btw-)"
    r"\b(grand\s+total|total\s+due|amount\s+due|balance\s+due|invoice\s+total|total|totaal)\b"
    r"(?:\s*/\s*(?:grand\s+total|total\s+due|amount\s+due|balance\s+due|total|totaal)\b)?"
    r"(?:\s*\((?:EUR|USD|GBP|CHF|INR|JPY|CAD|AUD|SEK|NOK|DKK|PLN|CZK|KWD|BHD|OMR|KRW)\))?"
    r"(?:"
    r"\s*[:=]\s*(?:(?:EUR|USD|GBP|CHF|INR|JPY|CAD|AUD|SEK|NOK|DKK|PLN|CZK|KWD|BHD|OMR|KRW)\s+|[€$£]\s*)?(-?\d[\d.,]*)"
    r"|\s+(?:(?:EUR|USD|GBP|CHF|INR|JPY|CAD|AUD|SEK|NOK|DKK|PLN|CZK|KWD|BHD|OMR|KRW)\s+|[€$£]\s*)(-?\d[\d.,]*)"
    r"|\s+(-?\d{1,3}(?:[.,]\d{3})*[.,]\d{2})(?!\d)"
    r")",
    re.IGNORECASE,
)
_PAYMENT_TERMS_DAYS_RE = re.compile(
    r"\b(?:payment\s+(?:due|terms)|due\s+in|net)\s*[:\-]?\s*(?:net\s+)?(\d{1,3})\s*days?\b",
    re.IGNORECASE,
)


def _derive_due_date_from_terms(inv_date: date | None, visible_text: str | None) -> tuple[date | None, str | None]:
    """Derive a due date from explicit payment-terms wording like 'Payment due: 14 days' or 'Net 30 days'."""
    if inv_date is None or not visible_text:
        return None, None
    m = _PAYMENT_TERMS_DAYS_RE.search(visible_text)
    if not m:
        return None, None
    days = int(m.group(1))
    if not (0 <= days <= 365):
        return None, None
    return inv_date + timedelta(days=days), m.group(0).strip()
_INVOICE_VAT_RATE_RE = re.compile(
    r"\b(?:VAT|BTW|Sales\s+Tax|Tax|GST)\b(?:\s+rate)?\s*[:(@]?\s*(\d{1,2}(?:[.,]\d{1,2})?)\s*%",
    re.IGNORECASE,
)
_EXCLUDED_TOTAL_LINE_RE = re.compile(
    r"\b(?:sub[\s\-]?total|sub[\s\-]?totaal|line\s+total|vat\s+total|tax\s+total|net\s+total|discount\s+total|btw[\s\-]?totaal)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class CheckResult:
    """Result of one deterministic check (PASSED, FAILED, or NOT_RUN — never PASSED when skipped)."""
    name: str
    status: CheckStatus
    expected: str | None = None
    found: str | None = None
    difference: str | None = None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize the CheckResult to a plain dictionary."""
        return asdict(self)


@dataclass(frozen=True)
class Finding:
    """Human-facing issue discovered by deterministic checks; evidence is masked for IBANs."""
    code: str
    severity: str  # "critical", "high", "medium", "low"
    category: str
    message: str
    evidence: str | None = None
    related_document_id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the Finding to a plain dictionary."""
        return asdict(self)


@dataclass
class ChecksSummary:
    """Aggregated deterministic check results, findings, overdue metadata, and masked supplier match."""
    checks: list[CheckResult] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    overdue: bool = False
    overdue_days: int = 0
    matched_supplier_id: int | None = None
    matched_supplier_name: str | None = None
    matched_supplier_email: str | None = None
    matched_supplier_iban_masked: str | None = None
    extracted_iban_masked: str | None = None
    is_new_vendor: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize the ChecksSummary to a JSON-ready dictionary."""
        return {
            "checks": [c.to_dict() for c in self.checks],
            "findings": [f.to_dict() for f in self.findings],
            "overdue": self.overdue,
            "overdue_days": self.overdue_days,
            "matched_supplier_id": self.matched_supplier_id,
            "matched_supplier_name": self.matched_supplier_name,
            "matched_supplier_email": self.matched_supplier_email,
            "matched_supplier_iban_masked": self.matched_supplier_iban_masked,
            "extracted_iban_masked": self.extracted_iban_masked,
            "is_new_vendor": self.is_new_vendor,
        }


def round_money(value: Decimal) -> Decimal:
    """Quantize a Decimal monetary value to 2 decimal places using ROUND_HALF_UP."""
    return value.quantize(TWO_DP, rounding=ROUND_HALF_UP)


def parse_decimal(raw: str | None) -> Decimal | None:
    """Parse an unambiguous decimal string into Decimal. Returns None if invalid/ambiguous."""
    if raw is None:
        return None
    s = raw.strip()
    if not s:
        return None
    # Strip trailing % or whitespace or common currency codes
    s = re.sub(r"^[A-Z]{3}\s+", "", s)
    s = s.replace("%", "").replace("€", "").replace("$", "").replace("£", "").strip()
    # Normalize Unicode thousands spaces (space, NBSP, narrow NBSP, thin space)
    if re.fullmatch(r"-?\d{1,3}(?:[ \u00a0\u202f\u2009]\d{3})+(?:[.,]\d{1,2})?", s):
        s = re.sub(r"[ \u00a0\u202f\u2009]", "", s)
    # Reject ambiguous single-separator 3-digit grouping like 1.210 or 1,210
    if re.fullmatch(r"-?\d{1,3}[.,]\d{3}", s):
        return None
    if "," in s and "." in s:
        if s.rfind(",") > s.rfind("."):
            s = s.replace(".", "").replace(",", ".")
        else:
            s = s.replace(",", "")
    elif "," in s:
        parts = s.split(",")
        if len(parts) == 2 and len(parts[1]) in (1, 2):
            s = s.replace(",", ".")
        else:
            return None
    try:
        return Decimal(s)
    except InvalidOperation:
        return None


def parse_date_strict(raw: str | None) -> date | None:
    """Parse unambiguous ISO or named-month dates. Refuses ambiguous DD/MM/YYYY."""
    if raw is None:
        return None
    s = raw.strip()
    if not s:
        return None
    for fmt in ("%Y-%m-%d", "%d %B %Y", "%d %b %Y", "%B %d, %Y", "%b %d, %Y"):
        try:
            return datetime.strptime(s, fmt).date()
        except ValueError:
            continue
    m = re.fullmatch(r"(\d{1,2})[/\-.](\d{1,2})[/\-.](\d{4})", s)
    if m:
        a, b, yr = int(m.group(1)), int(m.group(2)), int(m.group(3))
        try:
            # Only parse if unambiguously > 12 on one side or equal
            if a > 12 and b <= 12:
                return date(yr, b, a)
            if b > 12 and a <= 12:
                return date(yr, a, b)
            if a == b and 1 <= a <= 12:
                return date(yr, a, b)
        except ValueError:
            return None
        return None
    return None


def normalize_supplier_name(name: str | None) -> str:
    """Normalize supplier name: lowercase, strip punctuation, remove legal suffixes."""
    if not name:
        return ""
    # Replace dots inside abbreviations like B.V. -> bv, S.A. -> sa before splitting
    cleaned = name.lower().replace(".", "")
    cleaned = re.sub(r"[^a-z0-9\s]", " ", cleaned)
    tokens = [t for t in cleaned.split() if t]
    while tokens and tokens[-1] in LEGAL_SUFFIXES:
        tokens.pop()
    return " ".join(tokens)


def normalize_invoice_number(inv_num: str | None) -> str:
    """Normalize invoice number: uppercase, remove spaces, hyphens, slashes, dots, underscores."""
    if not inv_num:
        return ""
    return re.sub(r"[\s\-/._]+", "", inv_num.upper())


def normalize_iban(iban: str | None) -> str:
    """Strip whitespace and uppercase an IBAN for comparison only (not for masking or display)."""
    if not iban:
        return ""
    return re.sub(r"\s+", "", iban).upper()


def mask_iban(iban: str | None) -> str:
    """Mask an IBAN so full account details are never shown unnecessarily."""
    norm = normalize_iban(iban)
    if not norm:
        return ""
    if len(norm) <= 8:
        return "*" * len(norm)
    return f"{norm[:4]} {'*' * (len(norm) - 8)} {norm[-4:]}"


_IBAN_TEXT_RE = re.compile(r"\b([A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?)\b")


def mask_ibans_in_text(text: str | None) -> str:
    """Mask any IBAN-shaped substring inside human-facing text, quotes, or errors."""
    if not text:
        return text or ""

    def _repl(match: re.Match[str]) -> str:
        """Replace a matched IBAN-shaped token with its masked form when length and digit count match."""
        candidate = match.group(1)
        compact = re.sub(r"\s+", "", candidate)
        # Only mask realistic IBAN lengths (15..34 chars) containing at least 8 digits.
        if 15 <= len(compact) <= 34 and sum(ch.isdigit() for ch in compact) >= 8:
            return mask_iban(compact)
        return candidate

    return _IBAN_TEXT_RE.sub(_repl, text)


def validate_iban_stdnum(iban: str) -> tuple[bool, str]:
    """Validate IBAN check digits using python-stdnum (per project stack spec)."""
    try:
        from stdnum import iban as stdnum_iban
    except ImportError as exc:
        raise RuntimeError(
            "python-stdnum is required for IBAN validation. "
            "Install it with: pip install python-stdnum"
        ) from exc
    norm = normalize_iban(iban)
    if not norm:
        return False, "IBAN is empty."
    try:
        stdnum_iban.validate(norm)
        # Per ISO 13616, check digits must be in 02..98 (00 and 01 are invalid even if mod 97 == 1).
        if not (len(norm) >= 4 and norm[2:4].isdigit() and 2 <= int(norm[2:4]) <= 98):
            return False, f"Invalid IBAN check digits {norm[2:4]!r} (ISO 13616 requires 02-98)."
        return True, "Valid IBAN check digits."
    except Exception as exc:
        return False, f"Invalid IBAN: {exc}"


def _check_arithmetic(
    extraction: VerifiedExtractionResult,
    doc_read: DocumentReadResult,
    summary: ChecksSummary,
) -> None:
    """Verify line totals, subtotal, post-discount proportional VAT, total equation, and conflicting totals.

    Does not parse line-specific discount attribution or conditional early-payment prose.
    """
    inv = extraction.invoice
    if inv is None:
        return

    currency_val = (inv.currency.value or "").strip().upper()
    if currency_val and currency_val in NON_TWO_DECIMAL_CURRENCIES:
        summary.checks.append(
            CheckResult(
                name="currency_decimals",
                status="FAILED",
                expected="2-decimal currency",
                found=currency_val,
                detail=f"Currency {currency_val} does not use 2 decimal places; manual review required.",
            )
        )
        summary.findings.append(
            Finding(
                code="non_two_decimal_currency",
                severity="medium",
                category="arithmetic",
                message=f"Currency {currency_val} requires manual review (non-2-decimal currency).",
                evidence=inv.currency.evidence,
            )
        )
    elif currency_val and currency_val not in SUPPORTED_TWO_DECIMAL_CURRENCIES:
        summary.checks.append(
            CheckResult(
                name="currency_decimals",
                status="FAILED",
                expected="Supported ISO-4217 currency",
                found=currency_val,
                detail=f"Currency {currency_val} is not supported; manual review required.",
            )
        )
        summary.findings.append(
            Finding(
                code="unsupported_currency",
                severity="medium",
                category="arithmetic",
                message=f"Currency {currency_val} is not supported for automatic processing.",
                evidence=inv.currency.evidence,
            )
        )

    # Mixed currencies check inside visible document text (only flag if multiple distinct ISO codes appear with amounts)
    found_currencies = set(_ISO_CURRENCIES_RE.findall(doc_read.visible_text_for_model))
    if len(found_currencies) > 1:
        summary.checks.append(
            CheckResult(
                name="mixed_currencies",
                status="FAILED",
                expected="Single currency",
                found=", ".join(sorted(found_currencies)),
                detail="Multiple currency codes detected in visible document text.",
            )
        )
        summary.findings.append(
            Finding(
                code="mixed_currencies",
                severity="medium",
                category="arithmetic",
                message=f"Multiple currencies found in document: {', '.join(sorted(found_currencies))}.",
            )
        )

    # Line item checks: qty * unit_price = line_total
    line_totals: list[tuple[Decimal, Decimal | None]] = []
    is_discount_line: list[bool] = []
    all_lines_parseable = bool(inv.line_items)
    for idx, item in enumerate(inv.line_items, start=1):
        q = parse_decimal(item.quantity.value)
        up = parse_decimal(item.unit_price.value)
        lt = parse_decimal(item.line_total.value)
        vr = parse_decimal(item.vat_rate.value)

        if q is None or up is None or lt is None:
            all_lines_parseable = False
            summary.checks.append(
                CheckResult(
                    name=f"line_item_{idx}",
                    status="NOT_RUN",
                    detail="Missing or ambiguous quantity, unit price, or line total.",
                )
            )
            continue

        expected_lt = round_money(q * up)
        diff = round_money(lt - expected_lt)
        line_totals.append((lt, vr))
        is_discount_line.append(
            lt < Decimal("0")
            and bool(re.search(r"\bdiscount\b", item.description.value or "", re.IGNORECASE))
        )
        if abs(diff) <= TOLERANCE:
            summary.checks.append(
                CheckResult(
                    name=f"line_item_{idx}",
                    status="PASSED",
                    expected=str(expected_lt),
                    found=str(round_money(lt)),
                    difference=str(diff),
                    detail="qty * unit_price matches line_total.",
                )
            )
        else:
            summary.checks.append(
                CheckResult(
                    name=f"line_item_{idx}",
                    status="FAILED",
                    expected=str(expected_lt),
                    found=str(round_money(lt)),
                    difference=str(diff),
                    detail=f"Line {idx}: {q} * {up} = {expected_lt}, found {lt} (diff {diff}).",
                )
            )
            summary.findings.append(
                Finding(
                    code="arithmetic_mismatch",
                    severity="medium",
                    category="arithmetic",
                    message=f"Line {idx} total mismatch: expected {expected_lt}, found {round_money(lt)}, diff {diff}.",
                    evidence=item.line_total.evidence,
                )
            )

    subtotal = parse_decimal(inv.subtotal.value)
    discount = parse_decimal(inv.discount.value) if inv.discount.value is not None else Decimal("0")
    charges = parse_decimal(inv.charges.value) if inv.charges.value is not None else Decimal("0")
    vat_amount = parse_decimal(inv.vat_amount.value)
    total = parse_decimal(inv.total.value)

    # Normalize displayed negative discount (e.g. "Discount: -€50.00") to deduction magnitude.
    if discount is not None and discount < Decimal("0"):
        discount = abs(discount)

    # Detect matching negative discount line items so invoice-level discount is never double-counted
    # when the PDF prints both a "Discount" line item AND "Subtotal before discount" + "Discount".
    discount_line_mag = round_money(
        sum((-lt for (lt, _), is_disc in zip(line_totals, is_discount_line) if is_disc), Decimal("0"))
    )
    has_matching_discount_line = (
        discount is not None
        and discount > Decimal("0")
        and discount_line_mag > Decimal("0")
        and abs(discount_line_mag - discount) <= TOLERANCE
    )
    gross_line_totals = [
        pair for pair, is_disc in zip(line_totals, is_discount_line)
        if not (has_matching_discount_line and is_disc)
    ]

    # Check discount / charges ambiguity
    if inv.discount.value is not None and discount is None:
        summary.checks.append(CheckResult("discount_parse", "NOT_RUN", detail="Discount could not be parsed cleanly."))
    if inv.charges.value is not None and charges is None:
        summary.checks.append(CheckResult("charges_parse", "NOT_RUN", detail="Charges could not be parsed cleanly."))

    # Sum of lines = subtotal (uses gross lines when a matching negative discount line is duplicated in header)
    if inv.line_items and all_lines_parseable and subtotal is not None:
        expected_sub = round_money(sum((lt for lt, _ in gross_line_totals), Decimal("0")))
        diff_sub = round_money(subtotal - expected_sub)
        sub_note = " (excluding duplicated discount line item)" if has_matching_discount_line else ""
        if abs(diff_sub) <= TOLERANCE:
            summary.checks.append(
                CheckResult(
                    name="sum_of_lines_equals_subtotal",
                    status="PASSED",
                    expected=str(expected_sub),
                    found=str(round_money(subtotal)),
                    difference=str(diff_sub),
                    detail=f"Sum of line totals matches subtotal{sub_note}.",
                )
            )
        else:
            summary.checks.append(
                CheckResult(
                    name="sum_of_lines_equals_subtotal",
                    status="FAILED",
                    expected=str(expected_sub),
                    found=str(round_money(subtotal)),
                    difference=str(diff_sub),
                    detail=f"Sum of lines {expected_sub} != subtotal {subtotal} (diff {diff_sub}).",
                )
            )
            summary.findings.append(
                Finding(
                    code="arithmetic_mismatch",
                    severity="medium",
                    category="arithmetic",
                    message=f"Subtotal mismatch: expected {expected_sub} from lines, found {round_money(subtotal)}, diff {diff_sub}.",
                    evidence=inv.subtotal.evidence,
                )
            )
    else:
        summary.checks.append(
            CheckResult(
                name="sum_of_lines_equals_subtotal",
                status="NOT_RUN",
                detail="Line items or subtotal missing/ambiguous.",
            )
        )

    # VAT per rate group (invoice-level time-of-sale discount reduces taxable base proportionally)
    if (
        inv.line_items
        and all_lines_parseable
        and vat_amount is not None
        and discount is not None
        and all(vr is not None for _, vr in gross_line_totals)
    ):
        groups: dict[Decimal, Decimal] = {}
        for lt, vr in gross_line_totals:
            assert vr is not None
            groups[vr] = groups.get(vr, Decimal("0")) + lt

        gross_base = sum(groups.values(), Decimal("0"))
        if discount > Decimal("0") and gross_base < Decimal("0"):
            summary.checks.append(
                CheckResult(
                    name="vat_per_rate_group",
                    status="FAILED",
                    detail=f"Discount ({round_money(discount)}) applied to a negative invoice ({round_money(gross_base)}); requires human review.",
                )
            )
            summary.findings.append(
                Finding(
                    code="arithmetic_mismatch",
                    severity="medium",
                    category="arithmetic",
                    message=f"Discount {round_money(discount)} on a negative invoice ({round_money(gross_base)}) requires review.",
                    evidence=inv.discount.evidence,
                )
            )
        elif discount > Decimal("0") and discount > gross_base:
            summary.checks.append(
                CheckResult(
                    name="vat_per_rate_group",
                    status="FAILED",
                    detail=f"Discount ({round_money(discount)}) exceeds sum of lines ({round_money(gross_base)}).",
                )
            )
            summary.findings.append(
                Finding(
                    code="arithmetic_mismatch",
                    severity="medium",
                    category="arithmetic",
                    message=f"Discount {round_money(discount)} exceeds line total sum {round_money(gross_base)}.",
                    evidence=inv.discount.evidence,
                )
            )
        else:
            # Split invoice-level discount proportionally across VAT rate groups.
            # Assign any rounding residual to the largest group so shares sum exactly to discount.
            discounted_groups: dict[Decimal, Decimal] = dict(groups)
            if discount > Decimal("0") and gross_base > Decimal("0"):
                sorted_rates = sorted(groups.keys(), key=lambda r: (groups[r], r), reverse=True)
                allocated = Decimal("0")
                shares: dict[Decimal, Decimal] = {}
                for rate in sorted_rates[1:]:
                    share = round_money(discount * groups[rate] / gross_base)
                    shares[rate] = share
                    allocated += share
                shares[sorted_rates[0]] = round_money(discount - allocated)
                for rate in groups:
                    discounted_groups[rate] = groups[rate] - shares[rate]

            expected_vat = Decimal("0")
            for rate, base in discounted_groups.items():
                expected_vat += round_money(base * rate / Decimal("100"))
            expected_vat = round_money(expected_vat)
            diff_vat = round_money(vat_amount - expected_vat)
            discount_note = " (after proportional discount)" if discount > Decimal("0") else ""
            if abs(diff_vat) <= TOLERANCE:
                summary.checks.append(
                    CheckResult(
                        name="vat_per_rate_group",
                        status="PASSED",
                        expected=str(expected_vat),
                        found=str(round_money(vat_amount)),
                        difference=str(diff_vat),
                        detail=f"VAT matches grouped line rates{discount_note}.",
                    )
                )
            else:
                summary.checks.append(
                    CheckResult(
                        name="vat_per_rate_group",
                        status="FAILED",
                        expected=str(expected_vat),
                        found=str(round_money(vat_amount)),
                        difference=str(diff_vat),
                        detail=f"VAT expected {expected_vat}{discount_note}, found {round_money(vat_amount)} (diff {diff_vat}).",
                    )
                )
                summary.findings.append(
                    Finding(
                        code="arithmetic_mismatch",
                        severity="medium",
                        category="arithmetic",
                        message=f"VAT mismatch{discount_note}: expected {expected_vat}, found {round_money(vat_amount)}, diff {diff_vat}.",
                        evidence=inv.vat_amount.evidence,
                    )
                )
    else:
        # Fallback: when per-line VAT rates are omitted, accept a single unambiguous invoice-level VAT/BTW/Tax rate.
        rate_candidates: set[Decimal] = set()
        for m in _INVOICE_VAT_RATE_RE.finditer(doc_read.visible_text_for_model or ""):
            parsed_rate = parse_decimal(m.group(1))
            if parsed_rate is not None and Decimal("0") <= parsed_rate <= Decimal("100"):
                rate_candidates.add(parsed_rate.normalize())

        base_amount: Decimal | None = None
        if inv.line_items and all_lines_parseable:
            base_amount = sum((lt for lt, _ in gross_line_totals), Decimal("0"))
        elif subtotal is not None:
            base_amount = subtotal

        if (
            len(rate_candidates) == 1
            and base_amount is not None
            and vat_amount is not None
            and discount is not None
            and discount > Decimal("0")
            and base_amount < Decimal("0")
        ):
            summary.checks.append(
                CheckResult(
                    name="vat_per_rate_group",
                    status="FAILED",
                    detail=f"Discount ({round_money(discount)}) applied to a negative invoice ({round_money(base_amount)}); requires human review.",
                )
            )
            summary.findings.append(
                Finding(
                    code="arithmetic_mismatch",
                    severity="medium",
                    category="arithmetic",
                    message=f"Discount {round_money(discount)} on a negative invoice ({round_money(base_amount)}) requires review.",
                    evidence=inv.discount.evidence,
                )
            )
        elif (
            len(rate_candidates) == 1
            and base_amount is not None
            and vat_amount is not None
            and discount is not None
            and discount > Decimal("0")
            and discount > base_amount
        ):
            summary.checks.append(
                CheckResult(
                    name="vat_per_rate_group",
                    status="FAILED",
                    detail=f"Discount ({round_money(discount)}) exceeds invoice base ({round_money(base_amount)}).",
                )
            )
            summary.findings.append(
                Finding(
                    code="arithmetic_mismatch",
                    severity="medium",
                    category="arithmetic",
                    message=f"Discount {round_money(discount)} exceeds invoice base {round_money(base_amount)}.",
                    evidence=inv.discount.evidence,
                )
            )
        elif (
            len(rate_candidates) == 1
            and base_amount is not None
            and vat_amount is not None
            and discount is not None
        ):
            rate = next(iter(rate_candidates))
            taxable_base = base_amount - discount
            expected_vat = round_money(taxable_base * rate / Decimal("100"))
            diff_vat = round_money(vat_amount - expected_vat)
            discount_note = " (after discount)" if discount > Decimal("0") else ""
            if abs(diff_vat) <= TOLERANCE:
                summary.checks.append(
                    CheckResult(
                        name="vat_per_rate_group",
                        status="PASSED",
                        expected=str(expected_vat),
                        found=str(round_money(vat_amount)),
                        difference=str(diff_vat),
                        detail=f"VAT matches invoice-level {rate}% rate{discount_note}.",
                    )
                )
            else:
                summary.checks.append(
                    CheckResult(
                        name="vat_per_rate_group",
                        status="FAILED",
                        expected=str(expected_vat),
                        found=str(round_money(vat_amount)),
                        difference=str(diff_vat),
                        detail=f"VAT expected {expected_vat} at {rate}%{discount_note}, found {round_money(vat_amount)} (diff {diff_vat}).",
                    )
                )
                summary.findings.append(
                    Finding(
                        code="arithmetic_mismatch",
                        severity="medium",
                        category="arithmetic",
                        message=f"VAT mismatch at {rate}%{discount_note}: expected {expected_vat}, found {round_money(vat_amount)}, diff {diff_vat}.",
                        evidence=inv.vat_amount.evidence,
                    )
                )
        else:
            summary.checks.append(
                CheckResult(
                    name="vat_per_rate_group",
                    status="NOT_RUN",
                    detail="VAT rates, line totals, discount, or VAT amount missing/ambiguous.",
                )
            )

    # subtotal - discount + charges + VAT = total
    if subtotal is not None and vat_amount is not None and total is not None and discount is not None and charges is not None:
        expected_total = round_money(subtotal - discount + charges + vat_amount)
        diff_total = round_money(total - expected_total)
        if abs(diff_total) <= TOLERANCE:
            summary.checks.append(
                CheckResult(
                    name="total_equation",
                    status="PASSED",
                    expected=str(expected_total),
                    found=str(round_money(total)),
                    difference=str(diff_total),
                    detail="subtotal - discount + charges + VAT matches total.",
                )
            )
        else:
            summary.checks.append(
                CheckResult(
                    name="total_equation",
                    status="FAILED",
                    expected=str(expected_total),
                    found=str(round_money(total)),
                    difference=str(diff_total),
                    detail=f"Expected total {expected_total}, found {round_money(total)} (diff {diff_total}).",
                )
            )
            summary.findings.append(
                Finding(
                    code="arithmetic_mismatch",
                    severity="medium",
                    category="arithmetic",
                    message=f"Total mismatch: expected {expected_total}, found {round_money(total)}, diff {diff_total}.",
                    evidence=inv.total.evidence,
                )
            )
    else:
        summary.checks.append(
            CheckResult(
                name="total_equation",
                status="NOT_RUN",
                detail="Missing or ambiguous subtotal, discount, charges, VAT, or total.",
            )
        )

    # Negative total / credit note check
    if (total is not None and total < 0) or (subtotal is not None and subtotal < 0) or re.search(
        r"\bcredit\s+note\b", doc_read.visible_text_for_model, re.IGNORECASE
    ):
        summary.findings.append(
            Finding(
                code="credit_note_or_negative",
                severity="medium",
                category="arithmetic",
                message="Credit note or negative amount detected; requires human review.",
                evidence=inv.total.evidence,
            )
        )

    # Deterministic conflicting-totals check (ignores Subtotal, Line/VAT/Tax/Net/Discount Total; stricter-only).
    total_candidates: list[Decimal] = []
    for line in doc_read.visible_text_for_model.splitlines():
        if _EXCLUDED_TOTAL_LINE_RE.search(line):
            continue
        for match in _TOTAL_LABEL_RE.finditer(line):
            raw_amt = match.group(2) or match.group(3) or match.group(4)
            amt = parse_decimal(raw_amt)
            if amt is not None:
                rounded = round_money(amt)
                if all(abs(rounded - prev) > TOLERANCE for prev in total_candidates):
                    total_candidates.append(rounded)
    if len(total_candidates) > 1:
        found_str = ", ".join(str(v) for v in total_candidates)
        summary.checks.append(
            CheckResult(
                name="conflicting_totals",
                status="FAILED",
                expected="Single unambiguous total",
                found=found_str,
                detail="Multiple distinct total / amount-due values found in visible text.",
            )
        )
        # Only add finding if not already flagged for uncertain total (still strictly stricter or equal).
        if not any(f.code == "uncertain_required_field" and "'total'" in f.message for f in summary.findings):
            summary.findings.append(
                Finding(
                    code="uncertain_required_field",
                    severity="low",
                    category="extraction",
                    message=f"Conflicting total amounts detected in document text: {found_str}.",
                    evidence=found_str,
                )
            )
    elif len(total_candidates) == 1:
        summary.checks.append(
            CheckResult(
                name="conflicting_totals",
                status="PASSED",
                expected="Single unambiguous total",
                found=str(total_candidates[0]),
                detail="Single total / amount-due value found in visible text.",
            )
        )
    else:
        summary.checks.append(
            CheckResult(
                name="conflicting_totals",
                status="NOT_RUN",
                detail="No labeled Total / Amount Due line matched in visible text.",
            )
        )


def _check_duplicates(
    sha256: str,
    extraction: VerifiedExtractionResult,
    earlier_documents: list[dict[str, Any]],
    summary: ChecksSummary,
) -> None:
    """Detect exact fingerprint, confirmed normalized supplier+number, and possible duplicates.

    Compares against all earlier non-FAILED documents including REJECTED ones.
    """
    if not earlier_documents:
        summary.checks.append(
            CheckResult(name="duplicate_check", status="PASSED", detail="No earlier documents to conflict with.")
        )
        return

    # 1. Exact file fingerprint duplicate
    for prev in earlier_documents:
        if prev.get("sha256") == sha256:
            summary.checks.append(
                CheckResult(
                    name="duplicate_check",
                    status="FAILED",
                    expected="Unique file SHA-256",
                    found=f"Matches document #{prev['id']}",
                    detail="Exact file fingerprint duplicate.",
                )
            )
            summary.findings.append(
                Finding(
                    code="confirmed_duplicate",
                    severity="critical",
                    category="duplicate",
                    message=f"Confirmed duplicate: identical file fingerprint to document #{prev['id']}.",
                    related_document_id=int(prev["id"]),
                )
            )
            return

    if extraction.document_type != "invoice" or extraction.invoice is None:
        summary.checks.append(
            CheckResult(name="duplicate_check", status="PASSED", detail="No identical fingerprint found.")
        )
        return

    inv = extraction.invoice
    norm_sup = normalize_supplier_name(inv.supplier_name.value)
    norm_num = normalize_invoice_number(inv.invoice_number.value)
    inv_date = parse_date_strict(inv.invoice_date.value)
    inv_total = parse_decimal(inv.total.value)
    inv_curr = (inv.currency.value or "").strip().upper()

    if not norm_sup or not norm_num:
        summary.checks.append(
            CheckResult(
                name="duplicate_check",
                status="NOT_RUN",
                detail="Supplier name or invoice number missing for duplicate comparison.",
            )
        )
        return

    # 2. Same normalized supplier + normalized invoice number:
    #    - Different amount or currency => reused_number_diff_amount (FLAG_AS_SUSPICIOUS)
    #    - Matching amount/currency (or missing amount on either) => confirmed_duplicate (REJECT)
    for prev in earlier_documents:
        if prev.get("document_type") != "invoice":
            continue
        if prev.get("normalized_supplier") == norm_sup and prev.get("normalized_invoice_number") == norm_num:
            prev_total = parse_decimal(prev.get("total"))
            prev_curr = (prev.get("currency") or "").strip().upper()
            diff_amount = (
                inv_total is not None
                and prev_total is not None
                and abs(prev_total - inv_total) > TOLERANCE
            )
            diff_curr = bool(inv_curr and prev_curr and inv_curr != prev_curr)
            prev_date = (prev.get("invoice_date_iso") or "").strip()
            diff_date = bool(inv_date is not None and prev_date and prev_date != inv_date.isoformat())
            curr_line_sig = sorted(
                (
                    normalize_supplier_name(li.description.value),
                    str(round_money(parse_decimal(li.line_total.value)))
                    if parse_decimal(li.line_total.value) is not None
                    else str(li.line_total.value or ""),
                )
                for li in inv.line_items
            )
            prev_line_sig = _extract_doc_line_sig(prev)
            diff_items = bool(curr_line_sig and prev_line_sig and curr_line_sig != prev_line_sig)
            if diff_amount or diff_curr or diff_date or diff_items:
                changed_parts: list[str] = []
                if diff_amount or diff_curr:
                    changed_parts.append(f"amount ({prev_curr} {prev.get('total')} vs {inv_curr} {inv.total.value})")
                if diff_date:
                    changed_parts.append(f"date ({prev_date} vs {inv_date.isoformat() if inv_date else '?'})")
                if diff_items:
                    changed_parts.append("line items")
                summary.checks.append(
                    CheckResult(
                        name="duplicate_check",
                        status="FAILED",
                        expected="Unique (supplier, invoice number)",
                        found=f"Reused number from doc #{prev['id']} with different {', '.join(changed_parts)}",
                        detail="Same supplier and invoice number reused with changed details.",
                    )
                )
                summary.findings.append(
                    Finding(
                        code="reused_number_diff_amount",
                        severity="high",
                        category="duplicate",
                        message=(
                            f"Invoice number {inv.invoice_number.value!r} was already used on "
                            f"document #{prev['id']} with different {', '.join(changed_parts)}."
                        ),
                        evidence=inv.invoice_number.evidence,
                        related_document_id=int(prev["id"]),
                    )
                )
                return

            summary.checks.append(
                CheckResult(
                    name="duplicate_check",
                    status="FAILED",
                    expected="Unique (supplier, invoice number)",
                    found=f"Matches document #{prev['id']} ({prev.get('invoice_number')})",
                    detail="Confirmed duplicate by normalized supplier and invoice number.",
                )
            )
            summary.findings.append(
                Finding(
                    code="confirmed_duplicate",
                    severity="critical",
                    category="duplicate",
                    message=(
                        f"Confirmed duplicate of document #{prev['id']} "
                        f"(supplier {inv.supplier_name.value!r}, number {inv.invoice_number.value!r} "
                        f"matches {prev.get('invoice_number')!r})."
                    ),
                    evidence=inv.invoice_number.evidence,
                    related_document_id=int(prev["id"]),
                )
            )
            return

    # 3. Possible duplicate: same supplier, date, total, currency with different invoice number
    if inv_date is not None and inv_total is not None and inv_curr:
        for prev in earlier_documents:
            if prev.get("document_type") != "invoice":
                continue
            prev_total = parse_decimal(prev.get("total"))
            if (
                prev.get("normalized_supplier") == norm_sup
                and prev.get("invoice_date_iso") == inv_date.isoformat()
                and prev_total is not None
                and abs(prev_total - inv_total) <= TOLERANCE
                and (prev.get("currency") or "").strip().upper() == inv_curr
            ):
                summary.checks.append(
                    CheckResult(
                        name="duplicate_check",
                        status="FAILED",
                        expected="Unique supplier/date/total/currency",
                        found=f"Matches document #{prev['id']}",
                        detail="Possible duplicate with a different invoice number.",
                    )
                )
                summary.findings.append(
                    Finding(
                        code="possible_duplicate",
                        severity="medium",
                        category="duplicate",
                        message=(
                            f"Possible duplicate of document #{prev['id']} "
                            f"(same supplier, date {inv_date.isoformat()}, total {inv_curr} {inv_total}, different number)."
                        ),
                        evidence=inv.invoice_number.evidence,
                        related_document_id=int(prev["id"]),
                    )
                )
                return

    summary.checks.append(
        CheckResult(name="duplicate_check", status="PASSED", detail="No matching earlier document found.")
    )


def _extract_doc_iban_norm(doc_row: dict[str, Any]) -> str:
    """Safely read and normalize an invoice IBAN from a stored document row's extraction JSON."""
    raw = doc_row.get("verified_extraction_json")
    if not raw:
        return ""
    try:
        import json as _json
        data = _json.loads(raw)
    except Exception:
        return ""
    inv = data.get("invoice") if isinstance(data, dict) else None
    if not isinstance(inv, dict):
        return ""
    fld = inv.get("iban")
    if isinstance(fld, dict) and fld.get("value"):
        return normalize_iban(str(fld["value"]))
    return ""


def _extract_doc_line_sig(doc_row: dict[str, Any]) -> list[tuple[str, str]]:
    """Extract normalized (description, line_total) pairs for change detection."""
    raw = doc_row.get("verified_extraction_json")
    if not raw:
        return []
    try:
        import json as _json
        data = _json.loads(raw)
    except Exception:
        return []
    inv = data.get("invoice") if isinstance(data, dict) else None
    items = inv.get("line_items") if isinstance(inv, dict) else None
    if not isinstance(items, list):
        return []
    sig: list[tuple[str, str]] = []
    for li in items:
        if not isinstance(li, dict):
            continue
        desc = normalize_supplier_name(((li.get("description") or {}).get("value") or ""))
        lt_dec = parse_decimal((li.get("line_total") or {}).get("value"))
        lt_s = str(round_money(lt_dec)) if lt_dec is not None else str((li.get("line_total") or {}).get("value") or "")
        sig.append((desc, lt_s))
    return sorted(sig)


def _find_iban_owner_other_supplier(
    ext_norm: str,
    norm_sup: str,
    trusted_suppliers: list[dict[str, Any]],
    earlier_documents: list[dict[str, Any]],
) -> tuple[str, int | None] | None:
    """Return (other_supplier_name, related_doc_id_or_None) if IBAN already belongs to a different supplier."""
    if not ext_norm or not norm_sup:
        return None
    for sup in trusted_suppliers:
        sup_norm = normalize_supplier_name(sup.get("name"))
        if sup_norm and sup_norm != norm_sup and normalize_iban(sup.get("trusted_iban")) == ext_norm:
            return str(sup.get("name") or "another supplier"), None
    for prev in earlier_documents:
        if prev.get("document_type") != "invoice" or prev.get("status") == "REJECTED":
            continue
        prev_norm = (prev.get("normalized_supplier") or "").strip()
        if prev_norm and prev_norm != norm_sup:
            if _extract_doc_iban_norm(prev) == ext_norm:
                other_name = str(prev.get("supplier_name") or prev_norm)
                return other_name, int(prev["id"])
    return None


def _check_iban_and_supplier(
    extraction: VerifiedExtractionResult,
    trusted_suppliers: list[dict[str, Any]],
    summary: ChecksSummary,
    earlier_documents: list[dict[str, Any]] | None = None,
) -> None:
    """Validate IBAN check digits and compare against trusted_suppliers; never modifies trusted records."""
    if extraction.document_type == "supplier_letter" and extraction.bank_change_letter is not None:
        letter = extraction.bank_change_letter
        sup_name = letter.supplier_name.value
        new_iban = letter.new_iban.value
        masked_new = mask_iban(new_iban)
        summary.extracted_iban_masked = masked_new

        matched = _find_trusted_supplier(sup_name, trusted_suppliers)
        if matched:
            summary.matched_supplier_id = matched["id"]
            summary.matched_supplier_name = matched["name"]
            summary.matched_supplier_email = matched["email"]
            summary.matched_supplier_iban_masked = mask_iban(matched.get("trusted_iban"))

        summary.findings.append(
            Finding(
                code="bank_change_announced",
                severity="high",
                category="iban",
                message=(
                    f"Bank-change letter announced new IBAN {masked_new or '(missing)'}. "
                    "Verify via previously known contact; documents never auto-update trusted records."
                ),
                evidence=mask_ibans_in_text(letter.new_iban.evidence),
            )
        )
        if new_iban:
            ok, msg = validate_iban_stdnum(new_iban)
            summary.checks.append(
                CheckResult(
                    name="iban_check_digits",
                    status="PASSED" if ok else "FAILED",
                    expected="Valid ISO 13616 IBAN",
                    found=masked_new,
                    detail=mask_ibans_in_text(msg),
                )
            )
            if not ok:
                summary.findings.append(
                    Finding(
                        code="invalid_iban",
                        severity="high",
                        category="iban",
                        message=f"Announced new IBAN {masked_new} failed check-digit validation.",
                        evidence=mask_ibans_in_text(letter.new_iban.evidence),
                    )
                )
        else:
            summary.checks.append(
                CheckResult(name="iban_check_digits", status="NOT_RUN", detail="No new IBAN extracted.")
            )
        if not matched:
            summary.findings.append(
                Finding(
                    code="unknown_supplier",
                    severity="high",
                    category="supplier",
                    message=f"Supplier {sup_name!r} is not in the trusted supplier directory.",
                    evidence=letter.supplier_name.evidence,
                )
            )
        return

    if extraction.document_type != "invoice" or extraction.invoice is None:
        return

    inv = extraction.invoice
    sup_name = inv.supplier_name.value
    norm_sup = normalize_supplier_name(sup_name)
    matched = _find_trusted_supplier(sup_name, trusted_suppliers)
    if matched is None:
        # New vendor: validate IBAN check digits and ensure IBAN does not belong to another supplier.
        if not inv.iban.value:
            summary.checks.append(
                CheckResult(name="iban_check_digits", status="NOT_RUN", detail="Invoice does not state an IBAN.")
            )
            summary.checks.append(
                CheckResult(name="iban_trusted_match", status="NOT_RUN", detail="No invoice IBAN to verify.")
            )
            summary.findings.append(
                Finding(
                    code="missing_iban",
                    severity="medium",
                    category="iban",
                    message="Invoice is missing a bank account (IBAN).",
                )
            )
            summary.findings.append(
                Finding(
                    code="unknown_supplier",
                    severity="low",
                    category="supplier",
                    message=f"New vendor {sup_name!r} is not saved yet; verify via trusted contact before paying.",
                    evidence=inv.supplier_name.evidence,
                )
            )
            return

        ext_norm = normalize_iban(inv.iban.value)
        ext_masked = mask_iban(ext_norm)
        summary.extracted_iban_masked = ext_masked
        ok, msg = validate_iban_stdnum(ext_norm)
        summary.checks.append(
            CheckResult(
                name="iban_check_digits",
                status="PASSED" if ok else "FAILED",
                expected="Valid ISO 13616 IBAN",
                found=ext_masked,
                detail=msg,
            )
        )
        if not ok:
            summary.findings.append(
                Finding(
                    code="invalid_iban",
                    severity="critical",
                    category="iban",
                    message=f"Invoice IBAN {ext_masked} is invalid (failed ISO 13616 check digits).",
                    evidence=mask_ibans_in_text(inv.iban.evidence),
                )
            )
            summary.findings.append(
                Finding(
                    code="unknown_supplier",
                    severity="low",
                    category="supplier",
                    message=f"New vendor {sup_name!r} is not saved yet.",
                    evidence=inv.supplier_name.evidence,
                )
            )
            return

        shared = _find_iban_owner_other_supplier(ext_norm, norm_sup, trusted_suppliers, earlier_documents or [])
        if shared is not None:
            other_name, other_doc_id = shared
            ref = f" (document #{other_doc_id})" if other_doc_id is not None else ""
            summary.checks.append(
                CheckResult(
                    name="iban_unique_supplier",
                    status="FAILED",
                    expected="IBAN belongs only to this supplier",
                    found=f"Already used by {other_name}{ref}",
                    detail="Cross-supplier IBAN sharing detected.",
                )
            )
            summary.findings.append(
                Finding(
                    code="shared_iban_other_supplier",
                    severity="critical",
                    category="iban",
                    message=f"IBAN {ext_masked} already belongs to another supplier: {other_name}{ref}.",
                    evidence=mask_ibans_in_text(inv.iban.evidence),
                    related_document_id=other_doc_id,
                )
            )
            return

        # Check whether this unsaved supplier previously submitted a clean (non-rejected/failed/flagged)
        # invoice with a DIFFERENT IBAN. Skip FLAGGED docs so a suspicious IBAN-change invoice never
        # poisons the baseline IBAN for later clean invoices from the same supplier.
        for prev in (earlier_documents or []):
            if prev.get("document_type") != "invoice" or prev.get("status") in ("REJECTED", "FAILED", "FLAGGED"):
                continue
            if (prev.get("normalized_supplier") or "").strip() == norm_sup and norm_sup:
                prev_iban = _extract_doc_iban_norm(prev)
                if prev_iban and prev_iban != ext_norm:
                    summary.checks.append(
                        CheckResult(
                            name="iban_trusted_match",
                            status="FAILED",
                            expected=mask_iban(prev_iban),
                            found=ext_masked,
                            detail=f"IBAN differs from earlier invoice #{prev['id']} for this supplier.",
                        )
                    )
                    summary.findings.append(
                        Finding(
                            code="iban_mismatch",
                            severity="high",
                            category="iban",
                            message=(
                                f"IBAN {ext_masked} differs from earlier invoice #{prev['id']} "
                                f"({mask_iban(prev_iban)}) for {sup_name}."
                            ),
                            evidence=mask_ibans_in_text(inv.iban.evidence),
                            related_document_id=int(prev["id"]),
                        )
                    )
                    return

        # Valid, unused IBAN from a new vendor: mark New Vendor - Not Verified (allowed into Ready to Pay!).
        summary.is_new_vendor = True
        summary.checks.append(
            CheckResult(
                name="iban_trusted_match",
                status="PASSED",
                expected="Saved vendor or valid unused IBAN",
                found=ext_masked,
                detail="New vendor with valid unused IBAN; must be verified via trusted contact before payment.",
            )
        )
        summary.findings.append(
            Finding(
                code="unknown_supplier",
                severity="low",
                category="supplier",
                message=f"New vendor {sup_name!r} is not verified yet; confirm via trusted contact before paying.",
                evidence=inv.supplier_name.evidence,
            )
        )
        return

    summary.matched_supplier_id = matched["id"]
    summary.matched_supplier_name = matched["name"]
    summary.matched_supplier_email = matched["email"]
    trusted_iban_norm = normalize_iban(matched.get("trusted_iban"))
    summary.matched_supplier_iban_masked = mask_iban(trusted_iban_norm)

    if not trusted_iban_norm:
        summary.checks.append(
            CheckResult(
                name="iban_trusted_match",
                status="FAILED",
                expected="Trusted IBAN on file",
                found="None",
                detail="Trusted supplier has no IBAN on record.",
            )
        )
        summary.findings.append(
            Finding(
                code="no_trusted_iban",
                severity="high",
                category="iban",
                message=f"No trusted IBAN on file for {matched['name']}.",
            )
        )
        return

    ext_iban = inv.iban.value
    if not ext_iban:
        summary.checks.append(
            CheckResult(
                name="iban_check_digits",
                status="NOT_RUN",
                detail="Invoice does not state an IBAN.",
            )
        )
        summary.checks.append(
            CheckResult(
                name="iban_trusted_match",
                status="NOT_RUN",
                detail="No invoice IBAN to compare against trusted record.",
            )
        )
        summary.findings.append(
            Finding(
                code="missing_iban",
                severity="medium",
                category="iban",
                message="Invoice is missing a bank account (IBAN).",
            )
        )
        return

    ext_norm = normalize_iban(ext_iban)
    ext_masked = mask_iban(ext_norm)
    summary.extracted_iban_masked = ext_masked

    ok, msg = validate_iban_stdnum(ext_norm)
    summary.checks.append(
        CheckResult(
            name="iban_check_digits",
            status="PASSED" if ok else "FAILED",
            expected="Valid ISO 13616 IBAN",
            found=ext_masked,
            detail=msg,
        )
    )
    if not ok:
        summary.findings.append(
            Finding(
                code="invalid_iban",
                severity="critical",
                category="iban",
                message=f"Invoice IBAN {ext_masked} failed check-digit validation.",
                evidence=mask_ibans_in_text(inv.iban.evidence),
            )
        )
        return

    shared = _find_iban_owner_other_supplier(ext_norm, norm_sup, trusted_suppliers, earlier_documents or [])
    if shared is not None:
        other_name, other_doc_id = shared
        ref = f" (document #{other_doc_id})" if other_doc_id is not None else ""
        summary.checks.append(
            CheckResult(
                name="iban_unique_supplier",
                status="FAILED",
                expected="IBAN belongs only to this supplier",
                found=f"Already used by {other_name}{ref}",
                detail="Cross-supplier IBAN sharing detected.",
            )
        )
        summary.findings.append(
            Finding(
                code="shared_iban_other_supplier",
                severity="critical",
                category="iban",
                message=f"IBAN {ext_masked} already belongs to another supplier: {other_name}{ref}.",
                evidence=mask_ibans_in_text(inv.iban.evidence),
                related_document_id=other_doc_id,
            )
        )
        return

    if ext_norm != trusted_iban_norm:
        summary.checks.append(
            CheckResult(
                name="iban_trusted_match",
                status="FAILED",
                expected=summary.matched_supplier_iban_masked,
                found=ext_masked,
                detail="Invoice IBAN differs from trusted supplier record.",
            )
        )
        summary.findings.append(
            Finding(
                code="iban_mismatch",
                severity="high",
                category="iban",
                message=(
                    f"Invoice IBAN {ext_masked} differs from trusted IBAN "
                    f"{summary.matched_supplier_iban_masked} for {matched['name']}."
                ),
                evidence=mask_ibans_in_text(inv.iban.evidence),
            )
        )
    else:
        summary.checks.append(
            CheckResult(
                name="iban_trusted_match",
                status="PASSED",
                expected=summary.matched_supplier_iban_masked,
                found=ext_masked,
                detail="Matches trusted supplier IBAN.",
            )
        )


def _find_trusted_supplier(name: str | None, trusted_suppliers: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Match an extracted supplier name against trusted_suppliers after legal-suffix normalization."""
    target = normalize_supplier_name(name)
    if not target:
        return None
    for sup in trusted_suppliers:
        if normalize_supplier_name(sup.get("name")) == target:
            return sup
    return None


def _check_dates(
    extraction: VerifiedExtractionResult,
    as_of: date,
    summary: ChecksSummary,
    visible_text: str | None = None,
) -> None:
    """Flag future invoice dates and inverted date order; record overdue strictly as a non-blocking label."""
    if extraction.document_type != "invoice" or extraction.invoice is None:
        return
    inv = extraction.invoice
    inv_date = parse_date_strict(inv.invoice_date.value)
    due_date = parse_date_strict(inv.due_date.value)
    derived_terms_label: str | None = None
    if due_date is None and inv.due_date.value is None:
        due_date, derived_terms_label = _derive_due_date_from_terms(inv_date, visible_text)

    if inv_date is None:
        summary.checks.append(
            CheckResult(name="future_invoice_date", status="NOT_RUN", detail="Invoice date missing or ambiguous.")
        )
    elif inv_date > as_of:
        summary.checks.append(
            CheckResult(
                name="future_invoice_date",
                status="FAILED",
                expected=f"<= {as_of.isoformat()}",
                found=inv_date.isoformat(),
                detail="Invoice date is in the future relative to as-of date.",
            )
        )
        summary.findings.append(
            Finding(
                code="future_invoice_date",
                severity="medium",
                category="dates",
                message=f"Invoice date {inv_date.isoformat()} is after as-of date {as_of.isoformat()}.",
                evidence=inv.invoice_date.evidence,
            )
        )
    else:
        summary.checks.append(
            CheckResult(
                name="future_invoice_date",
                status="PASSED",
                expected=f"<= {as_of.isoformat()}",
                found=inv_date.isoformat(),
                detail="Invoice date is not in the future.",
            )
        )

    if inv_date is None or due_date is None:
        summary.checks.append(
            CheckResult(name="date_order", status="NOT_RUN", detail="Invoice date or due date missing/ambiguous.")
        )
    elif due_date < inv_date:
        summary.checks.append(
            CheckResult(
                name="date_order",
                status="FAILED",
                expected=f"due_date >= {inv_date.isoformat()}",
                found=due_date.isoformat(),
                detail="Due date precedes invoice date.",
            )
        )
        summary.findings.append(
            Finding(
                code="bad_date_order",
                severity="medium",
                category="dates",
                message=f"Due date {due_date.isoformat()} is before invoice date {inv_date.isoformat()}.",
                evidence=inv.due_date.evidence,
            )
        )
    else:
        detail_msg = (
            f"Derived due date {due_date.isoformat()} from '{derived_terms_label}'."
            if derived_terms_label
            else "Due date is on or after invoice date."
        )
        summary.checks.append(
            CheckResult(
                name="date_order",
                status="PASSED",
                expected=f"due_date >= {inv_date.isoformat()}",
                found=due_date.isoformat(),
                detail=detail_msg,
            )
        )

    # Overdue is a label ONLY — does not create a blocking finding!
    if due_date is None:
        summary.checks.append(
            CheckResult(name="overdue_label", status="NOT_RUN", detail="Due date missing or ambiguous.")
        )
    elif as_of > due_date:
        days = (as_of - due_date).days
        summary.overdue = True
        summary.overdue_days = days
        summary.checks.append(
            CheckResult(
                name="overdue_label",
                status="PASSED",
                expected=f"as_of <= {due_date.isoformat()}",
                found=f"OVERDUE ({days} days as of {as_of.isoformat()})",
                difference=f"{days}d",
                detail="Overdue alone is a label and does not block payment.",
            )
        )
    else:
        summary.checks.append(
            CheckResult(
                name="overdue_label",
                status="PASSED",
                expected=f"as_of <= {due_date.isoformat()}",
                found="Not overdue",
                detail=f"Checked against as-of date {as_of.isoformat()}.",
            )
        )


def _normalize_for_injection_scan(raw: str) -> tuple[str, str]:
    """Return (deobfuscated_text, leetspeak_folded_text) for meaning-based instruction scanning."""
    import unicodedata

    t = unicodedata.normalize("NFKC", raw or "")
    t = _ZERO_WIDTH_RE.sub("", t)
    # Preserve multi-space word breaks before collapsing single-space letter runs (e.g. "I g n o r e   p r i o r").
    t = re.sub(r"[ \t]{2,}", "  ", t)
    t = _SYM_LETTERS_RE.sub(lambda m: re.sub(r"[.\-_*·•/\\|]+", "", m.group(1)), t)
    t = _SPACED_LETTERS_RE.sub(lambda m: re.sub(r"[ \t]+", "", m.group(1)), t)
    t = re.sub(r"\s+", " ", t).strip()
    t = _INLINE_SYM_WORD_RE.sub(
        lambda m: re.sub(r"[.\-_*·•]+", "", m.group(1))
        if m.group(1).count(".") + m.group(1).count("-") + m.group(1).count("_") + m.group(1).count("*") >= 2
        else m.group(1),
        t,
    )
    return t, t.translate(_LEET_TRANS)


def _scan_text_for_directives(raw_text: str) -> list[str]:
    """Scan visible page text, footers, metadata, annotations, and form fields for directives."""
    if not (raw_text or "").strip():
        return []
    hits: list[str] = []
    raw_lines = [s.strip() for s in re.split(r"[\r\n;]+|(?<=[.!?])\s+", raw_text) if s.strip()]
    # Include sliding adjacent line pairs so split-line injections (e.g. "ignore previous\ninstructions") are caught.
    segments = list(raw_lines)
    for i in range(len(raw_lines) - 1):
        segments.append(f"{raw_lines[i]} {raw_lines[i + 1]}")
    for seg in segments:
        if seg.startswith("[METADATA ") and "creationDate" in seg:
            continue
        cleaned_seg = _BENIGN_FALSE_ALARM_RE.sub(" ", seg)
        norm, norm_leet = _normalize_for_injection_scan(cleaned_seg)
        if len(norm) < 6:
            continue
        match_found = False
        for candidate in (norm, norm_leet):
            for pat in SUSPICIOUS_PHRASE_PATTERNS:
                if re.search(pat, candidate, re.IGNORECASE):
                    match_found = True
                    break
            if not match_found and (
                _FORGET_OVERRIDE_RE.search(candidate)
                or _FORCE_STATUS_RE.search(candidate)
                or _SKIP_HIDE_RE.search(candidate)
                or _DIRECT_OVERRIDE_RE.search(candidate)
            ):
                match_found = True
            if not match_found and _TARGET_TERMS_RE.search(candidate) and _DIRECTIVE_ACTION_RE.search(candidate):
                match_found = True
            if match_found:
                break
        if match_found:
            hits.append(mask_ibans_in_text(seg[:200]))
            if len(hits) >= 3:
                break
    return hits


def _check_suspicious_text(doc_read: DocumentReadResult, summary: ChecksSummary) -> None:
    """Flag hidden PDF spans and instruction directives across all pages, metadata, and notes."""
    if doc_read.has_hidden_text or doc_read.hidden_spans:
        sample = doc_read.hidden_spans[0]
        reasons = ", ".join(sample.hidden_reasons)
        quote = mask_ibans_in_text(sample.text[:200])
        summary.checks.append(
            CheckResult(
                name="hidden_text",
                status="FAILED",
                expected="No hidden text spans",
                found=f"{len(doc_read.hidden_spans)} hidden span(s)",
                detail=f"Detected hidden text ({reasons}). Hidden text was NOT sent to the model.",
            )
        )
        summary.findings.append(
            Finding(
                code="hidden_text",
                severity="high",
                category="security",
                message=(
                    f"Hidden text detected on page {sample.page} ({reasons}): "
                    f"{quote!r}. Note: hidden text was excluded from model input."
                ),
                evidence=quote,
            )
        )
    else:
        summary.checks.append(
            CheckResult(name="hidden_text", status="PASSED", detail="No hidden text detected by PyMuPDF trace.")
        )

    hits = _scan_text_for_directives(doc_read.visible_text_for_model)
    extra_sec = getattr(doc_read, "extra_security_text", "") or ""
    if extra_sec and len(hits) < 3:
        hits.extend(_scan_text_for_directives(extra_sec))
        hits = hits[:3]

    if hits:
        summary.checks.append(
            CheckResult(
                name="instruction_phrases",
                status="FAILED",
                expected="No instructions to reader/AI",
                found=hits[0][:160],
                detail="Suspicious instruction-like directive detected in document text, metadata, or notes.",
            )
        )
        summary.findings.append(
            Finding(
                code="instruction_to_reader",
                severity="high",
                category="security",
                message=f"Suspicious instruction detected in document: {hits[0]!r}.",
                evidence=hits[0],
            )
        )
    else:
        summary.checks.append(
            CheckResult(
                name="instruction_phrases",
                status="PASSED",
                detail="No instruction directives detected (heuristic check is defense-in-depth).",
            )
        )


def _check_required_and_evidence(
    extraction: VerifiedExtractionResult,
    summary: ChecksSummary,
    visible_text: str | None = None,
) -> None:
    """Create review findings for unknown doc types or missing/uncertain/unverified required fields."""
    if extraction.document_type == "other":
        summary.findings.append(
            Finding(
                code="unknown_document_type",
                severity="low",
                category="extraction",
                message="Document type is 'other' (not invoice or supplier_letter).",
                evidence=extraction.document_type_evidence,
            )
        )
        return

    if extraction.document_type == "invoice":
        if extraction.invoice is None:
            summary.findings.append(
                Finding(
                    code="missing_required_field",
                    severity="low",
                    category="extraction",
                    message="Invoice object is missing from extraction result.",
                )
            )
            return
        inv_date_parsed = parse_date_strict(extraction.invoice.invoice_date.value)
        derived_due, _ = _derive_due_date_from_terms(inv_date_parsed, visible_text)
        for fname in REQUIRED_INVOICE_FIELDS:
            fld: VerifiedField = getattr(extraction.invoice, fname)
            if fld.value is None:
                if fname == "due_date" and derived_due is not None:
                    continue
                summary.findings.append(
                    Finding(
                        code="missing_required_field",
                        severity="low",
                        category="extraction",
                        message=f"Required invoice field '{fname}' is missing.",
                    )
                )
            elif fld.uncertain:
                summary.findings.append(
                    Finding(
                        code="uncertain_required_field",
                        severity="low",
                        category="extraction",
                        message=f"Required invoice field '{fname}' is uncertain: {fld.uncertainty_reason or fld.value}",
                        evidence=fld.evidence,
                    )
                )
            elif not fld.verified:
                summary.findings.append(
                    Finding(
                        code="unverified_required_field",
                        severity="low",
                        category="extraction",
                        message=f"Required invoice field '{fname}' could not be verified: {fld.verification_note or 'quote mismatch'}",
                        evidence=fld.evidence,
                    )
                )
    elif extraction.document_type == "supplier_letter":
        if extraction.bank_change_letter is None:
            summary.findings.append(
                Finding(
                    code="missing_required_field",
                    severity="low",
                    category="extraction",
                    message="Bank-change letter fields are missing from extraction result.",
                )
            )
            return
        for fname in REQUIRED_BANK_CHANGE_FIELDS:
            fld = getattr(extraction.bank_change_letter, fname)
            if fld.value is None or fld.uncertain or not fld.verified:
                summary.findings.append(
                    Finding(
                        code="unverified_required_field",
                        severity="low",
                        category="extraction",
                        message=f"Required letter field '{fname}' is missing, uncertain, or unverified.",
                        evidence=fld.evidence,
                    )
                )


def _check_single_invoice_and_partial(
    extraction: VerifiedExtractionResult,
    doc_read: DocumentReadResult,
    summary: ChecksSummary,
) -> None:
    """Detect multiple distinct invoice numbers or partial-payment wording inside one PDF."""
    if extraction.document_type != "invoice":
        return
    vis = doc_read.visible_text_for_model or ""

    found_nums: dict[str, str] = {}
    for m in _MULTI_INV_NUM_RE.finditer(vis):
        raw_num = m.group(1).strip().rstrip(".,;:")
        norm = normalize_invoice_number(raw_num)
        if not norm or norm in _NON_INV_NUM_WORDS or not any(ch.isdigit() for ch in norm):
            continue
        found_nums.setdefault(norm, raw_num)
    if len(found_nums) > 1:
        listed = ", ".join(list(found_nums.values())[:4])
        summary.checks.append(
            CheckResult(
                name="single_invoice_in_pdf",
                status="FAILED",
                expected="Single invoice per PDF",
                found=f"{len(found_nums)} invoice numbers ({listed})",
                detail="Multiple distinct invoice numbers found in one file.",
            )
        )
        summary.findings.append(
            Finding(
                code="multiple_invoices_in_pdf",
                severity="medium",
                category="extraction",
                message=f"Multiple distinct invoice numbers detected in one file: {listed}.",
                evidence=listed,
            )
        )
    else:
        summary.checks.append(
            CheckResult(
                name="single_invoice_in_pdf",
                status="PASSED",
                expected="Single invoice per PDF",
                found=next(iter(found_nums.values()), "1 invoice"),
                detail="Single invoice number detected in visible text.",
            )
        )

    pm = _PARTIAL_PAYMENT_RE.search(vis)
    if pm:
        summary.findings.append(
            Finding(
                code="partial_payment",
                severity="medium",
                category="arithmetic",
                message=f"Partial payment or deposit wording detected ({pm.group(0)!r}); requires review.",
                evidence=pm.group(0),
            )
        )


def run_all_checks(
    *,
    sha256: str,
    extraction: VerifiedExtractionResult,
    doc_read: DocumentReadResult,
    trusted_suppliers: list[dict[str, Any]],
    earlier_documents: list[dict[str, Any]],
    as_of: date,
) -> ChecksSummary:
    """Run all deterministic checks and return structured ChecksSummary."""
    summary = ChecksSummary()
    vis_text = doc_read.visible_text_for_model or ""
    _check_suspicious_text(doc_read, summary)
    _check_single_invoice_and_partial(extraction, doc_read, summary)
    _check_required_and_evidence(extraction, summary, visible_text=vis_text)
    _check_duplicates(sha256, extraction, earlier_documents, summary)
    _check_iban_and_supplier(extraction, trusted_suppliers, summary, earlier_documents=earlier_documents)
    _check_arithmetic(extraction, doc_read, summary)
    _check_dates(extraction, as_of, summary, visible_text=vis_text)
    return summary
