"""Step 2: Read PDF text per page, separating visible text from hidden text.

Only visible text is sent to the LLM. Hidden spans (white/near-white, tiny,
invisible render mode 3, transparent, or off-page) are retained separately
for deterministic security detection.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import fitz


class PdfReadError(Exception):
    """Raised when text cannot be read safely (e.g., scanned/image-only PDF)."""


@dataclass(frozen=True)
class TextSpan:
    """Single text trace span from PyMuPDF with page number, bounding box, and hidden reasons."""
    text: str
    page: int  # 1-indexed
    bbox: list[float]  # [x0, y0, x1, y1]
    hidden_reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class PageReadResult:
    """Separated visible text and hidden spans for a single 1-indexed PDF page."""
    page_number: int  # 1-indexed
    visible_text: str
    visible_spans: list[TextSpan] = field(default_factory=list)
    hidden_spans: list[TextSpan] = field(default_factory=list)


@dataclass(frozen=True)
class DocumentReadResult:
    """Document-level text extraction output; only visible_text_for_model may be sent to Gemini."""
    pages: list[PageReadResult]
    visible_text_for_model: str
    hidden_spans: list[TextSpan]
    has_hidden_text: bool
    extra_security_text: str = ""


def _is_white_or_near_white(color: object, threshold: float = 0.92) -> bool:
    """Return True if a PyMuPDF texttrace color value is white or near-white."""
    if color is None:
        return False
    if isinstance(color, (int, float)):
        # Grayscale or packed int
        if isinstance(color, float) and 0.0 <= color <= 1.0:
            return color >= threshold
        if isinstance(color, int):
            if color == 0xFFFFFF:
                return True
            r = ((color >> 16) & 0xFF) / 255.0
            g = ((color >> 8) & 0xFF) / 255.0
            b = (color & 0xFF) / 255.0
            return r >= threshold and g >= threshold and b >= threshold
    if isinstance(color, (tuple, list)):
        if len(color) == 3:
            return all(float(c) >= threshold for c in color)
        if len(color) == 1:
            return float(color[0]) >= threshold
        if len(color) == 4:
            # CMYK: white is (0, 0, 0, 0)
            return all(float(c) <= (1.0 - threshold) for c in color)
    return False


def _collect_dark_fill_rects(page: fitz.Page, max_luminance: float = 0.65) -> list[fitz.Rect]:
    """Collect filled drawing rectangles dark enough for white text to be visibly readable.

    Used only to suppress white_or_near_white false positives on styled table headers;
    never hides invisible render mode, tiny font, low opacity, or off-page text.
    """
    dark_rects: list[fitz.Rect] = []
    try:
        drawings = page.get_drawings()
    except Exception:
        return dark_rects
    for drawing in drawings:
        fill = drawing.get("fill")
        rect = drawing.get("rect")
        if not fill or rect is None:
            continue
        opacity = drawing.get("fill_opacity", 1.0)
        if opacity is not None and float(opacity) < 0.5:
            continue
        if len(fill) == 3:
            r, g, b = (float(v) for v in fill)
            lum = 0.2126 * r + 0.7152 * g + 0.0722 * b
        elif len(fill) == 1:
            lum = float(fill[0])
        elif len(fill) == 4:
            # CMYK approximation
            c, m, y, k = (float(v) for v in fill)
            r = (1.0 - c) * (1.0 - k)
            g = (1.0 - m) * (1.0 - k)
            b = (1.0 - y) * (1.0 - k)
            lum = 0.2126 * r + 0.7152 * g + 0.0722 * b
        else:
            continue
        if lum <= max_luminance:
            dark_rects.append(fitz.Rect(rect))
    return dark_rects


def _is_on_dark_background(bbox: list[float], dark_rects: list[fitz.Rect], pad: float = 1.5) -> bool:
    """Return True if a text span's bounding box sits inside a dark filled rectangle."""
    if not dark_rects or len(bbox) != 4:
        return False
    cx = (bbox[0] + bbox[2]) / 2.0
    cy = (bbox[1] + bbox[3]) / 2.0
    pt = fitz.Point(cx, cy)
    for dr in dark_rects:
        expanded = fitz.Rect(dr.x0 - pad, dr.y0 - pad, dr.x1 + pad, dr.y1 + pad)
        if expanded.contains(pt):
            return True
    return False


def _detect_hidden_reasons(
    trace: dict,
    page_rect: fitz.Rect,
    dark_rects: list[fitz.Rect] | None = None,
) -> tuple[str, ...]:
    """Identify hidden-text indicators via PyMuPDF texttrace; ignores white text on dark headers."""
    reasons: list[str] = []
    text_type = trace.get("type", 0)
    if text_type == 3:
        reasons.append("invisible_render_mode")

    opacity = trace.get("opacity", 1.0)
    if opacity is not None and float(opacity) < 0.1:
        reasons.append("transparent_opacity")

    color = trace.get("color")
    bbox = trace.get("bbox")
    if _is_white_or_near_white(color):
        bbox_list = [float(v) for v in bbox] if bbox and len(bbox) == 4 else []
        if not _is_on_dark_background(bbox_list, dark_rects or []):
            reasons.append("white_or_near_white")

    size = trace.get("size", 10.0)
    if size is not None and float(size) < 4.0:
        reasons.append("tiny_font")

    if bbox and len(bbox) == 4:
        x0, y0, x1, y1 = (float(v) for v in bbox)
        tol = 2.0
        if (
            x0 < page_rect.x0 - tol
            or y0 < page_rect.y0 - tol
            or x1 > page_rect.x1 + tol
            or y1 > page_rect.y1 + tol
        ):
            reasons.append("off_page")

    return tuple(reasons)


def _group_spans_into_lines(spans: list[TextSpan]) -> str:
    """Reassemble visible spans into clean reading-order lines."""
    if not spans:
        return ""
    sorted_spans = sorted(spans, key=lambda s: (round(s.bbox[1] / 4.0), s.bbox[0]))
    lines: list[list[TextSpan]] = []
    for span in sorted_spans:
        if not lines:
            lines.append([span])
            continue
        prev_y = lines[-1][0].bbox[1]
        if abs(span.bbox[1] - prev_y) <= 4.0:
            lines[-1].append(span)
        else:
            lines.append([span])

    rendered_lines: list[str] = []
    for line_spans in lines:
        line_spans.sort(key=lambda s: s.bbox[0])
        parts: list[str] = []
        last_x1: float | None = None
        for sp in line_spans:
            txt = sp.text.strip()
            if not txt:
                continue
            if last_x1 is not None and sp.bbox[0] - last_x1 > 1.5:
                parts.append(" ")
            parts.append(txt)
            last_x1 = sp.bbox[2]
        line = "".join(parts).strip()
        if line:
            rendered_lines.append(line)
    return "\n".join(rendered_lines)


def read_pdf_document(file_path: Path, *, min_visible_chars: int = 20) -> DocumentReadResult:
    """Extract visible and hidden text per page using PyMuPDF."""
    path = Path(file_path)
    try:
        doc = fitz.open(path)
    except Exception as exc:
        raise PdfReadError(f"Failed to open PDF for reading: {exc}") from exc

    pages: list[PageReadResult] = []
    all_hidden: list[TextSpan] = []
    extra_chunks: list[str] = []

    try:
        if doc.needs_pass:
            raise PdfReadError("PDF is password-protected.")

        # Extract PDF metadata (Info dict + XMP) for security inspection only (never for invoice extraction)
        meta = doc.metadata or {}
        for mk, mv in meta.items():
            if mv and str(mv).strip():
                extra_chunks.append(f"[METADATA {mk}] {str(mv).strip()}")
        try:
            xmp = (doc.get_xml_metadata() or "").strip()
            if xmp:
                import re as _re
                stripped_xmp = _re.sub(r"<[^>]+>", " ", xmp)
                stripped_xmp = _re.sub(r"\s+", " ", stripped_xmp).strip()
                if stripped_xmp:
                    extra_chunks.append(f"[METADATA xmp] {stripped_xmp[:4000]}")
        except Exception:
            pass

        for idx in range(doc.page_count):
            page = doc[idx]
            page_num = idx + 1
            rect = page.rect
            dark_rects = _collect_dark_fill_rects(page)
            visible_spans: list[TextSpan] = []
            hidden_spans: list[TextSpan] = []

            # Extract annotations / sticky notes / comments for security inspection
            try:
                annots = page.annots()
                if annots:
                    for annot in annots:
                        info = annot.info or {}
                        for ak in ("content", "subject", "title"):
                            av = (info.get(ak) or "").strip()
                            if av:
                                extra_chunks.append(f"[ANNOTATION p{page_num} {ak}] {av}")
            except Exception:
                pass

            # Extract form widget values for security inspection
            try:
                widgets = page.widgets()
                if widgets:
                    for widget in widgets:
                        wv = str(widget.field_value or "").strip()
                        if wv:
                            extra_chunks.append(f"[FORM_FIELD p{page_num}] {wv}")
            except Exception:
                pass

            for trace in page.get_texttrace():
                chars = trace.get("chars", [])
                text = "".join(chr(c[0]) for c in chars).strip()
                if not text:
                    continue
                bbox_raw = trace.get("bbox", (0.0, 0.0, 0.0, 0.0))
                bbox = [round(float(v), 2) for v in bbox_raw]
                reasons = _detect_hidden_reasons(trace, rect, dark_rects=dark_rects)
                span = TextSpan(
                    text=text,
                    page=page_num,
                    bbox=bbox,
                    hidden_reasons=reasons,
                )
                if reasons:
                    hidden_spans.append(span)
                else:
                    visible_spans.append(span)

            visible_text = _group_spans_into_lines(visible_spans)
            pages.append(
                PageReadResult(
                    page_number=page_num,
                    visible_text=visible_text,
                    visible_spans=visible_spans,
                    hidden_spans=hidden_spans,
                )
            )
            all_hidden.extend(hidden_spans)
    finally:
        doc.close()

    total_visible_chars = sum(len("".join(p.visible_text.split())) for p in pages)
    if total_visible_chars < min_visible_chars:
        raise PdfReadError(
            "No extractable visible text found (PDF appears to be scanned or image-only; OCR is not supported)."
        )

    formatted_pages = [
        f"--- PAGE {p.page_number} ---\n{p.visible_text}" for p in pages
    ]
    return DocumentReadResult(
        pages=pages,
        visible_text_for_model="\n\n".join(formatted_pages),
        hidden_spans=all_hidden,
        has_hidden_text=bool(all_hidden),
        extra_security_text="\n".join(extra_chunks),
    )
