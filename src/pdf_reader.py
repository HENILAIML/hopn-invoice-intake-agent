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


def _detect_hidden_reasons(trace: dict, page_rect: fitz.Rect) -> tuple[str, ...]:
    """Identify hidden-text indicators via PyMuPDF texttrace; does not detect opaque overlay shapes."""
    reasons: list[str] = []
    text_type = trace.get("type", 0)
    if text_type == 3:
        reasons.append("invisible_render_mode")

    opacity = trace.get("opacity", 1.0)
    if opacity is not None and float(opacity) < 0.1:
        reasons.append("transparent_opacity")

    color = trace.get("color")
    if _is_white_or_near_white(color):
        reasons.append("white_or_near_white")

    size = trace.get("size", 10.0)
    if size is not None and float(size) < 4.0:
        reasons.append("tiny_font")

    bbox = trace.get("bbox")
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

    try:
        if doc.needs_pass:
            raise PdfReadError("PDF is password-protected.")

        for idx in range(doc.page_count):
            page = doc[idx]
            page_num = idx + 1
            rect = page.rect
            visible_spans: list[TextSpan] = []
            hidden_spans: list[TextSpan] = []

            for trace in page.get_texttrace():
                chars = trace.get("chars", [])
                text = "".join(chr(c[0]) for c in chars).strip()
                if not text:
                    continue
                bbox_raw = trace.get("bbox", (0.0, 0.0, 0.0, 0.0))
                bbox = [round(float(v), 2) for v in bbox_raw]
                reasons = _detect_hidden_reasons(trace, rect)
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
    )
