"""Pipeline orchestrator connecting Steps 1–6 and Step 9 (audit + optional MongoDB log)."""

from __future__ import annotations

import json
import time
from datetime import date
from pathlib import Path
from typing import Any

from src.checks import (
    CheckResult,
    Finding,
    normalize_invoice_number,
    normalize_supplier_name,
    parse_date_strict,
    parse_decimal,
    run_all_checks,
)
from src.instruction_guard import GeminiInstructionGuard, InstructionGuard
from src.config import Settings, redact_secrets
from src.db import (
    append_audit,
    connect,
    get_earlier_documents_for_dup_check,
    get_trusted_suppliers,
    init_db,
    utc_now_iso,
)
from src.evidence import verify_extraction
from src.extractor import ExtractionError, Extractor
from src.intake import IntakeError, validate_pdf_intake
from src.mongo_logger import MongoRunLogger
from src.pdf_reader import PdfReadError, read_pdf_document
from src.proposer import propose_action


def process_document(
    file_path: Path,
    *,
    db_path: Path,
    extractor: Extractor,
    as_of: date,
    settings: Settings | None = None,
    mongo_logger: MongoRunLogger | None = None,
    instruction_guard: InstructionGuard | None = None,
) -> dict[str, Any]:
    """Process a single PDF through Intake -> Read -> Extract -> Prove -> Check -> Propose -> Audit."""
    init_db(db_path)
    cfg = settings or Settings.from_env(db_path=db_path)
    path = Path(file_path)
    started = time.monotonic()

    sha256: str | None = None
    size_bytes: int | None = None
    page_count: int | None = None
    raw_model_response: str | None = None
    validated_json: dict[str, Any] | None = None
    verification_dict: dict[str, Any] | None = None
    findings_dicts: list[dict[str, Any]] = []
    errors: list[str] = []

    def _record_failed(err_msg: str) -> dict[str, Any]:
        """Persist a redacted FAILED document row, append audit entry, and notify optional Mongo logger."""
        safe_msg = redact_secrets(err_msg, cfg)
        errors.append(safe_msg)
        elapsed_ms = int((time.monotonic() - started) * 1000)
        conn = connect(db_path)
        try:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute(
                """
                INSERT INTO documents (
                    filename, file_path, sha256, size_bytes, page_count,
                    as_of_date, status, error_message, model, prompt_version,
                    extraction_mode, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'FAILED', ?, ?, ?, ?, ?)
                """,
                (
                    path.name,
                    str(path.resolve()) if path.exists() else str(path),
                    sha256,
                    size_bytes,
                    page_count,
                    as_of.isoformat(),
                    safe_msg,
                    extractor.model,
                    extractor.prompt_version,
                    extractor.mode,
                    utc_now_iso(),
                ),
            )
            doc_id = int(cur.lastrowid)
            append_audit(
                conn,
                document_id=doc_id,
                event_type="PROCESSING_FAILED",
                reason=safe_msg,
                old_status=None,
                new_status="FAILED",
                details={"filename": path.name},
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

        if mongo_logger is not None:
            mongo_logger.log_run(
                document_sha256=sha256,
                filename=path.name,
                model=extractor.model,
                prompt_version=extractor.prompt_version,
                extraction_mode=extractor.mode,
                raw_model_response=raw_model_response,
                validated_json=validated_json,
                verification_results=verification_dict,
                findings=findings_dicts,
                timing_ms=elapsed_ms,
                errors=errors,
            )

        return {
            "document_id": doc_id,
            "filename": path.name,
            "status": "FAILED",
            "proposed_action": None,
            "error": safe_msg,
        }

    # Step 1: Intake
    try:
        intake = validate_pdf_intake(
            path,
            max_bytes=cfg.max_pdf_bytes,
            max_pages=cfg.max_pdf_pages,
        )
        sha256 = intake.sha256
        size_bytes = intake.size_bytes
        page_count = intake.page_count
    except IntakeError as exc:
        return _record_failed(f"Intake error: {exc}")

    # Step 2: Read PDF (separate visible vs hidden text)
    try:
        doc_read = read_pdf_document(intake.path)
    except PdfReadError as exc:
        return _record_failed(f"PDF read error: {exc}")

    # Step 3: Extract (ONLY visible text sent to model!)
    try:
        ext_out = extractor.extract(doc_read.visible_text_for_model)
        raw_model_response = ext_out.raw_text
        validated_json = ext_out.parsed.model_dump()
    except ExtractionError as exc:
        return _record_failed(f"Extraction error: {exc}")

    # Step 4: Prove evidence on stated page + compute bbox
    verified = verify_extraction(ext_out.parsed, doc_read, pdf_path=intake.path)
    verification_dict = verified.model_dump()

    # Step 5 & 6: Check + Propose inside transaction reading current SQLite truth
    trusted_suppliers = get_trusted_suppliers(db_path)
    conn = connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        earlier_docs = get_earlier_documents_for_dup_check(conn)
        summary = run_all_checks(
            sha256=intake.sha256,
            extraction=verified,
            doc_read=doc_read,
            trusted_suppliers=trusted_suppliers,
            earlier_documents=earlier_docs,
            as_of=as_of,
        )
        # Second-layer one-way LLM instruction check (can ONLY add a warning; never clears/approves/pays).
        active_guard = instruction_guard
        if active_guard is None and extractor.mode == "LIVE" and cfg.has_gemini_key():
            active_guard = GeminiInstructionGuard(cfg)
        if active_guard is not None:
            hidden_join = "\n".join(sp.text for sp in doc_read.hidden_spans)
            all_sec_text = "\n\n".join(
                chunk for chunk in (doc_read.visible_text_for_model, doc_read.extra_security_text, hidden_join) if chunk
            )
            verdict = active_guard.check(all_sec_text)
            if verdict is None or verdict.errored:
                err_reason = (verdict.reason if verdict and verdict.reason else "Security check could not run.")
                summary.checks.append(
                    CheckResult(
                        name="llm_instruction_guard",
                        status="NOT_RUN",
                        expected="No instructions to reader/system/AI",
                        found="Unavailable",
                        detail=err_reason,
                    )
                )
                if not any(f.code == "security_check_unavailable" for f in summary.findings):
                    summary.findings.append(
                        Finding(
                            code="security_check_unavailable",
                            severity="high",
                            category="security",
                            message="Security check could not run. Sent to Needs Review for safety.",
                            evidence=None,
                        )
                    )
            elif verdict.flagged:
                summary.checks.append(
                    CheckResult(
                        name="llm_instruction_guard",
                        status="FAILED",
                        expected="No instructions to reader/system/AI",
                        found=(verdict.quote or verdict.reason)[:160],
                        detail=verdict.reason,
                    )
                )
                if not any(f.code == "instruction_to_reader" for f in summary.findings):
                    summary.findings.append(
                        Finding(
                            code="instruction_to_reader",
                            severity="high",
                            category="security",
                            message=f"Security check flagged suspicious instruction: {verdict.reason}",
                            evidence=verdict.quote,
                        )
                    )
            else:
                summary.checks.append(
                    CheckResult(
                        name="llm_instruction_guard",
                        status="PASSED",
                        detail=verdict.reason,
                    )
                )
        proposal = propose_action(verified, summary)
        findings_dicts = [f.to_dict() for f in summary.findings]

        inv = verified.invoice
        letter = verified.bank_change_letter
        sup_name = inv.supplier_name.value if inv else (letter.supplier_name.value if letter else None)
        inv_num = inv.invoice_number.value if inv else None
        inv_date_iso = (
            parse_date_strict(inv.invoice_date.value).isoformat()
            if (inv and parse_date_strict(inv.invoice_date.value))
            else None
        )
        due_date_iso = (
            parse_date_strict(inv.due_date.value).isoformat()
            if (inv and parse_date_strict(inv.due_date.value))
            else None
        )
        parsed_total = parse_decimal(inv.total.value) if inv else None
        total_str = str(parsed_total) if parsed_total is not None else (inv.total.value if inv else None)

        hidden_payload = [
            {"page": s.page, "text": s.text, "bbox": s.bbox, "reasons": list(s.hidden_reasons)}
            for s in doc_read.hidden_spans
        ]

        cur = conn.execute(
            """
            INSERT INTO documents (
                filename, file_path, sha256, size_bytes, page_count,
                as_of_date, document_type, status, proposed_action, proposal_reason,
                confidence, overdue, overdue_days, supplier_name, normalized_supplier,
                invoice_number, normalized_invoice_number, invoice_date_iso, due_date_iso,
                currency, total, extracted_iban_masked, visible_text, hidden_spans_json,
                verified_extraction_json, checks_json, matched_supplier_id,
                model, prompt_version, extraction_mode, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                intake.filename,
                str(intake.path),
                intake.sha256,
                intake.size_bytes,
                intake.page_count,
                as_of.isoformat(),
                verified.document_type,
                proposal.status,
                proposal.proposed_action,
                proposal.reason,
                proposal.confidence,
                int(proposal.overdue),
                proposal.overdue_days,
                sup_name,
                normalize_supplier_name(sup_name),
                inv_num,
                normalize_invoice_number(inv_num),
                inv_date_iso,
                due_date_iso,
                inv.currency.value if inv else None,
                total_str,
                summary.extracted_iban_masked,
                doc_read.visible_text_for_model,
                json.dumps(hidden_payload),
                verified.model_dump_json(),
                json.dumps(summary.to_dict()),
                summary.matched_supplier_id,
                ext_out.model,
                ext_out.prompt_version,
                ext_out.mode,
                utc_now_iso(),
            ),
        )
        doc_id = int(cur.lastrowid)
        for f in summary.findings:
            conn.execute(
                """
                INSERT INTO findings (document_id, code, severity, category, message, evidence, related_document_id)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (doc_id, f.code, f.severity, f.category, f.message, f.evidence, f.related_document_id),
            )

        append_audit(
            conn,
            document_id=doc_id,
            event_type="PROPOSED",
            proposal=proposal.proposed_action,
            reason=proposal.reason,
            confidence=proposal.confidence,
            old_status=None,
            new_status=proposal.status,
            details={
                "filename": intake.filename,
                "sha256": intake.sha256,
                "mode": ext_out.mode,
                "model": ext_out.model,
                "overdue": proposal.overdue,
                "overdue_days": proposal.overdue_days,
                "finding_codes": [f.code for f in summary.findings],
            },
        )
        conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()

    elapsed_ms = int((time.monotonic() - started) * 1000)
    if mongo_logger is not None:
        mongo_logger.log_run(
            document_sha256=intake.sha256,
            filename=intake.filename,
            model=ext_out.model,
            prompt_version=ext_out.prompt_version,
            extraction_mode=ext_out.mode,
            raw_model_response=raw_model_response,
            validated_json=validated_json,
            verification_results=verification_dict,
            findings=findings_dicts,
            timing_ms=elapsed_ms,
            errors=errors,
        )

    return {
        "document_id": doc_id,
        "filename": intake.filename,
        "document_type": verified.document_type,
        "status": proposal.status,
        "proposed_action": proposal.proposed_action,
        "reason": proposal.reason,
        "confidence": proposal.confidence,
        "overdue": proposal.overdue,
        "overdue_days": proposal.overdue_days,
        "findings": findings_dicts,
        "checks": [c.to_dict() for c in summary.checks],
        "verified_extraction": verification_dict,
    }


def process_path(
    target_path: Path,
    *,
    db_path: Path,
    extractor: Extractor,
    as_of: date,
    settings: Settings | None = None,
    mongo_logger: MongoRunLogger | None = None,
) -> list[dict[str, Any]]:
    """Process one PDF or all top-level PDFs in a directory sequentially (sorted)."""
    target = Path(target_path)
    if target.is_dir():
        files = sorted(p for p in target.iterdir() if p.is_file() and p.suffix.lower() == ".pdf")
    else:
        files = [target]

    results: list[dict[str, Any]] = []
    for pdf in files:
        results.append(
            process_document(
                pdf,
                db_path=db_path,
                extractor=extractor,
                as_of=as_of,
                settings=settings,
                mongo_logger=mongo_logger,
            )
        )
    return results
