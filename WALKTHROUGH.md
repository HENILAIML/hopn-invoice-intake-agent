# WALKTHROUGH.md

Plain-language guide to every module so you can explain the codebase clearly in an interview or demo.

## Big Picture

Every PDF travels through one linear, auditable pipeline:

1. **Intake** (`src/intake.py`) -> validates the file is a real, safe, non-encrypted PDF and computes its SHA-256 fingerprint.
2. **Read** (`src/pdf_reader.py`) -> extracts text per page with PyMuPDF and splits **visible** text from **hidden** text (white, tiny, invisible render mode 3, transparent, off-page).
3. **Extract** (`src/extractor.py`) -> sends *only visible text* to Gemini inside `<untrusted_document_data>` tags with a separate system prompt, no tools, and a strict Pydantic schema (`src/schemas.py`). Also supports honest `REPLAY` mode from genuine saved recordings.
4. **Prove** (`src/evidence.py`) -> Python checks that every quote actually exists in the visible text of the stated page, checks that the extracted value matches the quote, flags ambiguous dates/numbers, and calculates the `[x0, y0, x1, y1]` bounding box.
5. **Check** (`src/checks.py`) -> normal Python code checks arithmetic (`Decimal`, `ROUND_HALF_UP`, tol `0.01`), duplicates (fingerprint, normalized supplier+invoice number, possible duplicate), IBAN check digits (`python-stdnum`) & trusted supplier match, dates (overdue is label-only; bad order & future date are findings), and suspicious text.
6. **Propose** (`src/proposer.py`) -> applies the fixed priority table to emit exactly **one** action, one status, a one-sentence reason, and a `High`/`Medium`/`Low` confidence score.
7. **Approve** (`src/approval.py`) -> human approves the proposed action or overrides with a written reason inside a SQLite `BEGIN IMMEDIATE` transaction (re-checking state and duplicates). Also handles resolving findings, storing corrections beside originals, and out-of-band trusted IBAN updates.
8. **Execute** (`src/executor.py`) -> mock local execution only (`outbox/` or `hold_list/`). Refuses to run without a matching approval record and refuses to run twice.
9. **Audit** (`src/db.py`) -> SQLite is the sole source of truth. `audit_log` is append-only (enforced by SQLite triggers).

## Module-by-Module

- **`src/config.py`**: Loads `.env` safely without overwriting existing env vars, validates numeric settings, and provides `redact_secrets()` so API keys and MongoDB URIs never appear in logs or errors.
- **`src/schemas.py`**: Defines two separate schema families. `Model*` schemas go to Gemini (no `action`, `status`, `approval`, `approved`, `location`, or `verified`; `extra="forbid"`). `Verified*` schemas are built strictly by Python in Step 4.
- **`src/intake.py`**: Rejects missing, empty, oversized, non-PDF (checks `%PDF-` magic bytes), broken, encrypted, zero-page, or >50-page files.
- **`src/pdf_reader.py`**: Uses PyMuPDF `page.get_texttrace()` so we see font color, render mode (`type == 3`), opacity, font size, and bounding box. Rejects image-only/scanned PDFs (no OCR).
- **`src/extractor.py`**: Wraps `google-genai` (`HttpOptions.timeout` in ms, `response_json_schema`, `tools=None`). Retries timeouts/429/5xx with exponential backoff and retries invalid JSON once. `ReplayExtractor` fails loudly on missing recordings.
- **`src/evidence.py`**: Normalizes Unicode/whitespace only on a comparison copy. Keeps unverified values with `verified: false` so humans see what went wrong.
- **`src/checks.py`**: Pure deterministic business rules. Every arithmetic check reports `PASSED`, `FAILED`, or `NOT_RUN` (never `PASSED` when missing inputs). Masks IBANs in output.
- **`src/proposer.py`**: Maps finding codes to the exact priority table from Section 7 (confirmed duplicate -> `REJECT` down to no findings -> `APPROVE_FOR_PAYMENT`).
- **`src/db.py`**: Manages SQLite tables (`trusted_suppliers`, `documents`, `findings`, `corrections`, `approvals`, `executions`, `audit_log`) with `BEFORE UPDATE`/`BEFORE DELETE` triggers on `audit_log`.
- **`src/approval.py`**: Enforces every human-gate rule: supplier letters can never be paid; `APPROVE_FOR_PAYMENT` requires `PENDING_APPROVAL` and zero unresolved findings; decided documents are final; corrections preserve originals; trusted IBAN updates require explicit out-of-band confirmation.
- **`src/executor.py`**: Mock execution writing files under `outbox/` and `hold_list/`. Verifies the `approvals` table row directly before doing anything. Draft emails go only to the trusted supplier email from SQLite.
- **`src/mongo_logger.py`**: Optional Section 4a append-only telemetry logger. Disabled when `MONGODB_URI` is empty; short 2-second timeout; strips secrets and never logs approver names; failures warn and continue.
- **`src/pipeline.py`**: Connects Steps 1–6 and audit logging for one PDF or a sorted folder of PDFs.
- **`cli.py`**: Thin command-line interface (`process`, `list`, `show`, `approve`, `override`, `resolve-finding`, `correct`, `update-iban`, `audit`). Explicitly notes `--user` is not authentication.
- **`evaluation/evaluate.py`**: Fresh temp DB runner for `LIVE` (with optional `--record`) and `REPLAY` (`--replay`) modes, plus the Sample 6 clean-vs-injected proof.
- **`scripts/generate_samples.py`**: Deterministically generates the 7 synthetic PDFs + clean Sample 6 variant + `expected_results.json` with valid ISO 13616 check digits.
