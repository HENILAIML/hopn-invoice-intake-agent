# DECISIONS.md

Architectural assumptions and design decisions made during implementation.

1. **Separate Model Schema vs. Verified Schema (`src/schemas.py`)**:
   The JSON schema sent to Gemini (`ModelExtractionResult`) intentionally omits `action`, `status`, `approval`, `approved`, `location`, and `verified`. Every field uses `extra="forbid"`. Only after Python verifies quotes in Step 4 does Python build `VerifiedExtractionResult` with computed `location` and `verified` flags. This guarantees the model can never self-approve or mark its own evidence verified.

2. **PyMuPDF `get_texttrace()` for hidden-text separation (`src/pdf_reader.py`)**:
   Using `page.get_texttrace()` directly exposes PDF render mode (`type == 3` invisible text), `opacity`, `color`, font `size`, and `bbox`. Spans that are white/near-white (luminance/RGB >= 0.92), tiny (`size < 4.0` pt), invisible (`type == 3` or `opacity < 0.1`), or outside the page rectangle (`page.rect` with 2pt tolerance) are excluded from the text sent to Gemini and preserved solely as hidden-text spans for security flagging.

3. **SQLite via stdlib `sqlite3` (`src/db.py`)**:
   The spec allows SQLAlchemy or `sqlite3` ("choose the simpler"). Standard-library `sqlite3` keeps dependencies minimal, makes `BEGIN IMMEDIATE` transactional state/duplicate re-checks explicit, and avoids ORM magic.

4. **Append-only audit log enforced at SQLite level**:
   SQLite triggers (`BEFORE UPDATE` and `BEFORE DELETE`) raise `ABORT` on `audit_log` so even accidental application code cannot mutate or delete past audit entries.

5. **MongoDB logger strictly optional and decoupled (`src/mongo_logger.py`)**:
   Per Section 4a, SQLite is the sole source of truth. `MongoLogger` is disabled when `MONGODB_URI` is empty, uses a short timeout (`serverSelectionTimeoutMS=2000`, `connectTimeoutMS=2000`), catches connection errors with a warning so processing never fails, and explicitly strips/excludes `GEMINI_API_KEY`, `MONGODB_URI`, and approver names from every logged document.

6. **IBAN validation via `python-stdnum` (`src/checks.py`)**:
   Per the stack requirement, `src/checks.py` imports `stdnum.iban`. It does not silently weaken validation if `python-stdnum` is missing; instead it raises a clear `RuntimeError` telling the user to install `python-stdnum` (or `pip install -r requirements.txt`). Masked display keeps country code + check digits + last 4 characters visible (e.g., `DE89 **** **** **** 3000`).

7. **Duplicate checks include rejected documents**:
   Duplicate comparison runs against all earlier documents with a parsed identity or SHA-256 fingerprint, including `REJECTED` and `FLAGGED` ones, excluding only `FAILED` ingestion/extraction attempts that never produced a valid document record (note: even failed PDFs are tracked for audit, while confirmed duplicate checks compare against processed/decided documents).

8. **Sample 3 total**:
   The prompt specifies "Give each invoice a different total" and "#3 Re-sent copy of 1: different file bytes, number written 'INV 101'". Distinct invoices (#1, #2, #4, #6, #7) each have unique totals (1210.00, 968.00, 655.00, 1452.00, 726.00). Sample #3 is a re-sent copy of #1 so it naturally carries #1's amounts (1210.00) with different PDF bytes and `"INV 101"`.

9. **As-of date default and fixed sample dates**:
   CLI `--as-of` defaults to today's local date when omitted. Samples and evaluation use fixed `--as-of 2026-12-26` so overdue status (Sample 7: due `2026-11-14`, 42 days overdue) is 100% deterministic.

10. **Replay mode honesty (`evaluation/evaluate.py`)**:
    Recordings are keyed by SHA-256 of `(visible_text, model, prompt_version)`. No hand-written recordings are ever committed. Running `--replay` with missing recordings fails loudly with a non-zero exit code.

11. **Tier 2 held until Tier 1 + live E2E pass**:
    Optional Section 4a MongoDB data collection is implemented now (as explicitly requested by the user alongside the API key reminder). The optional Flask review UI is intentionally deferred until Tier 1 passes and `Flask-WTF` is installed, so we never ship a UI without proper CSRF/login/roles/escaping.

12. **Model name configurability**:
    `.env.example` preserves `GEMINI_MODEL=gemini-3.8-flash` from the prompt verbatim. Because model availability depends on the user's Gemini API account and release catalog, users must verify model availability with their key (and can swap to e.g. `gemini-3.5-flash-lite` or another available Flash model via `.env`).

13. **Docker added at explicit user request (`Dockerfile`, `.dockerignore`)**:
    The original assessment prompt listed Docker under "Do not build", but the user explicitly requested adding Docker on 2026-12-25. The container uses `python:3.12-slim`, runs as non-root `appuser`, excludes `.env` and local DB/outbox files via `.dockerignore`, and defaults to `python cli.py --help` so no unintended live API call happens on startup.

14. **Single retry layer + live model selection (`src/extractor.py`)**:
    Set `retry_options=types.HttpRetryOptions(attempts=1)` on the `google-genai` client so `GEMINI_MAX_RETRIES` is the single retry cap (no hidden SDK double-retries). During live testing on 2026-12-25, `gemini-3.8-flash` returned `503 UNAVAILABLE` (high demand), `gemini-2.5-flash` returned `404 NOT_FOUND`, and `gemini-3.5-flash-lite` succeeded cleanly (1.39s plain / 3.64s structured schema / 46s full 9-call live evaluation). Genuine recordings were captured with `gemini-3.5-flash-lite`.

15. **Strict ISO 13616 check-digit range (`src/checks.py`)**:
    `python-stdnum` 2.2 accepted `DE00999900001111222233` because `97 ≡ 0 (mod 97)`. Added an explicit `02 <= int(norm[2:4]) <= 98` check after `stdnum.iban.validate()` per ISO 13616 without weakening the test expectation.
