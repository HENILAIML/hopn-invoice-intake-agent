# HOPn Document Intake Agent

A small, safe, auditable document intake agent built for the HOPn 24-hour technical assessment.

**Core principle:** **AI reads. Python judges. A human approves.**

Gemini has no tools and no way to set a status, an action, or an approval. Every extracted field carries verbatim evidence verified in Python, all business checks run in deterministic Python (`Decimal`), SQLite is the sole source of truth, and nothing executes until a human records an approval.

---

## Quick Start (~5 minutes — Windows, Linux, Mac)

### 1. Create a virtual environment and install dependencies

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**Linux / macOS:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

> **Note on `python-stdnum`:** Required for ISO 13616 IBAN check-digit validation.
> **Note on PyMuPDF license:** PyMuPDF (`pymupdf`) is licensed under **AGPL-3.0** (or commercial license from Artifex).

### 2. Run unit tests (no API key, no network, no MongoDB)

```bash
pytest -v
```

### 3. Configure environment (`.env`)

Copy `.env.example` to `.env` (never commit `.env`, never overwrite an existing `.env`):

```powershell
# Windows
Copy-Item .env.example .env
```
```bash
# Linux / macOS
cp .env.example .env
```

Fill in:
```dotenv
GEMINI_API_KEY=<your-gemini-api-key>
GEMINI_MODEL=gemini-3.5-flash-lite     # default matching committed recordings; gemini-3.8-flash may hit 503 high demand
GEMINI_TIMEOUT_SECONDS=60
GEMINI_MAX_RETRIES=3
MONGODB_URI=                           # optional Section 4a telemetry logger (leave empty to turn off)
DEMO_OTP_MODE=false                    # default OFF; set true only for local two-step IBAN OTP demo
```

### 4. Run evaluation

- **LIVE mode** (calls Gemini with your key; `--record` saves genuine responses to `evaluation/recordings/`):
  ```bash
  python evaluation/evaluate.py --record
  ```
- **REPLAY mode** (runs without a key using genuine responses recorded by a live run; fails loudly if any recording is missing):
  ```bash
  python evaluation/evaluate.py --replay
  ```

Both modes use a fresh temporary database, check all 7 synthetic sample PDFs (counting every non-null field including line items; failing if any one is unverified), and run both the hidden-text and visible-text Sample 6 prompt-injection proofs. Non-zero exit code on any failure.

### 5. CLI Approval Demo

**Replay mode (no API key required):**
```bash
python cli.py process documents/samples --as-of 2026-12-26 --replay
python cli.py list
python cli.py show 1
python cli.py approve 1 --user "Reviewer Name"
python cli.py override 3 --action REJECT --user "Reviewer Name" --reason "Confirmed duplicate of #1"
python cli.py audit
```

**Live mode (requires `GEMINI_API_KEY` in `.env`):**
```bash
python cli.py process documents/samples --as-of 2026-12-26
```

Additional human-review commands:
- Resolve a finding with a written note (moves a flagged doc to `PENDING_APPROVAL` once every finding is resolved):
  ```bash
  python cli.py resolve-finding <id> --finding-id <fid> --user "Name" --note "Verified with supplier"
  ```
- Store a human field correction beside the original and rerun all checks:
  ```bash
  python cli.py correct <id> --field total --value 605.00 --user "Name" --reason "Verified corrected total" --as-of 2026-12-26
  ```
- Retry a `FAILED` execution for an existing approval (never executes without approval, never executes twice after success):
  ```bash
  python cli.py retry-exec <id>
  ```
- Update a trusted supplier IBAN via the **two-step OTP CLI confirmation screen** (never triggered automatically by documents; `DEMO_OTP_MODE=true` is required for local demo codes, default is **OFF**; uses only a contact already stored in `trusted_suppliers`):
  ```bash
  # Interactive two-step confirmation screen (uses same challenge/verify logic — no bypass):
  python cli.py update-iban --supplier "Northstar Components Ltd" --iban <IBAN> --user "Name" --note "Confirmed by phone"

  # Or explicit separate Step 1 / Step 2 commands:
  python cli.py iban-request --supplier "Northstar Components Ltd" --iban <IBAN> --user "Name" --note "Confirmed by phone"
  python cli.py iban-verify --challenge-id <cid> --otp <6-digit> --user "Name"

  # After verified trusted-IBAN update, recheck any flagged invoice (notes alone cannot unlock iban_mismatch):
  python cli.py recheck <doc_id> --user "Name"
  ```

> **Security notice:** `--user` on the command line is **NOT authentication**. It only records a declared reviewer name in the local audit log. Any web review screen must enforce login, roles, CSRF protection (`Flask-WTF`), and HTML escaping.

### 6. Regenerate synthetic samples (optional)

Sample PDFs are already committed under `documents/samples/`. To regenerate them deterministically:

```bash
python scripts/generate_samples.py
```

### 7. Local Flask Review UI (Tier 2 — NOT production ready)

A local-only review interface (`web_app.py`) sits on top of the exact same `src/` backend functions (no direct SQL writes). It enforces login, `approver` / `viewer` roles (`viewer` gets HTTP 403 on mutations), CSRF protection (`Flask-WTF`), Jinja2 auto-escaping, in-memory login rate limiting (5 failures / 5 min → HTTP 429), redacted PDF previews with IBANs blacked out (hides pages with embedded images or unredacted IBAN text), document-linked two-step OTP IBAN change (`DEMO_OTP_MODE` off by default), batch uploads (1–10 PDFs, check-only — never auto-trusts suppliers or auto-executes payments), soft-delete preserving the append-only Activity Log, **`127.0.0.1` only**, and **`debug=False`**.

> **Warning:** This is a **local assessment UI, NOT production ready**. Do not expose it to the internet or run with `debug=True`.

**Generate Werkzeug password hashes (never store plaintext passwords in code):**
```cmd
python web_app.py --hash-password
```

**Windows (CMD):**
```cmd
set WEB_APPROVER_USER=approver
set WEB_APPROVER_PASSWORD_HASH=<paste-hash-for-approver>
set WEB_VIEWER_USER=viewer
set WEB_VIEWER_PASSWORD_HASH=<paste-hash-for-viewer>
set FLASK_SECRET_KEY=<long-random-secret>
rem Optional: enable local demo OTP codes (default is OFF; no SMS is ever sent)
rem set DEMO_OTP_MODE=true
python web_app.py --port 5000
```

**Linux / macOS:**
```bash
export WEB_APPROVER_USER=approver
export WEB_APPROVER_PASSWORD_HASH='<paste-hash-for-approver>'
export WEB_VIEWER_USER=viewer
export WEB_VIEWER_PASSWORD_HASH='<paste-hash-for-viewer>'
export FLASK_SECRET_KEY='<long-random-secret>'
# Optional: enable local demo OTP codes (default is OFF; no SMS is ever sent)
# export DEMO_OTP_MODE=true
python3 web_app.py --port 5000
```

Open `http://127.0.0.1:5000` in your browser. Single-PDF uploads use `GEMINI_API_KEY` if set, or fall back to `REPLAY` mode when no key is configured.

### 8. Run with Docker (optional)

*(Added at explicit user request; the original assessment prompt listed Docker under "Do not build".)*

```bash
docker build -t hopn-intake .
# Run unit tests (no API key required)
docker run --rm hopn-intake pytest -v
# Run REPLAY evaluation (requires genuine recordings in evaluation/recordings/)
docker run --rm hopn-intake python evaluation/evaluate.py --replay
# Run LIVE evaluation with your .env (never baked into the image)
docker run --rm --env-file .env hopn-intake python evaluation/evaluate.py --record
# Interactive CLI with persistent local SQLite/outbox/hold_list volumes
docker run --rm --env-file .env \
  -v "${PWD}/data:/app/data" \
  -v "${PWD}/outbox:/app/outbox" \
  -v "${PWD}/hold_list:/app/hold_list" \
  hopn-intake python cli.py list
```

---

## Optional MongoDB Data Collection (Section 4a)

- **SQLite (`data/intake.db`) is the ONLY source of truth.** No decision, status, duplicate check, approval, or audit entry ever reads from MongoDB.
- When `MONGODB_URI` is empty, MongoDB logging is completely off.
- When configured, one append-only record per processing run is stored (`document_fingerprint`, `model`, `prompt_version`, `extraction_mode`, `raw_model_response`, `validated_json`, `verification_results`, `findings`, `timing_ms`, `errors`, `recorded_at`).
- Uses a short timeout (2 seconds). If MongoDB is unreachable, a redacted warning is logged and processing continues normally.
- **Never stores** `GEMINI_API_KEY`, `MONGODB_URI`, or approver names. Uses synthetic data only.

---

## Safety & Guardrails

1. **No LLM authority:** `ModelExtractionResult` forbids extra fields (`extra="forbid"`) and contains no `action`, `status`, `approval`, `approved`, `location`, or `verified` fields.
2. **Untrusted-data separation:** PyMuPDF separates visible text from hidden spans (white/near-white, tiny `< 4pt`, invisible render mode `3`, transparent, off-page). Only visible text is sent to Gemini inside `<untrusted_document_data>` tags, separate from `system_instruction`.
3. **Python evidence verification:** Quotes are checked against the visible text of the stated page (Unicode/whitespace normalized on a copy only). Python computes `[x0, y0, x1, y1]` bounding boxes. Missing or mismatched quotes keep the extracted value with `verified: false` and require review.
4. **Deterministic checks:** `Decimal` with `ROUND_HALF_UP` and tolerance `0.01`; invoice-level discounts reduce the VAT taxable base proportionally across rate groups; conflicting `Total`/`Amount Due` lines (ignoring `Subtotal` and `Line Total`) are flagged deterministically; checks that cannot run report `NOT_RUN`, never `PASSED`. Duplicate detection compares against all earlier documents including rejected ones.
5. **Strict 1-2-3 sorting & human-gated mock execution:**
   - **1. `REJECTED`:** Duplicate (`sha256`, or same supplier + invoice number + same details), invalid IBAN (country length + MOD-97), or IBAN belonging to another supplier (saved or earlier non-rejected invoice). Cannot be paid directly; reopening requires a written reason and reruns all checks.
   - **2. `NEEDS REVIEW`:** Hidden or AI/reader-targeted instructions, changed IBAN (vs saved **or** earlier invoice of an unsaved supplier), bank-change letter, wrong maths / conflicting totals, same invoice number with changed details (amount, currency, date, or items), possible duplicate, missing IBAN or required data, credit notes, zero/negative totals, unsupported currency (**only `EUR`**), multiple invoices in one PDF, partial payment / deposit wording, non-invoice documents, or any skipped/failed check. **Blocked on the server — no `"Approve Anyway"`.**
   - **3. `READY TO PAY`:** All required checks pass (saved vendor with matching IBAN, or new vendor with valid unused IBAN labeled **`New Vendor - Not Verified`**). New vendors require server-enforced trusted-contact confirmation (`verify_new_vendor_and_approve()`) before saving to `trusted_suppliers` and creating the mock payment JSON.
   - Uploads never auto-trust suppliers or auto-execute payments. Every bill executes at most once (`UNIQUE(document_id)` + `find_executed_payment_duplicate()` incl. soft-deleted executed docs), atomic temp-file write verified non-empty before displaying `Paid` (otherwise `Approved`). Outbox files use masked IBANs; supplier drafts address only trusted directory email.
6. **Append-only audit log & masking:** Enforced by SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers with UTC (`+00:00`) timestamps. Full IBANs are masked in all CLI outputs, findings, error messages, and mock payment JSON; full values remain only in `trusted_suppliers` (exact matching), `documents` (re-check/corrections), and verbatim `evaluation/recordings/`.

---

## Known Limitations

- **No OCR:** Scanned or image-only PDFs fail intake cleanly rather than guessing text.
- **Incomplete injection detection:** Phrase matching and hidden-text tracing are defense-in-depth, not exhaustive. Text hidden behind opaque vector rectangles or rendered as images is not detected. The primary protection is that the LLM has no tools and no approval authority.
- **Evidence quote limits:** A verified verbatim quote proves the text exists on that page, **not** that it was read from the right semantic slot (e.g. a matching number elsewhere on the page).
- **Small synthetic test set:** 7 committed sample PDFs (plus 2 Sample 6 variants, `test_suite_10/`, `test_suite_20/`, and the 30-scenario E2E suite in `tests/test_e2e_30_scenarios.py`) are not representative of all real-world invoice layouts or noisy scans. There are no committed `set_01`–`set_10` folders or `trusted_suppliers.csv`/`expected_results.csv` files in this repository.
- **Currency & directive limits:** Only `EUR` is supported for automatic payment readiness (other currencies route to `Needs Review`). Structural target+directive detection and PDF `texttrace` are defense-in-depth, not exhaustive against image-embedded or purely paraphrased social engineering.
- **Demo/local-only auth & OTP:** No real SSO/MFA, SMS, email, or payment rails (`DEMO_OTP_MODE` defaults off). CLI `--user` is an unauthenticated label. Local `data/intake.db` is gitignored and may retain earlier demo records created before the hardened server-side rules.
- **Single-process SQLite & in-memory rate limiting:** Login lockout resets on restart; SQLite is intended for single-node local evaluation, not multi-worker production traffic.

---

## Credits & Licensing

- **PyMuPDF (`pymupdf`)**: AGPL-3.0 or commercial license.
- **`google-genai`**, **Pydantic**, **`python-stdnum`**, **`python-dotenv`**, **`pymongo`**, **`pytest`**, **ReportLab**, **`python-docx`**.
- See `AI_USAGE.md` for an honest breakdown of AI tools used.
