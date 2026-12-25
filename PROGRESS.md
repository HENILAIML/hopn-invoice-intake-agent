# PROGRESS.md

Working memory for the HOPn Document Intake Agent assessment.

## Current Status
- Date: 2026-12-26
- Checkpoint: **Tier 2 Flask Review UI Redesigned (White + Soft Crimson) & Verified (Local, Not Pushed)** — `61 passed`, `evaluate.py --replay` (`OVERALL: PASS`), `Missing docstrings: 0`, `DEMO_OTP_MODE` OFF by default, `127.0.0.1` only, `debug=False`, **not production ready**.

## Done
- [x] Tier 1 pipeline + optional Section 4a MongoDB logger + CLI + evaluation harness + 7 core PDFs + 2 Sample 6 variants + 10-invoice suite + 20-document suite (`documents/test_suite_20/` + `20b`).
- [x] Implemented `src/iban_verification.py` (salted SHA-256 OTP, TTL, max attempts lockout, single-use, trusted-contact-only, `DEMO_OTP_MODE` default OFF).
- [x] Blocked resolving `iban_mismatch` by note alone, added transaction-time trusted-IBAN re-check, disabled single-step `update_trusted_supplier_iban` bypass, added `cli.py recheck`, `iban-request`, `iban-verify`, and interactive `update-iban` confirmation screen.
- [x] Verified AST docstring coverage: **0 missing** across `src/`, `cli.py`, and `evaluation/evaluate.py`.
- [x] Verified `pytest -v` (`61 passed`), `evaluate.py --replay` (`OVERALL: PASS`), live 20-doc suite + OTP flow, and full Git history secret scan.
- [x] Built & tested Tier 2 Flask review UI (`web_app.py`, `templates/`, `static/`, `tests/test_web_app.py`): login/RBAC, CSRF, rate limit, list filters, redacted PDF preview with highlight boxes, document-linked OTP flow refusing equal IBAN, safe single-PDF uploads, README steps for Windows CMD & Linux/Mac.
- [x] Committed 16 secret-free live recordings (`8` from `v1.0.0` + `8` from `v1.1.0`).
- [x] Verified IBAN masking across CLI screen outputs, findings, errors, and mock payment JSON; explained intentional storage in `trusted_suppliers`, `documents`, and verbatim `evaluation/recordings/`.
- [x] Verified append-only `audit_log` (SQLite `UPDATE`/`DELETE` triggers block mutation) and UTC (`+00:00`) timestamps.
- [x] Scanned complete Git history (`--all --no-textconv`) — zero real secrets, zero `.env` commits.
- [x] Aligned `README.md`, `WALKTHROUGH.md`, `docs/DESIGN_NOTE_DRAFT.md`, `AI_USAGE.md`, and `PROGRESS.md` with actual code and outputs.

## Remaining Before Submission
- [ ] Export `docs/DESIGN_NOTE_DRAFT.md` to final 1–2 page PDF or Word document.
- [ ] Complete human review notes in `AI_USAGE.md` (currently `_Pending human review_`).
- [ ] Push `main` to user's empty PRIVATE GitHub repository and verify a literal `git clone <url>` fresh clone outside the sandbox.
- [ ] Optional: manual real-browser UI walkthrough (if not verified by automated browser).
- [ ] Optional: run `docker build` on a machine with Docker installed (`Dockerfile` added at user request; build not run here).
