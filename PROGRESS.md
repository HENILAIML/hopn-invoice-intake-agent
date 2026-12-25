# PROGRESS.md

Working memory for the HOPn Document Intake Agent assessment.

## Current Status
- Date: 2026-12-26
- Checkpoint: **Pushed to Private GitHub (`cefb684`) + Local Follow-Up Fixes Ready** — Space/NBSP thousands separator fix (`1 250,00`, `1 250.00` -> `1250.00`), bare `1.210` / `1,210` tests, and updated docs (`50 passed`). Committed locally; NOT pushed yet.

## Done
- [x] Tier 1 pipeline + optional Section 4a MongoDB logger + CLI + evaluation harness + 7 committed synthetic PDFs + clean & visible-injection Sample 6 variants + 10-invoice suite (`documents/test_suite_10/`).
- [x] Applied and committed all audit fixes (`af8606f` through `cefb684`) plus space/NBSP thousands separator and bare `1,210` / `1.210` tests.
- [x] Verified `pytest -q` (`50 passed`), `evaluate.py --replay` (`OVERALL: PASS`, `119/119` fields, `v1.1.0`), `evaluate.py` LIVE (`OVERALL: PASS`), `N01`–`N13`, and all 10 committed invoices LIVE.
- [x] Committed 16 secret-free live recordings (`8` from `v1.0.0` + `8` from `v1.1.0`).
- [x] Verified IBAN masking across CLI screen outputs, findings, errors, and mock payment JSON; explained intentional storage in `trusted_suppliers`, `documents`, and verbatim `evaluation/recordings/`.
- [x] Verified append-only `audit_log` (SQLite `UPDATE`/`DELETE` triggers block mutation) and UTC (`+00:00`) timestamps.
- [x] Scanned complete Git history (`--all --no-textconv`) — zero real secrets, zero `.env` commits.
- [x] Aligned `README.md`, `WALKTHROUGH.md`, `docs/DESIGN_NOTE_DRAFT.md`, `AI_USAGE.md`, and `PROGRESS.md` with actual code and outputs.

## Remaining Before Submission
- [ ] Export `docs/DESIGN_NOTE_DRAFT.md` to final 1–2 page PDF or Word document.
- [ ] Complete human review notes in `AI_USAGE.md` (currently `_Pending human review_`).
- [ ] Push `main` to user's empty PRIVATE GitHub repository and verify a literal `git clone <url>` fresh clone outside the sandbox.
- [ ] Optional: build Tier 2 Flask review UI (`Flask-WTF` not installed).
- [ ] Optional: run `docker build` on a machine with Docker installed (`Dockerfile` added at user request; build not run here).
