# PROGRESS.md

Working memory for the HOPn Document Intake Agent assessment.

## Current Status
- Date: 2026-12-26
- Checkpoint: **Ready for Private GitHub Push (Checkpoint C)** — All audit fixes (Q1–Q14) and post-discount proportional VAT (`src/checks.py`) are implemented, tested (`46 passed in 5.98s`), replay-verified (`OVERALL: PASS`, `119/119` fields), live-verified on `gemini-3.5-flash-lite`, secret-scanned across all commits (425,414 bytes, zero real secrets), and docs aligned. Not pushed yet.

## Done
- [x] Tier 1 pipeline + optional Section 4a MongoDB logger + CLI + evaluation harness + 7 committed synthetic PDFs + clean & visible-injection Sample 6 variants.
- [x] Applied and committed all 9 audit fixes one by one (`af8606f` through `ec08960`).
- [x] Implemented invoice-level post-discount VAT with proportional split across VAT rate groups (rounding residual on largest group) + 3 new unit tests + 3 live discount PDF proofs.
- [x] Verified IBAN masking across CLI screen outputs, findings, errors, and mock payment JSON; explained intentional storage in `trusted_suppliers`, `documents`, and verbatim `evaluation/recordings/`.
- [x] Verified append-only `audit_log` (SQLite `UPDATE`/`DELETE` triggers block mutation) and UTC (`+00:00`) timestamps.
- [x] Scanned complete Git history (`git log -p --all --no-textconv`, 425,414 bytes, `rc=0`) — zero real secrets, zero `.env` commits; updated `.gitignore` for `*.tmp`, `*.bak`, `*.swp`.
- [x] Aligned `README.md`, `WALKTHROUGH.md`, `docs/DESIGN_NOTE_DRAFT.md`, `AI_USAGE.md`, and `PROGRESS.md` with actual code and outputs.

## Remaining Before Submission
- [ ] Export `docs/DESIGN_NOTE_DRAFT.md` to final 1–2 page PDF or Word document.
- [ ] Complete human review notes in `AI_USAGE.md` (currently `_Pending human review_`).
- [ ] Push `main` to user's empty PRIVATE GitHub repository and verify a literal `git clone <url>` fresh clone outside the sandbox.
- [ ] Optional: build Tier 2 Flask review UI (`Flask-WTF` not installed).
- [ ] Optional: run `docker build` on a machine with Docker installed (`Dockerfile` added at user request; build not run here).
