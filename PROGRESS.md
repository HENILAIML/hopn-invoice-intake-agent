# PROGRESS.md

Working memory for the HOPn Document Intake Agent assessment.

## Current Status
- Date: 2026-12-26
- Checkpoint: **Checkpoint B PASSED** — Full end-to-end verification succeeded across `pytest` (37/37), LIVE Gemini (`gemini-3.5-flash-lite`), genuine REPLAY (`--replay`), MongoDB Atlas logging + graceful offline fallback, and CLI approval/audit workflow. Ready for user to run final commands and review/request Tier 2 Flask UI if desired.

## Done
- [x] Inspected workspace and initialized Git repository on `main`.
- [x] Verified installed package versions and exact API signatures (`google-genai 2.10.0`, `pydantic 2.13.4`, `pymupdf 1.28.0`, `python-dotenv 1.2.2`, `python-stdnum 2.2`, `pytest 9.1.1`, `pymongo 4.20.3`, `reportlab 5.0.1`, `python-docx 1.2.0`, `Flask 3.1.3`).
- [x] Generated 7 committed synthetic sample PDFs + `_variants/06_clean_no_injection_supplier_b.pdf` + `expected_results.json` with valid ISO 13616 MOD-97 check digits.
- [x] Built complete `src/` pipeline, optional Section 4a MongoDB logger, `cli.py`, and `evaluation/evaluate.py`.
- [x] Fixed double-prefix `MONGODB_URI=` and moved credentials safely from `.env.example` to gitignored `.env`.
- [x] Disabled hidden `google-genai` SDK retries (`HttpRetryOptions(attempts=1)`) so `GEMINI_MAX_RETRIES` is exact.
- [x] Verified **LIVE evaluation** (`gemini-3.5-flash-lite`, `--record`): **OVERALL: PASS** (7/7 samples, 46/46 key evidence fields verified, Sample 6 injection proof PASS). Saved genuine recordings in `evaluation/recordings/`.
- [x] Verified **REPLAY evaluation** (`--replay`): **OVERALL: PASS** (`REPLAY_EXIT=0`), including real graceful MongoDB-unreachable fallback.
- [x] Verified **MongoDB Atlas** (`hopn_intake.processing_runs`): 12 records stored, zero `GEMINI_API_KEY`, zero `MONGODB_URI`, zero `approver_name` fields.
- [x] Verified **CLI flow** (`process --replay`, `list`, `show 6`, `approve 1`, `override 3`, `audit --doc 1`): wrote `payment_doc_1.json` and append-only UTC audit entries.
- [x] Ran `pytest -v`: **37 passed in 5.16s** (0 failed, 0 skipped).
- [x] Wrote `README.md`, `WALKTHROUGH.md`, `DECISIONS.md`, `AI_USAGE.md`, `docs/DESIGN_NOTE_DRAFT.md`, `docs/VIDEO_SCRIPT.md`, `Dockerfile`, `.dockerignore`.

## Next
- [ ] Optional: build Tier 2 Flask review screen (with login, roles, CSRF protection via `Flask-WTF`, HTML escaping) after installing `Flask-WTF`.
- [ ] Finalize `docs/DESIGN_NOTE_DRAFT.md` into a 1–2 page PDF or Word document.
- [ ] Human review of `AI_USAGE.md` (do not invent review notes).
- [ ] Create private GitHub repo, push, and verify fresh clone works by following `README.md` only.

## Broken / Blockers
- `gemini-3.8-flash` returned `503 UNAVAILABLE` (temporary high demand on Google's side); switched local `.env` to `gemini-3.5-flash-lite` (`.env.example` still lists `gemini-3.8-flash` per prompt).
- `docker build` not run (Docker CLI not installed on this machine).
- `Flask-WTF` not installed (only needed for Tier 2 Flask UI).
