# PROGRESS.md

Working memory for the HOPn Document Intake Agent assessment.

## Current Status
- Date: 2026-12-25
- Checkpoint: **Pre-E2E Test Hold** — All Tier 1 modules, optional Section 4a MongoDB logger, 7 synthetic sample PDFs + clean variant, CLI, evaluation harness (LIVE/REPLAY + injection proof), pytest suite, and docs are built and committed. Waiting on user inputs (`python-stdnum` install, `.env` with `GEMINI_API_KEY`, verified `GEMINI_MODEL`, optional `MONGODB_URI`) before running full 37/37 pytest + LIVE evaluation + recording + Tier 2 UI decision.

## Done
- [x] Inspected workspace and initialized Git repository on `main`.
- [x] Verified installed package versions and exact API signatures (`google-genai 2.10.0`, `pydantic 2.13.4`, `pymupdf 1.28.0`, `python-dotenv 1.2.2`, `pytest 9.1.1`, `pymongo 4.20.3`, `reportlab 5.0.1`, `python-docx 1.2.0`, `Flask 3.1.3`).
- [x] Generated 7 committed synthetic sample PDFs + `_variants/06_clean_no_injection_supplier_b.pdf` + `expected_results.json` with valid ISO 13616 MOD-97 check digits (`DE97999900001111222233`, `DE53999900004444555566`, `NL35ZZZT0123456789`).
- [x] Built complete `src/` pipeline (`config`, `schemas`, `intake`, `pdf_reader`, `extractor`, `evidence`, `checks`, `proposer`, `db`, `approval`, `executor`, `mongo_logger`, `pipeline`).
- [x] Built `cli.py` and `evaluation/evaluate.py` (LIVE + `--record` + `--replay` + injection proof).
- [x] Verified `python evaluation/evaluate.py --replay` fails honestly when recordings are missing (`REPLAY_EXIT=1`).
- [x] Installed `python-stdnum==2.2` and pinned exact version in `requirements.txt`.
- [x] Added strict ISO 13616 check-digit range (`02..98`) check in `src/checks.py` after discovering `python-stdnum` 2.2 accepted `DE00...` (since `97 ≡ 0 mod 97`).
- [x] Ran `pytest -v`: **37 passed in 6.72s** (0 failed, 0 skipped).
- [x] Moved user's credentials safely from `.env.example` to gitignored `.env` and reset `.env.example` to blank template.
- [x] Wrote `README.md`, `WALKTHROUGH.md`, `DECISIONS.md`, `AI_USAGE.md`, `docs/DESIGN_NOTE_DRAFT.md`, `docs/VIDEO_SCRIPT.md`.
- [x] Added `Dockerfile` and `.dockerignore` at explicit user request (overriding Section 2's "Do not build: Docker"; `docker build` **not run** because `docker` CLI is not installed on this machine).

## Next (User Input Needed)
- [x] Install `python-stdnum` (`pip install python-stdnum`) and confirm exact pinned version in `requirements.txt`.
- [x] Create `.env` from `.env.example` and fill `GEMINI_API_KEY` and `MONGODB_URI`.
- [x] Re-run `pytest -v` (37/37 passed, 0 skipped).
- [ ] Verify available `GEMINI_MODEL` on user's key and ping MongoDB.
- [ ] Run `python evaluation/evaluate.py --record` (LIVE mode) and then `python evaluation/evaluate.py --replay` (REPLAY mode).
- [ ] Check CLI approval demo end-to-end and finalize design note as 1–2 page PDF or DOCX from real outputs.
- [ ] Optionally install `Flask-WTF` and build the Tier 2 Flask review UI (with login, roles, CSRF protection, escaping) after Tier 1 E2E passes.
- [ ] Create private GitHub repo, push, and verify fresh clone works from README only.

## Broken / Blockers
- `Flask-WTF` is NOT yet installed (needed only if Tier 2 Flask UI is requested next).
- `evaluation/recordings/` has no recordings yet (must come from a genuine LIVE Gemini run).
- `docker build` not run (Docker CLI not installed on this machine).
