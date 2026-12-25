# AI_USAGE.md

Honest log of AI tools used in this repository. Human review lines are left blank until actually reviewed by the human author (never invented).

| Date | Tool / Model | What it did | Human reviewed / changed |
| --- | --- | --- | --- |
| 2026-12-25 | Antigravity (coding assistant) | Inspected workspace, verified installed Python library APIs (`google-genai`, `pymupdf`, `pydantic`, `pymongo`), designed and scaffolded Tier 1 pipeline modules, optional Section 4a MongoDB logger, synthetic sample PDF generator, CLI, evaluation harness, pytest suite, and initial documentation. | _Pending human review_ |
| 2026-12-26 | Antigravity (coding assistant) | Implemented two-step OTP trusted-IBAN verification (`src/iban_verification.py`), disabled single-step `update-iban` bypass, blocked resolving `iban_mismatch` by note alone, added `cli.py recheck`, added docstrings to all modules/classes/functions (0 missing), created `documents/test_suite_20/` (20 PDFs + `20b` follow-up), ran live E2E + OTP verification, and updated docs. | _Pending human review_ |
| 2026-12-26 | Gemini API (`gemini-3.5-flash-lite`) | Used strictly as the untrusted document reader (`AI reads`) inside `src/extractor.py` with no tools and no approval authority. Captured genuine recordings for all 7 sample PDFs + clean and visible-injection Sample 6 variants (`OVERALL: PASS`), plus live stress tests (layout, 2-page, multi-VAT, discount, USD, missing number, ambiguous date, wrong line total, two totals, visible injection). | _Pending human review_ |
