# AI_USAGE.md

Honest log of AI tools used in this repository. Human review lines are left blank until actually reviewed by the human author (never invented).

| Date | Tool / Model | What it did | Human reviewed / changed |
| --- | --- | --- | --- |
| 2026-12-25 | Antigravity (coding assistant) | Inspected workspace, verified installed Python library APIs (`google-genai`, `pymupdf`, `pydantic`, `pymongo`), designed and scaffolded Tier 1 pipeline modules, optional Section 4a MongoDB logger, synthetic sample PDF generator, CLI, evaluation harness, pytest suite, and initial documentation. | _Pending human review_ |
| 2026-12-26 | Antigravity (coding assistant) | Ran 14-point audit and fixed Q1/Q14, Q12, Q3, Q13, Q9, Q5, Q8, Q10, Q11 plus post-discount proportional VAT calculation (`src/checks.py`), updated tests and docs, scanned Git history for secrets, and verified on an isolated clean copy without `.env`. | _Pending human review_ |
| 2026-12-26 | Gemini API (`gemini-3.5-flash-lite`) | Used strictly as the untrusted document reader (`AI reads`) inside `src/extractor.py` with no tools and no approval authority. Captured genuine recordings for all 7 sample PDFs + clean and visible-injection Sample 6 variants (`OVERALL: PASS`), plus live stress tests (layout, 2-page, multi-VAT, discount, USD, missing number, ambiguous date, wrong line total, two totals, visible injection). | _Pending human review_ |
