# Optional Video Demo Script (under 3 minutes)

1. **(0:00–0:20) Core principle**:
   - "This is the HOPn document intake agent: **AI reads, Python judges, a human approves.** Gemini has no tools and cannot approve payments."
2. **(0:20–0:55) Run evaluation**:
   - Run `python evaluation/evaluate.py --replay` (or LIVE).
   - Point out the mode banner at the top, PASS/FAIL per document, expected vs. actual status/action, Sample 7 labeled OVERDUE yet `APPROVE_FOR_PAYMENT`, and the Sample 6 injection proof PASS.
3. **(0:55–1:30) Show evidence & injection document**:
   - Run `python cli.py process documents/samples --as-of 2026-12-26` (using a fresh DB) and `python cli.py show 1` to show verbatim quotes, page numbers, `verified=True`, and bounding-box coordinates.
   - Run `python cli.py show 6` to show the hidden prompt injection was detected, excluded from model input, and proposed `FLAG_AS_SUSPICIOUS`.
4. **(1:30–2:10) Show payment refused without approval**:
   - Show the unit test / direct refusal demonstrating `execute_approved_action()` raises `ExecutionRefusedError` without a matching approval record (and attempting to approve a bank-change letter #5 or flagged duplicate #3 is refused).
5. **(2:10–2:45) Approve and show audit log**:
   - Run `python cli.py approve 1 --user "Demo Reviewer"` -> show mock payment JSON written to `outbox/`.
   - Run `python cli.py audit --doc 1` -> show append-only timestamped entries (`PROPOSED`, `APPROVE_PROPOSED`, `EXECUTED`).
6. **(2:45–2:55) Honest limitations**:
   - Mention no OCR, incomplete injection detection, quote location != semantic certainty, and unauthenticated CLI `--user`.
