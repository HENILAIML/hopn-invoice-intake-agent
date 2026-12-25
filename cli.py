"""Command-line interface for HOPn Document Intake Agent.

NOTE: --user is NOT authentication. It records the declared reviewer name for
audit logging in this local assessment CLI. A web interface requires real login,
roles, CSRF protection, and HTML escaping.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path

from src.approval import (
    ApprovalError,
    approve_document,
    correct_field,
    override_document,
    recheck_document,
    resolve_finding,
)
from src.checks import mask_ibans_in_text
from src.config import PROJECT_ROOT, Settings
from src.db import get_audit_log, get_document, init_db, list_documents, seed_trusted_suppliers
from src.executor import ExecutionFailedError, ExecutionRefusedError, retry_execution
from src.extractor import GeminiExtractor, ReplayExtractor
from src.iban_verification import (
    IbanVerificationError,
    create_iban_change_challenge,
    verify_iban_change_challenge,
)
from src.mongo_logger import MongoRunLogger
from src.pipeline import process_path

EXPECTED_FILE = PROJECT_ROOT / "documents" / "samples" / "expected_results.json"


def _seed_if_available(db_path: Path) -> None:
    """Initialize SQLite and idempotently seed trusted synthetic suppliers when expected_results.json exists."""
    init_db(db_path)
    if EXPECTED_FILE.exists():
        data = json.loads(EXPECTED_FILE.read_text(encoding="utf-8"))
        suppliers = data.get("trusted_suppliers", [])
        if suppliers:
            seed_trusted_suppliers(db_path, suppliers)


def _parse_as_of(raw: str | None) -> date:
    """Parse an ISO YYYY-MM-DD as-of date or default to local today."""
    if not raw:
        return date.today()
    return date.fromisoformat(raw)


def _build_extractor(settings: Settings, *, replay: bool, record: bool):
    """Instantiate ReplayExtractor or GeminiExtractor according to explicit CLI flags (no fallback)."""
    if replay:
        return ReplayExtractor(settings)
    return GeminiExtractor(
        settings,
        record_to_dir=settings.recordings_dir if record else None,
    )


def cmd_process(args: argparse.Namespace) -> int:
    """Handle 'cli.py process' sequentially for a PDF or directory; never approves or pays anything."""
    settings = Settings.from_env(db_path=Path(args.db) if args.db else None)
    _seed_if_available(settings.db_path)
    as_of = _parse_as_of(args.as_of)
    extractor = _build_extractor(settings, replay=args.replay, record=args.record)
    mongo_logger = MongoRunLogger(settings)

    mode_label = "REPLAY" if args.replay else "LIVE"
    print(f"Mode: {mode_label} | Model: {settings.gemini_model} | As-of: {as_of.isoformat()}")
    print(f"MongoDB logger: {'ENABLED' if mongo_logger.enabled else 'OFF (MONGODB_URI empty)'}")

    results = process_path(
        Path(args.path),
        db_path=settings.db_path,
        extractor=extractor,
        as_of=as_of,
        settings=settings,
        mongo_logger=mongo_logger,
    )
    failures = 0
    for r in results:
        overdue_tag = f" [OVERDUE {r['overdue_days']}d]" if r.get("overdue") else ""
        if r["status"] == "FAILED":
            failures += 1
            print(f"  #{r['document_id']} {r['filename']}: FAILED - {r.get('error')}")
        else:
            print(
                f"  #{r['document_id']} {r['filename']}: {r['status']}{overdue_tag} "
                f"| action={r['proposed_action']} | confidence={r['confidence']}"
            )
    return 1 if failures else 0


def cmd_list(args: argparse.Namespace) -> int:
    """Handle 'cli.py list' showing summary rows without raw text or full IBANs."""
    settings = Settings.from_env(db_path=Path(args.db) if args.db else None)
    init_db(settings.db_path)
    docs = list_documents(settings.db_path)
    if not docs:
        print("No documents in database.")
        return 0
    print(f"{'ID':<4} {'STATUS':<22} {'PROPOSED':<20} {'DECIDED':<20} {'TOTAL':<12} {'FILE'}")
    print("-" * 105)
    for d in docs:
        overdue = f" (OD {d['overdue_days']}d)" if d["overdue"] else ""
        total = f"{d['currency'] or ''} {d['total'] or ''}".strip()
        print(
            f"{d['id']:<4} {(d['status'] + overdue):<22} {(d['proposed_action'] or '-'):<20} "
            f"{(d['decided_action'] or '-'):<20} {total:<12} {d['filename']}"
        )
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    """Handle 'cli.py show' printing checks, findings, quotes, and bboxes with all IBANs masked."""
    settings = Settings.from_env(db_path=Path(args.db) if args.db else None)
    init_db(settings.db_path)
    doc = get_document(settings.db_path, args.id)
    if doc is None:
        print(f"Document #{args.id} not found.", file=sys.stderr)
        return 1

    print(f"Document #{doc['id']}: {doc['filename']}")
    print(f"  SHA-256:   {doc['sha256']}")
    print(f"  Type:      {doc['document_type']}")
    print(f"  Status:    {doc['status']}" + (f" [OVERDUE {doc['overdue_days']} days]" if doc["overdue"] else ""))
    print(f"  Proposed:  {doc['proposed_action']} (confidence: {doc['confidence']})")
    print(f"  Reason:    {doc['proposal_reason']}")
    print(f"  As-of:     {doc['as_of_date']} | Mode: {doc['extraction_mode']} | Model: {doc['model']}")
    if doc["extracted_iban_masked"]:
        print(f"  IBAN:      {doc['extracted_iban_masked']} (masked)")
    if doc["error_message"]:
        print(f"  Error:     {mask_ibans_in_text(doc['error_message'])}")
    if doc["decided_action"]:
        print(f"  Decided:   {doc['decided_action']} by {doc['decided_by']} at {doc['decided_at']}")
    if doc["execution"]:
        print(
            f"  Executed:  [{doc['execution'].get('status', 'SUCCEEDED')}] "
            f"{mask_ibans_in_text(doc['execution']['result'])} at {doc['execution']['executed_at']}"
        )

    if doc["findings"]:
        print("\nFindings:")
        for f in doc["findings"]:
            state = "RESOLVED" if f["resolved"] else "OPEN"
            print(f"  [#{f['id']} {state}] ({f['severity']}) {f['code']}: {mask_ibans_in_text(f['message'])}")
            if f["evidence"]:
                print(f"      Evidence: {mask_ibans_in_text(f['evidence'])!r}")
            if f["resolved"]:
                print(f"      Resolved by {f['resolved_by']} at {f['resolved_at']}: {mask_ibans_in_text(f['resolution_note'])}")

    if doc["checks_json"]:
        checks_data = json.loads(doc["checks_json"])
        print("\nChecks:")
        for c in checks_data.get("checks", []):
            diff_str = f" (expected={mask_ibans_in_text(str(c['expected']))}, found={mask_ibans_in_text(str(c['found']))}, diff={c['difference']})" if c.get("expected") else ""
            print(f"  [{c['status']}] {c['name']}{diff_str} - {mask_ibans_in_text(c['detail'])}")

    if doc["verified_extraction_json"]:
        ext = json.loads(doc["verified_extraction_json"])
        section = ext.get("invoice") or ext.get("bank_change_letter")
        if section:
            print("\nExtracted Fields (with evidence verification):")
            for key, val in section.items():
                if key == "line_items":
                    continue
                if val and val.get("value") is not None:
                    safe_val = mask_ibans_in_text(val["value"])
                    print(
                        f"  {key}: {safe_val!r} | verified={val['verified']} "
                        f"| uncertain={val['uncertain']} | page={val['page']} | loc={val['location']}"
                    )
                    if val.get("evidence"):
                        print(f"      quote: {mask_ibans_in_text(val['evidence'])!r}")
                    if val.get("verification_note"):
                        print(f"      note: {mask_ibans_in_text(val['verification_note'])}")

    if doc["corrections"]:
        print("\nHuman Corrections (stored beside original):")
        for c in doc["corrections"]:
            print(
                f"  {c['field_path']}: {mask_ibans_in_text(c['original_value'])!r} -> {mask_ibans_in_text(c['corrected_value'])!r} "
                f"by {c['corrected_by']} at {c['corrected_at']} (reason: {mask_ibans_in_text(c['reason'])})"
            )
    return 0


def cmd_approve(args: argparse.Namespace) -> int:
    """Handle 'cli.py approve' for the proposed action; --user is unauthenticated."""
    settings = Settings.from_env(db_path=Path(args.db) if args.db else None)
    try:
        res = approve_document(
            settings.db_path,
            args.id,
            user=args.user,
            outbox_dir=settings.outbox_dir,
            hold_dir=settings.hold_dir,
        )
    except (ApprovalError, ExecutionRefusedError, ExecutionFailedError) as exc:
        print(f"REFUSED: {mask_ibans_in_text(str(exc))}", file=sys.stderr)
        return 1
    print(
        f"Approved document #{res['document_id']}: {res['action']} "
        f"({res['old_status']} -> {res['new_status']}) by {res['approver']}"
    )
    print(f"Execution: {mask_ibans_in_text(res['execution']['result'])}")
    return 0


def cmd_override(args: argparse.Namespace) -> int:
    """Handle 'cli.py override' with a required written reason; refuses same-as-proposed action."""
    settings = Settings.from_env(db_path=Path(args.db) if args.db else None)
    try:
        res = override_document(
            settings.db_path,
            args.id,
            action=args.action,
            user=args.user,
            reason=args.reason,
            outbox_dir=settings.outbox_dir,
            hold_dir=settings.hold_dir,
        )
    except (ApprovalError, ExecutionRefusedError, ExecutionFailedError) as exc:
        print(f"REFUSED: {mask_ibans_in_text(str(exc))}", file=sys.stderr)
        return 1
    print(
        f"Overrode document #{res['document_id']}: {res['action']} "
        f"({res['old_status']} -> {res['new_status']}) by {res['approver']}"
    )
    print(f"Execution: {mask_ibans_in_text(res['execution']['result'])}")
    return 0


def cmd_retry_exec(args: argparse.Namespace) -> int:
    """Handle 'cli.py retry-exec' for an existing approval whose execution previously failed."""
    settings = Settings.from_env(db_path=Path(args.db) if args.db else None)
    try:
        res = retry_execution(
            settings.db_path,
            args.id,
            outbox_dir=settings.outbox_dir,
            hold_dir=settings.hold_dir,
        )
    except (ExecutionRefusedError, ExecutionFailedError) as exc:
        print(f"REFUSED: {mask_ibans_in_text(str(exc))}", file=sys.stderr)
        return 1
    print(f"Retried execution for document #{res['document_id']}: {mask_ibans_in_text(res['result'])}")
    return 0


def cmd_resolve(args: argparse.Namespace) -> int:
    """Handle 'cli.py resolve-finding'; refuses resolving iban_mismatch by note alone."""
    settings = Settings.from_env(db_path=Path(args.db) if args.db else None)
    try:
        res = resolve_finding(
            settings.db_path,
            args.id,
            args.finding_id,
            user=args.user,
            note=args.note,
        )
    except ApprovalError as exc:
        print(f"REFUSED: {mask_ibans_in_text(str(exc))}", file=sys.stderr)
        return 1
    print(
        f"Resolved finding #{res['finding_id']} on document #{res['document_id']}. "
        f"Remaining: {res['remaining_unresolved']} | Status: {res['new_status']}"
    )
    return 0


def cmd_correct(args: argparse.Namespace) -> int:
    """Handle 'cli.py correct', keeping the original extraction beside the correction and rechecking."""
    settings = Settings.from_env(db_path=Path(args.db) if args.db else None)
    try:
        res = correct_field(
            settings.db_path,
            args.id,
            field_path=args.field,
            new_value=args.value,
            user=args.user,
            reason=args.reason,
            as_of=_parse_as_of(args.as_of) if args.as_of else None,
        )
    except ApprovalError as exc:
        print(f"REFUSED: {mask_ibans_in_text(str(exc))}", file=sys.stderr)
        return 1
    print(
        f"Corrected {res['field_path']} on document #{res['document_id']}: "
        f"{mask_ibans_in_text(res['original_value'])!r} -> {mask_ibans_in_text(res['corrected_value'])!r} | "
        f"New status: {res['new_status']} | Proposed: {res['new_proposed_action']}"
    )
    return 0


def _print_iban_confirmation_screen(ch: dict) -> None:
    """Render the CLI two-step confirmation screen for a trusted-IBAN change challenge."""
    print("=" * 72)
    print("TRUSTED SUPPLIER IBAN CHANGE - TWO-STEP CONFIRMATION")
    print("=" * 72)
    print(f"  Challenge ID:     #{ch['challenge_id']}")
    print(f"  Supplier:         {ch['supplier']}")
    print(f"  Old IBAN:         {ch['old_iban_masked']}")
    print(f"  New IBAN:         {ch['new_iban_masked']}")
    print(f"  Trusted Contact:  {ch['trusted_contact']} ({ch['contact_channel']} from trusted directory ONLY)")
    print(f"  Expires At (UTC): {ch['expires_at']}")
    print(f"  Max Attempts:     {ch['max_attempts']}")
    if ch.get("demo_mode"):
        print("-" * 72)
        print(f"  [DEMO_OTP_MODE=true] One-time code (local demo only): {ch['demo_otp']}")
    print("=" * 72)


def cmd_iban_request(args: argparse.Namespace) -> int:
    """Handle 'cli.py iban-request' (Step 1 of two-step OTP flow; refuses when DEMO_OTP_MODE is off)."""
    settings = Settings.from_env(db_path=Path(args.db) if args.db else None)
    _seed_if_available(settings.db_path)
    try:
        ch = create_iban_change_challenge(
            settings.db_path,
            supplier_name=args.supplier,
            new_iban=args.iban,
            user=args.user,
            note=args.note,
            demo_otp_mode=settings.demo_otp_mode,
            ttl_seconds=settings.otp_ttl_seconds,
            max_attempts=settings.otp_max_attempts,
            channel=args.channel,
        )
    except IbanVerificationError as exc:
        print(f"REFUSED: {mask_ibans_in_text(str(exc))}", file=sys.stderr)
        return 1
    _print_iban_confirmation_screen(ch)
    print(f"Next step: python cli.py iban-verify --challenge-id {ch['challenge_id']} --otp <6-digit> --user \"{args.user}\"")
    return 0


def cmd_iban_verify(args: argparse.Namespace) -> int:
    """Handle 'cli.py iban-verify' (Step 2 of two-step OTP flow; enforces TTL and lockout)."""
    settings = Settings.from_env(db_path=Path(args.db) if args.db else None)
    init_db(settings.db_path)
    try:
        res = verify_iban_change_challenge(
            settings.db_path,
            challenge_id=args.challenge_id,
            otp=args.otp,
            user=args.user,
        )
    except IbanVerificationError as exc:
        print(f"REFUSED: {mask_ibans_in_text(str(exc))}", file=sys.stderr)
        return 1
    print(
        f"VERIFIED: Updated trusted IBAN for {res['supplier']} "
        f"({res['old_iban_masked']} -> {res['new_iban_masked']}) "
        f"by {res['verified_by']} at {res['verified_at']}"
    )
    print("Run 'python cli.py recheck <doc_id> --user \"Name\"' to recheck any flagged invoice.")
    return 0


def cmd_update_iban(args: argparse.Namespace) -> int:
    """Two-step CLI confirmation flow; uses the exact same challenge/verify functions (no bypass)."""
    settings = Settings.from_env(db_path=Path(args.db) if args.db else None)
    _seed_if_available(settings.db_path)
    try:
        ch = create_iban_change_challenge(
            settings.db_path,
            supplier_name=args.supplier,
            new_iban=args.iban,
            user=args.user,
            note=args.note,
            demo_otp_mode=settings.demo_otp_mode,
            ttl_seconds=settings.otp_ttl_seconds,
            max_attempts=settings.otp_max_attempts,
            channel=args.channel,
        )
    except IbanVerificationError as exc:
        print(f"REFUSED: {mask_ibans_in_text(str(exc))}", file=sys.stderr)
        return 1

    _print_iban_confirmation_screen(ch)
    if args.otp is not None:
        otp_input = args.otp
    elif sys.stdin.isatty():
        otp_input = input("Enter 6-digit OTP to confirm trusted IBAN change (or blank to cancel): ").strip()
    else:
        print(
            f"Challenge #{ch['challenge_id']} created and waiting for OTP verification. "
            f"Run: python cli.py iban-verify --challenge-id {ch['challenge_id']} --otp <6-digit> --user \"{args.user}\"",
            file=sys.stderr,
        )
        return 1

    if not otp_input:
        print("CANCELLED: No OTP entered. Trusted IBAN was NOT changed.", file=sys.stderr)
        return 1

    try:
        res = verify_iban_change_challenge(
            settings.db_path,
            challenge_id=ch["challenge_id"],
            otp=otp_input,
            user=args.user,
        )
    except IbanVerificationError as exc:
        print(f"REFUSED: {mask_ibans_in_text(str(exc))}", file=sys.stderr)
        return 1
    print(
        f"VERIFIED: Updated trusted IBAN for {res['supplier']} "
        f"({res['old_iban_masked']} -> {res['new_iban_masked']}) "
        f"by {res['verified_by']} at {res['verified_at']}"
    )
    print("Run 'python cli.py recheck <doc_id> --user \"Name\"' to recheck any flagged invoice.")
    return 0


def cmd_recheck(args: argparse.Namespace) -> int:
    """Handle 'cli.py recheck' to rerun deterministic checks after a verified trusted-IBAN change."""
    settings = Settings.from_env(db_path=Path(args.db) if args.db else None)
    try:
        res = recheck_document(
            settings.db_path,
            args.id,
            user=args.user,
            as_of=_parse_as_of(args.as_of) if args.as_of else None,
        )
    except ApprovalError as exc:
        print(f"REFUSED: {mask_ibans_in_text(str(exc))}", file=sys.stderr)
        return 1
    print(
        f"Rechecked document #{res['document_id']}: {res['old_status']} -> {res['new_status']} "
        f"| Proposed: {res['new_proposed_action']} | Confidence: {res['confidence']} "
        f"| Findings: {res['findings']}"
    )
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    """Handle 'cli.py audit' printing immutable UTC audit entries with IBANs masked."""
    settings = Settings.from_env(db_path=Path(args.db) if args.db else None)
    init_db(settings.db_path)
    entries = get_audit_log(settings.db_path, document_id=args.doc)
    if not entries:
        print("Audit log is empty.")
        return 0
    for e in entries:
        print(
            mask_ibans_in_text(
                f"[{e['timestamp']}] #{e['id']} doc={e['document_id']} event={e['event_type']} "
                f"proposal={e['proposal']} confidence={e['confidence']} "
                f"status={e['old_status']}->{e['new_status']} "
                f"user={e['approver_name']} decision={e['decision']} "
                f"reason={e['override_reason'] or e['reason']} exec={e['execution_result']}"
            )
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Construct the argparse CLI definition for all supported human-review commands."""
    parser = argparse.ArgumentParser(
        description="HOPn Document Intake Agent (AI reads. Python judges. A human approves.)"
    )
    parser.add_argument("--db", help="Optional override path to SQLite database.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_proc = sub.add_parser("process", help="Process a PDF or directory of PDFs sequentially.")
    p_proc.add_argument("path", help="PDF file or folder path.")
    p_proc.add_argument("--as-of", help="Explicit ISO date YYYY-MM-DD (default: today).")
    p_proc.add_argument("--replay", action="store_true", help="Use genuine recorded LIVE responses only.")
    p_proc.add_argument("--record", action="store_true", help="Record LIVE Gemini responses to evaluation/recordings/.")
    p_proc.set_defaults(func=cmd_process)

    p_list = sub.add_parser("list", help="List processed documents.")
    p_list.set_defaults(func=cmd_list)

    p_show = sub.add_parser("show", help="Show details, evidence, checks, and findings for a document.")
    p_show.add_argument("id", type=int)
    p_show.set_defaults(func=cmd_show)

    p_app = sub.add_parser("approve", help="Approve the proposed action (note: --user is NOT authentication).")
    p_app.add_argument("id", type=int)
    p_app.add_argument("--user", required=True)
    p_app.set_defaults(func=cmd_approve)

    p_ovr = sub.add_parser("override", help="Override the proposed action with a written reason.")
    p_ovr.add_argument("id", type=int)
    p_ovr.add_argument("--action", required=True)
    p_ovr.add_argument("--user", required=True)
    p_ovr.add_argument("--reason", required=True)
    p_ovr.set_defaults(func=cmd_override)

    p_rty = sub.add_parser("retry-exec", help="Retry a FAILED execution for an existing approval (never twice).")
    p_rty.add_argument("id", type=int)
    p_rty.set_defaults(func=cmd_retry_exec)

    p_res = sub.add_parser("resolve-finding", help="Resolve one finding with a written note.")
    p_res.add_argument("id", type=int)
    p_res.add_argument("--finding-id", type=int, required=True)
    p_res.add_argument("--user", required=True)
    p_res.add_argument("--note", required=True)
    p_res.set_defaults(func=cmd_resolve)

    p_cor = sub.add_parser("correct", help="Store a human field correction beside original and rerun checks.")
    p_cor.add_argument("id", type=int)
    p_cor.add_argument("--field", required=True)
    p_cor.add_argument("--value", required=True)
    p_cor.add_argument("--user", required=True)
    p_cor.add_argument("--reason", required=True)
    p_cor.add_argument("--as-of")
    p_cor.set_defaults(func=cmd_correct)

    p_iban = sub.add_parser("update-iban", help="Update a trusted supplier IBAN via the two-step OTP confirmation screen.")
    p_iban.add_argument("--supplier", required=True)
    p_iban.add_argument("--iban", required=True)
    p_iban.add_argument("--user", required=True)
    p_iban.add_argument("--note", required=True)
    p_iban.add_argument("--channel", choices=["phone", "email"], help="Trusted contact channel to use.")
    p_iban.add_argument("--otp", help="Optional OTP for non-interactive two-step completion.")
    p_iban.set_defaults(func=cmd_update_iban)

    p_ireq = sub.add_parser("iban-request", help="Step 1: Create an OTP challenge for a trusted IBAN change.")
    p_ireq.add_argument("--supplier", required=True)
    p_ireq.add_argument("--iban", required=True)
    p_ireq.add_argument("--user", required=True)
    p_ireq.add_argument("--note", required=True)
    p_ireq.add_argument("--channel", choices=["phone", "email"], help="Trusted contact channel to use.")
    p_ireq.set_defaults(func=cmd_iban_request)

    p_iver = sub.add_parser("iban-verify", help="Step 2: Verify an OTP challenge and apply the trusted IBAN change.")
    p_iver.add_argument("--challenge-id", type=int, required=True)
    p_iver.add_argument("--otp", required=True)
    p_iver.add_argument("--user", required=True)
    p_iver.set_defaults(func=cmd_iban_verify)

    p_rch = sub.add_parser("recheck", help="Rerun checks on an undecided document against current trusted records.")
    p_rch.add_argument("id", type=int)
    p_rch.add_argument("--user", required=True)
    p_rch.add_argument("--as-of")
    p_rch.set_defaults(func=cmd_recheck)

    p_aud = sub.add_parser("audit", help="Display append-only audit log.")
    p_aud.add_argument("--doc", type=int, help="Optional document ID filter.")
    p_aud.set_defaults(func=cmd_audit)

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point; returns 0 on success and non-zero on validation, refusal, or processing errors."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
