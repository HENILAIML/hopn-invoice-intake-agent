"""Rerun checks on all undecided documents, e.g. after the security check was unavailable.

Usage (from the project folder):  python -m scripts.recheck_unpaid
Never approves or pays anything. Each recheck is written to the Activity Log.
"""

from __future__ import annotations

from dotenv import load_dotenv

from src.approval import ApprovalError, recheck_document
from src.config import Settings
from src.db import connect


def main() -> None:
    load_dotenv()
    cfg = Settings.from_env()
    conn = connect(cfg.db_path)
    try:
        ids = [r["id"] for r in conn.execute(
            "SELECT id FROM documents WHERE decided_action IS NULL AND status != 'FAILED' ORDER BY id")]
    finally:
        conn.close()
    for doc_id in ids:
        try:
            res = recheck_document(cfg.db_path, doc_id, user="recheck-script")
            print(f"#{doc_id}: {res['old_status']} -> {res['new_status']}")
        except ApprovalError as exc:
            print(f"#{doc_id}: skipped ({exc})")


if __name__ == "__main__":
    main()
