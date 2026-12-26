"""Two-step OTP verification for updating a trusted supplier IBAN.

What it does:
- Validates a proposed new IBAN (python-stdnum + ISO 13616 check digits 02..98).
- Looks up ONLY a previously stored contact (phone or email) from trusted_suppliers.
- Generates a cryptographically random 6-digit OTP, stores ONLY a salted SHA-256 hash,
  enforces expiry (TTL) and maximum failed attempts, and updates trusted_suppliers
  atomically only once the OTP matches in constant time.
- Supports demo OTP delivery ONLY when DEMO_OTP_MODE is explicitly enabled (default OFF).

What it does NOT do:
- Does NOT send real SMS, voice calls, or emails (production must integrate a real provider).
- Does NOT accept any contact address taken from an invoice or bank-change letter.
- Does NOT store plaintext OTPs or log full IBANs in audit_log.

Important safety limits:
- In DEMO_OTP_MODE, the demo code is returned to the local caller solely for testing/demo.
- Real authentication of the CLI reviewer name (--user) is NOT performed.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from src.checks import mask_iban, normalize_iban, normalize_supplier_name, validate_iban_stdnum
from src.db import append_audit, connect, utc_now_iso


class IbanVerificationError(Exception):
    """Raised when a two-step trusted-IBAN verification request or OTP check fails."""


def _hash_otp(salt: str, otp: str) -> str:
    """Compute SHA-256 over salt:otp so plaintext OTP codes are never persisted."""
    return hashlib.sha256(f"{salt}:{otp}".encode("utf-8")).hexdigest()


def _require_non_empty(value: str, label: str) -> str:
    """Reject blank or whitespace-only user inputs."""
    cleaned = (value or "").strip()
    if not cleaned:
        raise IbanVerificationError(f"{label} is required and cannot be empty.")
    return cleaned


_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _validate_email_opt(raw: str | None) -> str | None:
    """Return stripped email if provided and structurally valid; None if blank."""
    cleaned = (raw or "").strip()
    if not cleaned:
        return None
    if not _EMAIL_RE.fullmatch(cleaned):
        raise IbanVerificationError(f"Invalid email address: {cleaned!r}.")
    return cleaned


def _validate_phone_opt(raw: str | None) -> str | None:
    """Return stripped phone if provided and contains at least 6 digits; None if blank."""
    cleaned = (raw or "").strip()
    if not cleaned:
        return None
    digits = sum(ch.isdigit() for ch in cleaned)
    if digits < 6:
        raise IbanVerificationError(f"Invalid phone number: {cleaned!r} (enter at least 6 digits).")
    return cleaned


def _pick_trusted_contact(sup_row: Any, preferred_channel: str | None = None) -> tuple[str, str]:
    """Select ONLY a contact already stored in trusted_suppliers (never from a document).

    Raises IbanVerificationError if no trusted contact exists for the requested channel
    or for the supplier at all.
    """
    phone = (sup_row["phone"] or "").strip()
    email = (sup_row["email"] or "").strip()

    if preferred_channel is not None:
        ch = preferred_channel.strip().lower()
        if ch == "both":
            if phone and email:
                return "both", f"{phone} / {email}"
            if phone:
                return "phone", phone
            if email:
                return "email", email
            raise IbanVerificationError(
                f"No trusted phone or email contact is stored for {sup_row['name']}."
            )
        if ch == "phone":
            if not phone:
                raise IbanVerificationError(
                    f"No trusted phone contact is stored for {sup_row['name']}."
                )
            return "phone", phone
        if ch == "email":
            if not email:
                raise IbanVerificationError(
                    f"No trusted email contact is stored for {sup_row['name']}."
                )
            return "email", email
        raise IbanVerificationError(f"Unsupported contact channel {preferred_channel!r}; use 'phone', 'email', or 'both'.")

    if phone:
        return "phone", phone
    if email:
        return "email", email
    raise IbanVerificationError(
        f"No trusted contact (phone or email) is stored for {sup_row['name']}. "
        "Cannot perform two-step IBAN verification without a previously known contact."
    )


def create_iban_change_challenge(
    db_path: Path,
    *,
    supplier_name: str,
    new_iban: str,
    user: str,
    note: str,
    demo_otp_mode: bool = False,
    ttl_seconds: int = 300,
    max_attempts: int = 3,
    channel: str | None = None,
    email: str | None = None,
    phone: str | None = None,
) -> dict[str, Any]:
    """Step 1: Create a pending OTP challenge to change a trusted supplier's IBAN.

    Accepts optional email and phone inputs for the OTP verification step; when omitted,
    falls back strictly to the supplier's stored trusted contact. Does NOT update
    trusted_suppliers until Step 2 verifies the 6-digit OTP. Refuses if DEMO_OTP_MODE is
    off because no real SMS/email delivery provider is configured in this local app.
    """
    requester = _require_non_empty(user, "Requester name (--user)")
    clean_note = _require_non_empty(note, "Verification note (--note)")
    clean_email = _validate_email_opt(email)
    clean_phone = _validate_phone_opt(phone)

    if not demo_otp_mode:
        raise IbanVerificationError(
            "Demo OTP mode is OFF (default). Set DEMO_OTP_MODE=true explicitly to run the "
            "local demo confirmation flow, or integrate a real out-of-band OTP provider."
        )

    ok, msg = validate_iban_stdnum(new_iban)
    if not ok:
        raise IbanVerificationError(f"Refused: new IBAN is invalid ({msg}).")

    norm_sup = normalize_supplier_name(supplier_name)
    norm_new = normalize_iban(new_iban)
    new_masked = mask_iban(norm_new)

    now_dt = datetime.now(timezone.utc)
    expires_dt = now_dt + timedelta(seconds=ttl_seconds)
    # Use CSPRNG (secrets) rather than random for OTP generation.
    otp_code = f"{secrets.randbelow(1_000_000):06d}"
    salt = secrets.token_hex(16)
    otp_hash = _hash_otp(salt, otp_code)

    conn = connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        sup = conn.execute(
            "SELECT * FROM trusted_suppliers WHERE normalized_name = ?",
            (norm_sup,),
        ).fetchone()
        if sup is None:
            raise IbanVerificationError(f"Trusted supplier {supplier_name!r} not found.")

        if clean_email or clean_phone:
            ch = (channel or "both").strip().lower()
            if ch == "phone":
                if not clean_phone:
                    raise IbanVerificationError("Phone number is required when channel is 'phone'.")
                contact_channel, trusted_contact = "phone", clean_phone
            elif ch == "email":
                if not clean_email:
                    raise IbanVerificationError("Email address is required when channel is 'email'.")
                contact_channel, trusted_contact = "email", clean_email
            elif ch == "both":
                if clean_phone and clean_email:
                    contact_channel, trusted_contact = "both", f"{clean_phone} / {clean_email}"
                elif clean_phone:
                    contact_channel, trusted_contact = "phone", clean_phone
                else:
                    contact_channel, trusted_contact = "email", clean_email
            else:
                raise IbanVerificationError(f"Unsupported contact channel {channel!r}; use 'phone', 'email', or 'both'.")
            contact_source = "user_entered"
        else:
            contact_channel, trusted_contact = _pick_trusted_contact(sup, preferred_channel=channel)
            contact_source = "trusted_suppliers"
        current_trusted = normalize_iban(sup["trusted_iban"])
        if current_trusted and norm_new == current_trusted:
            raise IbanVerificationError(
                f"Refused: new IBAN ({new_masked}) is identical to the current trusted IBAN for {sup['name']}."
            )
        old_masked = mask_iban(current_trusted) if current_trusted else "(none)"

        cur = conn.execute(
            """
            INSERT INTO iban_change_challenges (
                supplier_id, supplier_name, old_iban_masked, new_iban, new_iban_masked,
                contact_channel, trusted_contact, otp_salt, otp_hash, attempts, max_attempts,
                status, requested_by, note, demo_mode, created_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 'PENDING', ?, ?, 1, ?, ?)
            """,
            (
                sup["id"],
                sup["name"],
                old_masked,
                norm_new,
                new_masked,
                contact_channel,
                trusted_contact,
                salt,
                otp_hash,
                max_attempts,
                requester,
                clean_note,
                now_dt.isoformat(),
                expires_dt.isoformat(),
            ),
        )
        challenge_id = int(cur.lastrowid)

        append_audit(
            conn,
            document_id=None,
            event_type="IBAN_OTP_CHALLENGE_CREATED",
            approver_name=requester,
            decision="REQUEST_IBAN_CHANGE",
            override_reason=clean_note,
            details={
                "challenge_id": challenge_id,
                "supplier": sup["name"],
                "old_iban_masked": old_masked,
                "new_iban_masked": new_masked,
                "contact_channel": contact_channel,
                "contact_source": contact_source,
                "email_provided": bool(clean_email),
                "phone_provided": bool(clean_phone),
                "expires_at": expires_dt.isoformat(),
                "demo_mode": True,
            },
        )
        conn.execute("COMMIT")
        return {
            "challenge_id": challenge_id,
            "supplier": sup["name"],
            "old_iban_masked": old_masked,
            "new_iban_masked": new_masked,
            "contact_channel": contact_channel,
            "trusted_contact": trusted_contact,
            "expires_at": expires_dt.isoformat(),
            "max_attempts": max_attempts,
            "demo_mode": True,
            "demo_otp": otp_code,
        }
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def verify_iban_change_challenge(
    db_path: Path,
    *,
    challenge_id: int,
    otp: str,
    user: str,
) -> dict[str, Any]:
    """Step 2: Verify an OTP challenge and atomically update trusted_suppliers.trusted_iban.

    Enforces single-use status, TTL expiry, max attempt lockout, and constant-time hash
    comparison. Never logs the plaintext OTP or full IBAN.
    """
    verifier = _require_non_empty(user, "Verifier name (--user)")
    submitted_otp = (otp or "").strip()

    conn = connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        ch = conn.execute(
            "SELECT * FROM iban_change_challenges WHERE id = ?",
            (challenge_id,),
        ).fetchone()
        if ch is None:
            raise IbanVerificationError(f"IBAN verification challenge #{challenge_id} not found.")

        if ch["status"] != "PENDING":
            raise IbanVerificationError(
                f"Challenge #{challenge_id} is no longer active (status={ch['status']})."
            )

        now_dt = datetime.now(timezone.utc)
        expires_dt = datetime.fromisoformat(ch["expires_at"])
        if now_dt > expires_dt:
            conn.execute(
                "UPDATE iban_change_challenges SET status = 'EXPIRED' WHERE id = ?",
                (challenge_id,),
            )
            append_audit(
                conn,
                document_id=None,
                event_type="IBAN_OTP_EXPIRED",
                approver_name=verifier,
                decision="OTP_EXPIRED",
                details={"challenge_id": challenge_id, "supplier": ch["supplier_name"]},
            )
            conn.execute("COMMIT")
            raise IbanVerificationError(
                f"Challenge #{challenge_id} expired at {ch['expires_at']}. Request a new OTP."
            )

        candidate_hash = _hash_otp(ch["otp_salt"], submitted_otp)
        # Constant-time comparison avoids timing side channels on OTP checks.
        if not hmac.compare_digest(candidate_hash, ch["otp_hash"]):
            new_attempts = int(ch["attempts"]) + 1
            remaining = max(0, int(ch["max_attempts"]) - new_attempts)
            if new_attempts >= int(ch["max_attempts"]):
                conn.execute(
                    "UPDATE iban_change_challenges SET attempts = ?, status = 'LOCKED' WHERE id = ?",
                    (new_attempts, challenge_id),
                )
                append_audit(
                    conn,
                    document_id=None,
                    event_type="IBAN_OTP_LOCKED",
                    approver_name=verifier,
                    decision="OTP_LOCKED",
                    details={"challenge_id": challenge_id, "supplier": ch["supplier_name"], "attempts": new_attempts},
                )
                conn.execute("COMMIT")
                raise IbanVerificationError(
                    f"Invalid OTP. Challenge #{challenge_id} is now LOCKED after {new_attempts} failed attempt(s)."
                )
            conn.execute(
                "UPDATE iban_change_challenges SET attempts = ? WHERE id = ?",
                (new_attempts, challenge_id),
            )
            append_audit(
                conn,
                document_id=None,
                event_type="IBAN_OTP_FAILED",
                approver_name=verifier,
                decision="OTP_INVALID",
                details={"challenge_id": challenge_id, "supplier": ch["supplier_name"], "remaining_attempts": remaining},
            )
            conn.execute("COMMIT")
            raise IbanVerificationError(
                f"Invalid OTP for challenge #{challenge_id}. {remaining} attempt(s) remaining."
            )

        # OTP verified: atomically consume challenge and update trusted supplier record.
        now_iso = utc_now_iso()
        conn.execute(
            """
            UPDATE iban_change_challenges
            SET status = 'VERIFIED', verified_by = ?, verified_at = ?, attempts = attempts + 1
            WHERE id = ?
            """,
            (verifier, now_iso, challenge_id),
        )
        conn.execute(
            """
            UPDATE trusted_suppliers
            SET trusted_iban = ?, updated_at = ?, updated_by = ?, update_note = ?
            WHERE id = ?
            """,
            (ch["new_iban"], now_iso, verifier, f"OTP challenge #{challenge_id}: {ch['note']}", ch["supplier_id"]),
        )
        append_audit(
            conn,
            document_id=None,
            event_type="TRUSTED_IBAN_UPDATED",
            approver_name=verifier,
            decision="UPDATE_TRUSTED_IBAN",
            override_reason=ch["note"],
            details={
                "challenge_id": challenge_id,
                "supplier": ch["supplier_name"],
                "old_iban_masked": ch["old_iban_masked"],
                "new_iban_masked": ch["new_iban_masked"],
                "contact_channel": ch["contact_channel"],
                "otp_verified": True,
            },
        )
        conn.execute("COMMIT")
        return {
            "challenge_id": challenge_id,
            "supplier": ch["supplier_name"],
            "old_iban_masked": ch["old_iban_masked"],
            "new_iban_masked": ch["new_iban_masked"],
            "verified_by": verifier,
            "verified_at": now_iso,
        }
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def get_iban_challenge(db_path: Path, challenge_id: int) -> dict[str, Any] | None:
    """Return safe display metadata for one OTP challenge (never exposes hash, salt, or raw IBAN)."""
    conn = connect(db_path)
    try:
        row = conn.execute(
            """
            SELECT id, supplier_name, old_iban_masked, new_iban_masked,
                   contact_channel, trusted_contact, attempts, max_attempts,
                   status, requested_by, verified_by, note, demo_mode,
                   created_at, expires_at, verified_at
            FROM iban_change_challenges
            WHERE id = ?
            """,
            (challenge_id,),
        ).fetchone()
        if row is None:
            return None
        data = dict(row)
        data["remaining_attempts"] = max(0, int(data["max_attempts"]) - int(data["attempts"]))
        return data
    finally:
        conn.close()
