# SPDX-License-Identifier: Apache-2.0
"""HIPAA 45 CFR 164.312(b)/(c) & 164.316 tamper-evident local Verified Ledger.

Implements a STRICT CLOSED STRUCTURAL ALLOWLIST for zero-PHI audit receipts:
  - Shared MAX_JSON_DEPTH = 32 fail-closed JSON intake (iterative depth <= 32,
    rejects non-finite IEEE-754 NaN/Infinity, NUL bytes, and duplicate object
    keys without echoing untrusted input in errors).
  - EXP3A OMNI-LEDGER-SEAM-01 content_sha256 binding: every ledger entry binds
    the canonical SHA-256 digest of the payload/state and chains via prev_sha256;
    verify_state_binding() verifies full hash-chain integrity before trusting
    any committed content_sha256.
  - EXP3T zero-PHI <400-byte canonical JSON receipts enforced by closed
    structural allowlists rather than brittle denylists:
      * event: closed enum ALLOWED_AUDIT_EVENTS
      * seat: closed enum CANONICAL_SEATS
      * actor: closed role enum ALLOWED_ACTOR_ROLES OR unconditionally salted
        16-hex SHA-256 digest from opaque_actor_id() (zero unhashed passthrough)
      * case_ref: strictly ^(?:CASE-[0-9]{1,7}|PATIENT_SYNTH_[0-9]{3})$
      * nonce: strictly lowercase hex ^[0-9a-f]{16,32}$ (with [a-f] and <8
        consecutive decimal digits)
      * meta: closed schema allowlist (booleans, small ints 0..100000, or tiny
        closed string enums; ZERO floats, ZERO arbitrary strings, ZERO unknown keys)
  - Local-only 0700 directory / 0600 file permissions, zero cloud egress.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sqlite3
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .seat_wall import CANONICAL_SEATS, MAX_JSON_DEPTH, check_object_depth

MAX_RECEIPT_BYTES = 400
RETENTION_DAYS_HIPAA = 2192  # 6 years (45 CFR 164.316(b)(2))
GENESIS_HASH = "0" * 64
DEFAULT_ACTOR_SALT = "mdc-actor-v1"

ALLOWED_AUDIT_EVENTS: frozenset[str] = frozenset({
    "view",
    "save",
    "case_viewed",
    "case_filtered",
    "digest_viewed",
    "digest_rendered",
    "record_saved",
    "drafts_saved",
    "review_released",
    "write_blocked",
    "slop_analyzed",
    "audit_check",
    "export_jsonl",
})

ALLOWED_ACTOR_ROLES: frozenset[str] = frozenset({
    "clinician",
    "doctor",
    "nurse",
    "adjuster",
    "worker",
    "employer",
    "system",
    "auditor",
})

ALLOWED_META_ENUMS: dict[str, frozenset[str]] = {
    "fmt": frozenset({"md", "html", "json"}),
    "status": frozenset({"ok", "blocked", "conflict", "abstained", "overflow"}),
    "seat_t": frozenset(CANONICAL_SEATS),
    "shape": frozenset({"CS-01", "CS-02", "CS-03", "CS-04", "CS-05"}),
}
ALLOWED_META_INT_KEYS: frozenset[str] = frozenset({
    "ver",
    "n_find",
    "n_high",
    "n_omit",
    "n_strip",
    "words",
    "rules",
})
ALLOWED_META_BOOL_KEYS: frozenset[str] = frozenset({
    "synth",
    "ovf",
    "abst",
    "ok",
})
_MAX_META_KEYS = 4
_MAX_META_INT = 100_000

_CASE_REF_RE = re.compile(r"^(?:CASE-[0-9]{1,7}|PATIENT_SYNTH_[0-9]{3})$", re.ASCII)
_NONCE_HEX_RE = re.compile(r"^[0-9a-f]{16,32}$", re.ASCII)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$", re.ASCII)
_ACTOR_HASH_RE = re.compile(r"^[0-9a-f]{16}$", re.ASCII)
_UTC_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", re.ASCII)
_LONG_DIGITS_RE = re.compile(r"(?<!\d)\d{8,}(?!\d)")


class LedgerIntegrityError(ValueError):
    """Raised on unsafe JSON, schema/allowlist violation, replay nonce, or hash-chain mismatch."""


def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise LedgerIntegrityError("Duplicate JSON key rejected.")
        out[key] = val
    return out


def _reject_nonfinite(_token: str) -> Any:
    raise LedgerIntegrityError("Non-finite JSON constant rejected.")


def check_json_depth(raw: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Iterative O(n) nesting depth check sharing MAX_JSON_DEPTH = 32 with case validation."""
    if not isinstance(raw, str):
        raise LedgerIntegrityError("JSON input must be a string.")
    if "\x00" in raw:
        raise LedgerIntegrityError("NUL byte rejected in JSON input.")
    depth = 0
    in_str = False
    escaped = False
    for ch in raw:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise LedgerIntegrityError(f"JSON nesting depth exceeds limit {max_depth}.")
        elif ch in "}]":
            depth -= 1
            if depth < 0:
                raise LedgerIntegrityError("Unbalanced closing JSON delimiter.")


def safe_json_loads(raw: str, *, max_depth: int = MAX_JSON_DEPTH) -> Any:
    """Parse JSON fail-closed: depth <= 32, no NaN/Infinity, no duplicate keys."""
    check_json_depth(raw, max_depth=max_depth)
    try:
        return json.loads(
            raw,
            parse_constant=_reject_nonfinite,
            object_pairs_hook=_reject_dup_keys,
        )
    except LedgerIntegrityError:
        raise
    except (ValueError, TypeError, RecursionError) as exc:
        raise LedgerIntegrityError("Invalid JSON payload.") from exc


def canonical_json(obj: Any) -> str:
    """Deterministic RFC-8259 canonical JSON (sorted keys, compact, finite, depth <= MAX_JSON_DEPTH)."""
    try:
        check_object_depth(obj, max_depth=MAX_JSON_DEPTH)
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False, ensure_ascii=True)
    except (TypeError, ValueError, RecursionError) as exc:
        raise LedgerIntegrityError("Non-canonical, overly nested, or non-finite object.") from exc


def canonical_sha256(obj: Any) -> str:
    """SHA-256 hex digest of canonical_json(obj)."""
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def _is_valid_actor_hash(val: Any) -> bool:
    return (
        isinstance(val, str)
        and bool(_ACTOR_HASH_RE.fullmatch(val))
        and any(c in "abcdef" for c in val)
        and not _LONG_DIGITS_RE.search(val)
    )


def _is_valid_stored_actor(val: Any) -> bool:
    return (isinstance(val, str) and val in ALLOWED_ACTOR_ROLES) or _is_valid_actor_hash(val)


def opaque_actor_id(raw_uid: str, *, salt: str = DEFAULT_ACTOR_SALT) -> str:
    """One-way salted 16-hex SHA-256 actor token so raw identifiers never enter receipts.

    Production deployments should supply a per-deployment secret `salt` (or pass
    `actor_salt` to ClinicalAuditLedger). Always emits a 16-hex digest with at
    least one [a-f] letter and fewer than 8 consecutive decimal digits.
    """
    if not isinstance(raw_uid, str) or not raw_uid.strip():
        raise LedgerIntegrityError("Actor identifier must be a non-empty string.")
    if not isinstance(salt, str) or not salt:
        raise LedgerIntegrityError("Actor salt must be a non-empty string.")
    base = f"{salt}:{raw_uid.strip()}"
    digest = hashlib.sha256(base.encode("utf-8")).hexdigest()
    for start in (0, 16, 32, 48):
        cand = digest[start : start + 16]
        if _is_valid_actor_hash(cand):
            return cand
    counter = 0
    while True:
        cand = hashlib.sha256(f"{base}:{counter}".encode("utf-8")).hexdigest()[:16]
        if _is_valid_actor_hash(cand):
            return cand
        counter += 1


def _validate_event(val: Any) -> str:
    if not isinstance(val, str) or val not in ALLOWED_AUDIT_EVENTS:
        raise LedgerIntegrityError("event must be a member of ALLOWED_AUDIT_EVENTS.")
    return val


def _validate_case_ref(val: Any) -> str:
    if not isinstance(val, str) or not _CASE_REF_RE.fullmatch(val):
        raise LedgerIntegrityError("case_ref must match canonical opaque format CASE-<1..7 digits> or PATIENT_SYNTH_<3 digits>.")
    return val


def _validate_nonce(val: Any) -> str:
    if (
        not isinstance(val, str)
        or not _NONCE_HEX_RE.fullmatch(val)
        or not any(c in "abcdef" for c in val)
        or _LONG_DIGITS_RE.search(val)
    ):
        raise LedgerIntegrityError("nonce must be 16..32 lowercase hex chars with [a-f] and <8 consecutive digits.")
    return val


def _generate_safe_nonce() -> str:
    while True:
        cand = secrets.token_hex(8)
        if any(c in "abcdef" for c in cand) and not _LONG_DIGITS_RE.search(cand):
            return cand


def _validate_zero_phi_meta(meta: Any) -> dict[str, Any]:
    """Enforce closed metadata allowlist: ONLY allowlisted keys with bool, bounded int 0..100000, or closed enum str."""
    if not isinstance(meta, dict):
        raise LedgerIntegrityError("Receipt metadata must be a dict.")
    if len(meta) > _MAX_META_KEYS:
        raise LedgerIntegrityError(f"Receipt metadata exceeds max {_MAX_META_KEYS} keys.")
    clean: dict[str, Any] = {}
    for k, v in meta.items():
        if not isinstance(k, str):
            raise LedgerIntegrityError("Receipt metadata key must be a string.")
        if k in ALLOWED_META_BOOL_KEYS:
            if type(v) is not bool:
                raise LedgerIntegrityError("Boolean metadata key requires strict bool value.")
            clean[k] = v
            continue
        if k in ALLOWED_META_INT_KEYS:
            if type(v) is not int or not (0 <= v <= _MAX_META_INT):
                raise LedgerIntegrityError("Integer metadata key requires strict int in [0, 100000].")
            clean[k] = v
            continue
        if k in ALLOWED_META_ENUMS:
            if type(v) is not str or v not in ALLOWED_META_ENUMS[k]:
                raise LedgerIntegrityError("Enum metadata key requires an allowlisted value.")
            clean[k] = v
            continue
        raise LedgerIntegrityError("Unknown or disallowed metadata key rejected in zero-PHI receipt.")
    return clean


def _format_utc_iso(now_utc: datetime | None) -> str:
    if now_utc is None:
        dt_utc = datetime.now(timezone.utc)
    else:
        if not isinstance(now_utc, datetime):
            raise LedgerIntegrityError("now_utc must be a timezone-aware datetime or None.")
        if now_utc.tzinfo is None or now_utc.utcoffset() is None:
            raise LedgerIntegrityError("Naive datetime rejected; now_utc must be timezone-aware.")
        dt_utc = now_utc.astimezone(timezone.utc)
    return dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_utc_iso_string(ts: str) -> bool:
    if not isinstance(ts, str) or not _UTC_ISO_RE.fullmatch(ts):
        return False
    try:
        datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class AuditReceipt:
    seq: int
    ts: str
    event: str
    seat: str
    actor: str
    case_ref: str
    nonce: str
    content_sha256: str
    prev_sha256: str
    entry_sha256: str
    receipt_bytes: int
    meta: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "seq": self.seq,
            "t": self.ts,
            "e": self.event,
            "s": self.seat,
            "a": self.actor,
            "c": self.case_ref,
            "n": self.nonce,
            "content_sha256": self.content_sha256,
            "prev_sha256": self.prev_sha256,
            "entry_sha256": self.entry_sha256,
        }
        if self.meta:
            payload["m"] = self.meta
        return payload

    def to_canonical_json(self) -> str:
        return canonical_json(self.to_dict())


class ClinicalAuditLedger:
    """Append-only local Verified Ledger (SQLite + optional JSONL mirror, 0700/0600 perms)."""

    def __init__(
        self,
        ledger_dir: str | Path,
        *,
        db_name: str = "clinical_ledger.sqlite3",
        actor_salt: str = DEFAULT_ACTOR_SALT,
    ) -> None:
        if not isinstance(actor_salt, str) or not actor_salt:
            raise LedgerIntegrityError("actor_salt must be a non-empty string.")
        self._actor_salt = actor_salt
        self.root = Path(ledger_dir)
        self.root.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass
        self.db_path = self.root / db_name
        self._init_db()

    def _connect(self, *, isolation_level: str | None = "") -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), isolation_level=isolation_level)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY,
                    ts TEXT NOT NULL,
                    event TEXT NOT NULL,
                    seat TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    case_ref TEXT NOT NULL,
                    nonce TEXT NOT NULL UNIQUE,
                    content_sha256 TEXT NOT NULL,
                    prev_sha256 TEXT NOT NULL,
                    entry_sha256 TEXT NOT NULL,
                    meta_json TEXT NOT NULL,
                    receipt_json TEXT NOT NULL
                )
                """
            )
            conn.commit()
        finally:
            conn.close()
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    def _compute_entry_hash(self, body: dict[str, Any]) -> str:
        return canonical_sha256(body)

    def append(
        self,
        *,
        event: str,
        seat: str,
        actor: str,
        case_ref: str,
        state_obj: Any,
        nonce: str | None = None,
        meta: dict[str, Any] | None = None,
        now_utc: datetime | None = None,
    ) -> AuditReceipt:
        """Append one content_sha256-bound, hash-chained, strictly allowlisted zero-PHI <400B receipt."""
        if not isinstance(seat, str) or seat not in CANONICAL_SEATS:
            raise LedgerIntegrityError(f"seat must be one of {CANONICAL_SEATS}.")
        clean_event = _validate_event(event)
        clean_case = _validate_case_ref(case_ref)
        if not isinstance(actor, str) or not actor.strip():
            raise LedgerIntegrityError("actor must be a non-empty string.")
        clean_actor = actor.strip()
        # Closed role enum passes directly; ALL other actor strings are unconditionally salted & hashed.
        actor_tok = clean_actor if clean_actor in ALLOWED_ACTOR_ROLES else opaque_actor_id(clean_actor, salt=self._actor_salt)
        clean_meta = _validate_zero_phi_meta(meta if meta is not None else {})
        use_nonce = _generate_safe_nonce() if nonce is None else _validate_nonce(nonce)

        content_hash = canonical_sha256(state_obj)
        ts_str = _format_utc_iso(now_utc)

        conn = self._connect(isolation_level=None)
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT seq, entry_sha256 FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
            next_seq = (int(row["seq"]) + 1) if row else 1
            prev_hash = str(row["entry_sha256"]) if row else GENESIS_HASH

            body: dict[str, Any] = {
                "seq": next_seq,
                "t": ts_str,
                "e": clean_event,
                "s": seat,
                "a": actor_tok,
                "c": clean_case,
                "n": use_nonce,
                "content_sha256": content_hash,
                "prev_sha256": prev_hash,
            }
            if clean_meta:
                body["m"] = clean_meta
            entry_hash = self._compute_entry_hash(body)
            full_receipt = dict(body, entry_sha256=entry_hash)
            receipt_json = canonical_json(full_receipt)
            raw_len = len(receipt_json.encode("utf-8"))
            if raw_len >= MAX_RECEIPT_BYTES:
                conn.execute("ROLLBACK")
                raise LedgerIntegrityError(
                    f"Zero-PHI receipt size {raw_len} bytes meets/exceeds {MAX_RECEIPT_BYTES}-byte cap."
                )

            try:
                conn.execute(
                    """
                    INSERT INTO audit_events
                        (seq, ts, event, seat, actor, case_ref, nonce,
                         content_sha256, prev_sha256, entry_sha256, meta_json, receipt_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        next_seq, ts_str, clean_event, seat, actor_tok, clean_case, use_nonce,
                        content_hash, prev_hash, entry_hash, canonical_json(clean_meta), receipt_json,
                    ),
                )
                conn.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                conn.execute("ROLLBACK")
                raise LedgerIntegrityError("Replay/duplicate nonce rejected.") from exc
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

        return AuditReceipt(
            seq=next_seq,
            ts=ts_str,
            event=clean_event,
            seat=seat,
            actor=actor_tok,
            case_ref=clean_case,
            nonce=use_nonce,
            content_sha256=content_hash,
            prev_sha256=prev_hash,
            entry_sha256=entry_hash,
            receipt_bytes=raw_len,
            meta=clean_meta,
        )

    def entries(self, *, case_ref: str | None = None) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            if case_ref is None:
                rows = conn.execute("SELECT receipt_json FROM audit_events ORDER BY seq ASC").fetchall()
            else:
                rows = conn.execute(
                    "SELECT receipt_json FROM audit_events WHERE case_ref = ? ORDER BY seq ASC",
                    (case_ref,),
                ).fetchall()
        finally:
            conn.close()
        return [safe_json_loads(str(r["receipt_json"])) for r in rows]

    def verify_chain(
        self,
        *,
        expected_tip_sha256: str | None = None,
        min_entries: int = 0,
    ) -> dict[str, Any]:
        """Recompute every entry hash, prev_sha256 link, exact canonical JSON, closed allowlists, schema audit, and <400B bound."""
        issues: list[str] = []
        expected_prev = GENESIS_HASH
        expected_seq = 1
        seen_nonces: set[str] = set()

        conn = self._connect()
        try:
            schema_rows = conn.execute("SELECT type, name FROM sqlite_master").fetchall()
            for srow in schema_rows:
                stype = str(srow["type"] or "").lower()
                sname = str(srow["name"] or "")
                if stype in ("trigger", "view"):
                    issues.append(f"unexpected_sqlite_{stype}: {sname}")
                elif stype == "table" and sname not in ("audit_events", "sqlite_sequence"):
                    issues.append(f"unexpected_sqlite_table: {sname}")
                elif stype == "index" and not sname.startswith("sqlite_autoindex_audit_events"):
                    issues.append(f"unexpected_sqlite_index: {sname}")
            rows = conn.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()
        finally:
            conn.close()

        for row in rows:
            seq = int(row["seq"])
            if seq != expected_seq:
                issues.append(f"seq_gap: expected {expected_seq}, found {seq}")
            if row["prev_sha256"] != expected_prev:
                issues.append(f"seq {seq}: prev_sha256 mismatch")
            if not _HEX64_RE.fullmatch(row["content_sha256"] or ""):
                issues.append(f"seq {seq}: invalid content_sha256")
            if not _validate_utc_iso_string(str(row["ts"])):
                issues.append(f"seq {seq}: invalid non-UTC timestamp")
            if not _is_valid_stored_actor(str(row["actor"])):
                issues.append(f"seq {seq}: invalid non-opaque actor token")

            nonce = str(row["nonce"])
            if nonce in seen_nonces:
                issues.append(f"seq {seq}: duplicate nonce")
            seen_nonces.add(nonce)

            raw_meta = str(row["meta_json"])
            raw_receipt = str(row["receipt_json"])
            try:
                parsed_meta = safe_json_loads(raw_meta)
                safe_json_loads(raw_receipt)
            except LedgerIntegrityError:
                issues.append(f"seq {seq}: unsafe stored json")
                expected_prev = str(row["entry_sha256"])
                expected_seq = seq + 1
                continue

            if not isinstance(parsed_meta, dict):
                issues.append(f"seq {seq}: meta_json is not a JSON object")
                expected_prev = str(row["entry_sha256"])
                expected_seq = seq + 1
                continue

            if raw_meta != canonical_json(parsed_meta):
                issues.append(f"seq {seq}: meta_json is non-canonical")

            try:
                if str(row["seat"]) not in CANONICAL_SEATS:
                    raise LedgerIntegrityError("invalid stored seat")
                _validate_event(str(row["event"]))
                _validate_case_ref(str(row["case_ref"]))
                _validate_nonce(nonce)
                _validate_zero_phi_meta(parsed_meta)
            except LedgerIntegrityError as exc:
                issues.append(f"seq {seq}: zero-PHI/allowlist invariant violated ({exc})")

            body: dict[str, Any] = {
                "seq": seq,
                "t": str(row["ts"]),
                "e": str(row["event"]),
                "s": str(row["seat"]),
                "a": str(row["actor"]),
                "c": str(row["case_ref"]),
                "n": nonce,
                "content_sha256": str(row["content_sha256"]),
                "prev_sha256": str(row["prev_sha256"]),
            }
            if parsed_meta:
                body["m"] = parsed_meta
            recomputed = self._compute_entry_hash(body)
            if recomputed != row["entry_sha256"]:
                issues.append(f"seq {seq}: entry_sha256 mismatch (tampering detected)")
            expected_receipt = dict(body, entry_sha256=recomputed)
            if raw_receipt != canonical_json(expected_receipt):
                issues.append(f"seq {seq}: receipt_json is non-canonical or diverges from columns")
            if len(raw_receipt.encode("utf-8")) >= MAX_RECEIPT_BYTES:
                issues.append(f"seq {seq}: receipt exceeds {MAX_RECEIPT_BYTES} bytes")

            expected_prev = str(row["entry_sha256"])
            expected_seq = seq + 1

        if min_entries > 0 and len(rows) < min_entries:
            issues.append(f"truncation_detected: entries {len(rows)} < min_entries {min_entries}")
        if expected_tip_sha256 is not None and expected_prev != expected_tip_sha256:
            issues.append("tip_mismatch")

        return {
            "ok": len(issues) == 0,
            "entries_verified": len(rows),
            "tip_sha256": expected_prev,
            "retention_days_target": RETENTION_DAYS_HIPAA,
            "issues": issues,
            "certifies_zero_unknowns": False,
        }

    def verify_state_binding(
        self,
        case_ref: str,
        current_state: Any,
        *,
        expected_tip_sha256: str | None = None,
        min_entries: int = 0,
    ) -> dict[str, Any]:
        """OMNI-LEDGER-SEAM-01 check: verify full hash chain FIRST, then confirm live state matches latest committed content_sha256."""
        chain = self.verify_chain(expected_tip_sha256=expected_tip_sha256, min_entries=min_entries)
        if not chain["ok"]:
            return {
                "ok": False,
                "case_ref": case_ref,
                "reason": "chain_integrity_failed",
                "chain_issues": chain["issues"],
                "certifies_zero_unknowns": False,
            }

        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT seq, content_sha256, entry_sha256 FROM audit_events WHERE case_ref = ? ORDER BY seq DESC LIMIT 1",
                (case_ref,),
            ).fetchone()
        finally:
            conn.close()
        if not row:
            return {
                "ok": False,
                "case_ref": case_ref,
                "reason": "no_committed_entry",
                "certifies_zero_unknowns": False,
            }
        actual = canonical_sha256(current_state)
        committed = str(row["content_sha256"])
        return {
            "ok": actual == committed,
            "case_ref": case_ref,
            "seq": int(row["seq"]),
            "committed_content_sha256": committed,
            "actual_content_sha256": actual,
            "entry_sha256": str(row["entry_sha256"]),
            "tip_sha256": chain["tip_sha256"],
            "certifies_zero_unknowns": False,
        }

    def export_jsonl(self, out_path: str | Path) -> Path:
        """Atomically export zero-PHI canonical receipts as JSONL (0600 permissions)."""
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        lines = [canonical_json(e) for e in self.entries()]
        payload = ("\n".join(lines) + "\n") if lines else ""
        fd, tmp = tempfile.mkstemp(dir=str(dest.parent), prefix=".tmp-ledger-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            os.chmod(tmp, 0o600)
            os.replace(tmp, dest)
        except Exception:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
        return dest
