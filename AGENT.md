# AGENT.md -- Machine Contract & Verification Invariants

## Package Contract

- **Language & Runtime:** Python 3.10+ standard library only (`0` third-party dependencies, `0` dynamic imports).
- **Primary Exports (`monkey_digest_clinical`):**
  - `SeatWallPolicy`, `CANONICAL_SEATS`, `DEFAULT_SEAT_WRITE_ALLOWLIST`, `PolicyRule`, `PolicyQueryResult`
  - `ClinicalSlopAnalyzer`, `SlopFinding`
  - `ClinicalAuditLedger`, `AuditReceipt`, `LedgerIntegrityError`, `safe_json_loads`, `canonical_json`, `canonical_sha256`, `MAX_JSON_DEPTH` (`32`), `MAX_RECEIPT_BYTES` (`400`), `RETENTION_DAYS_HIPAA` (`2192`), `ALLOWED_AUDIT_EVENTS`, `ALLOWED_ACTOR_ROLES`
  - `render_seat_digest`, `IntegrationAdapter`, `count_words_all_three`, `DISCLAIMER`
  - `synthetic_cases`, `get_synthetic_case` (`PATIENT_SYNTH_001`..`PATIENT_SYNTH_010`)

## Hard Security & Integrity Invariants

1. **A07 Safe JSON & Payload Depth:** Shared `MAX_JSON_DEPTH = 32` is enforced fail-closed across `safe_json_loads()`, `canonical_json()`, `validate_case_payload()`, and iterative key+value clinical-note screening; `safe_json_loads()` also rejects `NaN`/`Infinity`, NUL bytes, and duplicate JSON object keys.
2. **OMNI-LEDGER-SEAM-01 Content Binding:** Every `ClinicalAuditLedger.append()` binds `content_sha256` of canonical state JSON (with configurable per-deployment `actor_salt`) and chains `prev_sha256 -> entry_sha256`. `verify_chain()` audits `sqlite_master` triggers/views and exact canonical receipt equality; `verify_state_binding()` verifies the full hash chain first before checking state binding.
3. **EXP3T Closed Zero-PHI Receipts:** Receipts serialize with canonical JSON (`sort_keys=True, separators=(",", ":"), allow_nan=False`), stay strictly `< 400` bytes, reject duplicate nonces, and enforce closed structural allowlists (`ALLOWED_AUDIT_EVENTS`, `ALLOWED_ACTOR_ROLES` or unconditionally salted 16-hex `opaque_actor_id()`, `CASE-<1..7 digits>` / `PATIENT_SYNTH_<3 digits>`, 16..32 lowercase hex `nonce`, and closed `meta` keys with `bool`, `int` `0..100000`, or closed enum values only; zero floats or arbitrary strings).
4. **EXP3R M2 Hard-Lane Alias Ban:** `SeatWallPolicy` raises `ValueError` if any alias mapping touches a hard statutory predicate axis/value.
5. **Loopback HTTP Server (`server.py`):** Refuses non-loopback bind, enforces single loopback `Host`/`Origin` (`HTTP 403`), RFC-9110 `Content-Length` + `32 KiB` cap (`HTTP 400`/`413`), and A07 JSON parsing (`HTTP 400`).

## Verification Command

```bash
PYTHONPATH=. python3 -B -W error -m unittest discover -s tests -v
```

See [README.md](README.md), [CENTAUR.md](CENTAUR.md), and [docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md).
