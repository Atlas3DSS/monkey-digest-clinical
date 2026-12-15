# Integration Guide: Wrapping `monkey-digest-clinical` Inside Your Own Workbench

`monkey-digest-clinical` is a zero-dependency, pure Python 3.10+ standard-library package built to be wrapped by an existing clinical or workers'-compensation application. It does not require adopting a new web framework, database, or cloud vendor.

> NOT medical or legal advice; clinician retains 100% clinical authority. `certifies_zero_unknowns: false`.

## 1. Design Principle: Library First, Zero Lock-In

Your workbench owns authentication, UI layout, user workflows, and storage. `monkey-digest-clinical` supplies four independent building blocks you can adopt individually or together:

1. `SeatWallPolicy` (`monkey_digest_clinical.seat_wall`) for HIPAA `45 CFR 164.512(l)`, `164.502(b)`, and `42 CFR Part 2` minimum-necessary projections, server-side per-seat write allowlists, and sandbox de-identification/redaction checks.
2. `ClinicalSlopAnalyzer` (`monkey_digest_clinical.slop_detector`) for deterministic `0-NN` structural failure-shape checks (`CS-01`..`CS-05`).
3. `render_seat_digest` (`monkey_digest_clinical.digest`) for seat-scoped `<= 400`-word Markdown, JSON, or standalone zero-CDN WCAG 2.1 AA HTML digests plus 3 targeted verification questions.
4. `ClinicalAuditLedger` (`monkey_digest_clinical.ledger`) for local tamper-evident `content_sha256`-bound, hash-chained, `< 400 B` zero-PHI audit receipts (`45 CFR 164.312(b)/(c)` & `164.316`).

## 2. Five-Line Embed Pattern (Any Python App)

```python
from monkey_digest_clinical import ClinicalAuditLedger, ClinicalSlopAnalyzer, SeatWallPolicy, render_seat_digest

policy = SeatWallPolicy()
safe_slice = policy.filter_case(case_dict, seat="employer")
findings = ClinicalSlopAnalyzer().analyze(safe_slice)
digest_md = render_seat_digest(case_dict, seat="employer", fmt="markdown")
receipt = ClinicalAuditLedger("./local_audit").append(event="digest_viewed", seat="employer", actor=user_sub, case_ref=case_dict["case_id"], state_obj=safe_slice)
```

## 3. Framework Patterns

### A. Existing Web Dashboard (Streamlit, Flask, FastAPI, Django)

- Call `policy.filter_case(case_dict, seat)` at the data-access boundary before any template or UI component renders.
- Before persisting a record mutation from a seat, call `blocked = policy.check_write(seat, before_record, after_record)` and reject non-empty `blocked` keys server-side.
- Before accepting text on demo/synthetic sandboxes, call `hits = policy.check_deidentification(user_text)` and refuse inputs with non-empty `hits`.
- Parse untrusted JSON with `safe_json_loads(raw_text)` to enforce shared nesting depth `<= 32` (`MAX_JSON_DEPTH`) and reject `NaN`/`Infinity`, NUL bytes, and duplicate keys.
- Audit receipts use a strict closed zero-PHI allowlist: `event` must be in `ALLOWED_AUDIT_EVENTS`, `case_ref` must match `CASE-<1..7 digits>` or `PATIENT_SYNTH_<3 digits>`, `nonce` (if supplied) must be 16..32 lowercase hex chars with `< 8` consecutive digits, `actor` must be in `ALLOWED_ACTOR_ROLES` or is unconditionally salted and hashed via `opaque_actor_id()`, and `meta` permits only closed allowlisted keys with `bool`, `int` in `[0, 100000]`, or closed enum values (no floats or free-form strings).
- In production deployments, pass a secret per-deployment `actor_salt` (from your secret manager or environment, not the public default `"mdc-actor-v1"`) into `ClinicalAuditLedger(..., actor_salt=...)` so opaque actor digests cannot be offline-reversed against known institutional usernames.
- Persist the latest `tip_sha256` and `entries_verified` count out-of-band and pass `expected_tip_sha256` and `min_entries` to `verify_chain()` / `verify_state_binding()` to detect silent SQLite tail truncation.

### B. Implementing `IntegrationAdapter`

Any host application can satisfy the structural `IntegrationAdapter` protocol without subclassing:

```python
from monkey_digest_clinical import ClinicalAuditLedger, IntegrationAdapter, SeatWallPolicy, render_seat_digest

class WorkbenchBridge:
    def __init__(self, store, ledger_dir: str):
        self.store = store
        self.policy = SeatWallPolicy()
        self.ledger = ClinicalAuditLedger(ledger_dir)

    def load_case(self, case_id: str) -> dict:
        return self.store.get_case(case_id)

    def emit_audit(self, event: str, seat: str, case_id: str, state_obj) -> dict:
        rcpt = self.ledger.append(event=event, seat=seat, actor="session-actor", case_ref=case_id, state_obj=state_obj)
        return rcpt.to_dict()

    def render_digest(self, case_id: str, seat: str, fmt: str = "markdown") -> str:
        return render_seat_digest(self.load_case(case_id), seat=seat, fmt=fmt, policy=self.policy)

assert isinstance(WorkbenchBridge(store=None, ledger_dir="/tmp/demo"), IntegrationAdapter)
```

## 4. Customizing Seat Rules Without Weakening Statutory Walls

`SeatWallPolicy` separates rules into two lanes (`EXP3R M2`):

- **Hard lane (`HARD`):** Non-paginated statutory rules (`45 CFR 164.512(l)`, `164.502(b)`, `164.312(a)`). Alias expansion is strictly forbidden (`ValueError` raised at initialization if any alias touches a hard predicate).
- **Soft lane (`SOFT`):** Operational triage cards bounded by a `3+1` window with causal Zhou/Shu decayed frequency + MTF ordering and explicit Cangjie `X` abstention when no soft rule matches.

## 5. What We Cannot Say

- Wrapping this library does not replace HIPAA legal counsel, signed Business Associate Agreements (`45 CFR 164.502(e)`), institutional risk analysis (`45 CFR 164.308`), `42 CFR Part 2` consent governance, or clinician review of original medical charts.
- Deterministic `0-NN` rules catch explicit structural contradictions and negations; implicit semantic ambiguity still requires human clinical judgment (`certifies_zero_unknowns: false`).
