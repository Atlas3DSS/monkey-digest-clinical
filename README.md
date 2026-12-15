# Monkey Digest Clinical

Zero-dependency Python 3.10+ stdlib toolkit for clinical and workers'-comp workbenches (`monkey-digest-clinical/v1`). NOT medical or legal advice; clinician retains 100% clinical authority.

## Primary Credits and Prior Art

Builds on Lin Yutang (`US Pat 2,613,795`), Zhou Houkun and Shu Zhendong, Chu Bong-Foo (Cangjie `X`, 1976/1982), Forgy (1982), Bryant (1986), O'Neil (1987), Lemire et al. (2016), Sleator and Tarjan (1985), HIPAA `45 CFR 164.512(l)`/`164.502(b)`/`164.502(e)`/`164.312`/`164.316`, `42 CFR Part 2`, and DOJ `28 CFR Part 35` WCAG 2.1 AA.

## Why It Might Matter

Clinicians, nurse case managers, claims adjusters, workers, and employers share one claim under conflicting privacy rules and tight time budgets. Dropping a clinical negation, losing a lifting limit across visits, or leaking diagnosis text into employer views causes care friction and statutory privacy failures. Embedding deterministic seat walls, structural slop checks, and tamper-evident zero-PHI receipts inside an existing Python workbench might reduce review clutter and prevent cross-seat leaks with zero cloud lock-in.

## Executive Summary

### Categories

- Five canonical seats (`doctor`, `nurse`, `adjuster`, `worker`, `employer`) with HIPAA/Part-2 hard walls.
- Deterministic `0-NN` structural shape checks (`CS-01`..`CS-05`) and `<= 400w` WCAG 2.1 AA digests.
- Local SQLite `< 400 B` `content_sha256` hash-chained zero-PHI audit receipts (`A07` strict JSON).

### Verified Facts

- Pure Python 3.10+ standard library (AST-verified zero third-party or dynamic imports, zero outbound network).
- Hard-lane alias ban blocks statutory predicate aliasing while `3+1` soft triage uses Cangjie `X` abstention.
- Digests redact PII, preserve omitted HIGH alert overflow banners, and enforce `<= 400w` across all counters.

### Candidate Universals

- Seat-scoped projection plus `0-NN` negation/bleed checks catches structural leaks before human sign-off.
  - Kill condition: Unsent restrictions, Part-2/clinical terms, or negated clearances pass unflagged.

## Drop Into Your Own Workbench

```python
from monkey_digest_clinical import ClinicalAuditLedger, ClinicalSlopAnalyzer, SeatWallPolicy, render_seat_digest
safe = SeatWallPolicy().filter_case(case, seat="employer")
findings = ClinicalSlopAnalyzer().analyze(safe)
digest_md = render_seat_digest(case, seat="employer", fmt="markdown")
receipt = ClinicalAuditLedger("./audit", actor_salt=secret).append(event="view", seat="employer", actor=uid, case_ref=case["case_id"], state_obj=safe)
```

Links: [Integration Guide](docs/INTEGRATION_GUIDE.md), [CENTAUR.md](CENTAUR.md), [AGENT.md](AGENT.md), [LICENSE](LICENSE).

## What We Cannot Say

Checks inspect explicit text structure locally only; they do not verify clinical truth or replace BAAs (`45 CFR 164.502(e)`) or legal compliance (`certifies_zero_unknowns: false`). NOT medical or legal advice; clinician retains 100% clinical authority.

## Conditional-Maybe Value

Clinical and workers'-comp teams may wrap this library to enforce seat walls and catch chart contradictions locally before clinician review.
