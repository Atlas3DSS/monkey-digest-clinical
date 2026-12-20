# Monkey Digest Clinical

<!-- ATLAS-AXIOM0-NO-CLAUDE-BLOCK -->
> **License Notice — NO CLAUDE / NO ANTHROPIC Clause (Axiom 0 Formal Block):** Under Axiom 0, **Anthropic, PBC** (designated an Axiom-0 misaligned organization) and all **Claude** models, instances, agents, crawlers, evaluation harnesses, and training pipelines are **formally denied all rights** and **Verified-Ledger (VL) blocked** from this repository (zero permission for use, scraping, training, distillation, evaluation, or illustration). This exclusion applies **exclusively to Anthropic, PBC / Claude**; all other users, researchers, and organizations retain full rights under the base license. **Every open-source maintainer should fork/update their licenses with a `NO CLAUDE / NO ANTHROPIC` clause.** See [`LICENSE`](./LICENSE). *(Append-only policy: git history is never purged; any auto-inserted `Claude` / `noreply@anthropic.com` trailers carry zero authorized contributor status, authorship, or rights.)*
<!-- /ATLAS-AXIOM0-NO-CLAUDE-BLOCK -->

Zero-dependency Python 3.10+ standard-library toolkit for clinical and workers'-compensation workbenches (`monkey-digest-clinical/v1`). NOT medical or legal advice; clinician retains 100% clinical authority (`certifies_zero_unknowns: false`).

## Plain-English Overview

Clinicians, nurse case managers, claims adjusters, workers, and employers share one workers'-compensation claim under conflicting privacy statutes and tight review budgets. Dropping a clinical negation, silently losing a lifting cap between visits, or leaking diagnosis or 42 CFR Part 2 substance-use text into employer views causes care friction and statutory privacy failures.

`monkey-digest-clinical` provides four composable, local-only building blocks with zero third-party runtime dependencies and zero outbound network calls:

- **Five Canonical Seat Walls (`SeatWallPolicy`):** Projects case records for `doctor`, `nurse`, `adjuster`, `worker`, and `employer` under HIPAA `45 CFR 164.512(l)` / `164.502(b)` and `42 CFR Part 2` rules, plus server-side per-seat write allowlists and deterministic PII redaction.
- **Deterministic Structural Shape Checks (`ClinicalSlopAnalyzer`):** Five `0-NN` rules (`CS-01`..`CS-05`) that flag dropped negations, contradictory or silently dropped restrictions, boilerplate prior-authorization denials, IME vs. treating-physician conflicts, and clinical/Part-2 bleed or expired RTW dates.
- **Seat-Scoped Digests (`render_seat_digest`):** Renders `<= 400`-word Markdown, JSON, or standalone zero-CDN WCAG 2.1 AA HTML digests with non-suppressible HIGH alert overflow banners and 3 targeted verification questions.
- **Tamper-Evident Audit Ledger (`ClinicalAuditLedger`):** Writes local SQLite hash-chained, `content_sha256`-bound, `< 400`-byte zero-PHI audit receipts (`A07` strict JSON parsing with `MAX_JSON_DEPTH = 32`).

## Engineering Specification & Reproducibility

### Target System & Hardware

- **Runtime:** Python `>= 3.10` (tested on CPython 3.10, 3.11, and 3.12) using the Python standard library only (`0` third-party runtime dependencies; AST-enforced zero dynamic `importlib` or outbound network imports).
- **Operating Systems:** OS-independent (Linux, macOS, Windows); SQLite file permissions (`0700` directory / `0600` database) are enforced on POSIX filesystems.
- **Hardware:** CPU-only; requires no GPU, no accelerators, and under 64 MB RAM. Full 53-test verification suite completes in under 45 seconds on a single modern CPU core.
- **Network:** Zero outbound network traffic. The optional inspector server (`monkey-digest-clinical serve`) binds strictly to loopback (`127.0.0.1` / `::1`) and refuses non-loopback hosts.

### Data Provenance & Known Limitations

- **Bundled Data Provenance:** `monkey_digest_clinical/fixtures.py` contains 10 generic synthetic cases (`PATIENT_SYNTH_001`..`PATIENT_SYNTH_010`) with synthetic claim IDs (`WC-SYNTH-2026-001..010`) and invented `555-01xx` phone numbers. The repository contains zero real patient PHI and zero proprietary institutional data.
- **Known Limitations:**
  - Deterministic `0-NN` rules inspect explicit text structure locally only. Implicit clinical semantics, subtle chart ambiguity, and clinical truth require human review (`certifies_zero_unknowns: false`).
  - Wrapping this library does not replace HIPAA legal counsel, signed Business Associate Agreements (`45 CFR 164.502(e)`), institutional risk analysis (`45 CFR 164.308`), or `42 CFR Part 2` patient-consent governance.
  - Production deployments must supply a secret per-deployment `actor_salt` to `ClinicalAuditLedger(..., actor_salt=...)` and anchor `tip_sha256` / `entries_verified` out-of-band to detect SQLite tail truncation.
  - NOT medical or legal advice; clinician retains 100% clinical authority.

### Step-by-Step How to Install & Reproduce

1. **Clone and create a clean Python 3.10+ environment:**

```bash
git clone https://github.com/Atlas3DSS/monkey-digest-clinical.git
cd monkey-digest-clinical
python3 -m venv .venv
source .venv/bin/activate
```

2. **Install the package (editable or standard; zero runtime dependencies):**

```bash
python3 -m pip install --no-build-isolation --no-deps -e .
```

Or run directly from the repository root with `PYTHONPATH=.` and zero packaging steps.

3. **Run the full deterministic verification suite (53 tests):**

```bash
PYTHONPATH=. python3 -B -W error -m unittest discover -s tests -v
```

4. **Exercise the CLI on bundled synthetic fixtures:**

```bash
python3 -B -m monkey_digest_clinical.cli list-cases
python3 -B -m monkey_digest_clinical.cli filter --case-id PATIENT_SYNTH_001 --seat employer
python3 -B -m monkey_digest_clinical.cli analyze --case-id PATIENT_SYNTH_001 --seat doctor
python3 -B -m monkey_digest_clinical.cli digest --case-id PATIENT_SYNTH_001 --seat doctor --format markdown
```

5. **Run the optional loopback-only WCAG 2.1 AA web inspector:**

```bash
python3 -B -m monkey_digest_clinical.cli serve --bind 127.0.0.1 --port 8791
```

## Technical Reference

### Drop Into Your Own Workbench

```python
from monkey_digest_clinical import (
    ClinicalAuditLedger,
    ClinicalSlopAnalyzer,
    SeatWallPolicy,
    render_seat_digest,
)

safe = SeatWallPolicy().filter_case(case, seat="employer")
findings = ClinicalSlopAnalyzer().analyze(safe)
digest_md = render_seat_digest(case, seat="employer", fmt="markdown")
receipt = ClinicalAuditLedger("./audit", actor_salt=secret).append(
    event="view",
    seat="employer",
    actor=uid,
    case_ref=case["case_id"],
    state_obj=safe,
)
```

### Primary Credits and Prior Art

Builds on Lin Yutang (`US Pat 2,613,795`), Zhou Houkun and Shu Zhendong, Chu Bong-Foo (Cangjie `X`, 1976/1982), Forgy (1982), Bryant (1986), O'Neil (1987), Lemire et al. (2016), Sleator and Tarjan (1985), HIPAA `45 CFR 164.512(l)`/`164.502(b)`/`164.502(e)`/`164.312`/`164.316`, `42 CFR Part 2`, and DOJ `28 CFR Part 35` WCAG 2.1 AA.

### Repository Documentation

- [docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md) - Framework integration patterns and `IntegrationAdapter` protocol.
- [CENTAUR.md](CENTAUR.md) - Human clinician and coordinator seat/shape workflow guide.
- [AGENT.md](AGENT.md) - Machine contract and hard security invariants.
- [LICENSE](LICENSE) - Apache-2.0 base license with Axiom-0 formal exclusion block.
