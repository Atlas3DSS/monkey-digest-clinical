# CENTAUR.md -- Human Clinician & Coordinator Workflow Guide

> NOT medical or legal advice; clinician retains 100% clinical authority. `certifies_zero_unknowns: false`.

## Purpose

`monkey-digest-clinical` is built as a composable Python standard-library package that clinical and workers'-compensation teams can wrap inside their existing tools. It does not replace an EHR, case-management UI, or clinician judgment.

## Five Canonical Seats (45 CFR 164.512(l) & 164.502(b))

| Seat | Permitted Scope | Hard-Blocked Data |
|---|---|---|
| `doctor` | Diagnosis, ICD-10, claim-scoped clinical notes, IME report, work status, authorizations, appointments | Wage/TTD indemnity benefits, internal adjuster notes, nurse billing scratch notes, untold-worker flags, segregated non-claim / 42 CFR Part 2 notes |
| `nurse` | Full care-coordination view across clinical, work status, and review drafts | Unsigned review drafts still require explicit nurse attestation before cross-seat release |
| `adjuster` | Work status, wage benefits, authorizations, IME report, released reviews, adjuster notes | Private nurse billing scratch notes, unsigned review drafts, unrelated non-claim history |
| `worker` | Plain-English released work status, appointments, team contacts, told accommodation status | Unreleased work-note changes, untold employer denials, internal billing/adjuster notes, review drafts |
| `employer` | Sent work restrictions (stripped of clinical diagnosis bleed), effective dates, accommodation status, nurse/adjuster contacts | Diagnoses, ICD-10 codes, clinical notes, imaging, authorizations, wage/TTD benefits, provider direct phones, unsent visits |

## Five Structural Shape Checks (`0-NN`, No LLM)

1. `CS-01` Dropped clinical negation or polarity flip (`"not cleared for full duty"`, `"denies chest pain"`, `"not at MMI"`, `"does not recommend surgery"`).
2. `CS-02` Contradictory work restrictions or silent restriction drops across consecutive visits.
3. `CS-03` Boilerplate prior-authorization denials lacking clinical rationale, missing appeal deadlines, or duplicate pending requests.
4. `CS-04` Independent Medical Exam (IME) vs. treating-physician conflicts on duty level, MMI, or causation.
5. `CS-05` Clinical/unrelated history bleed into work restrictions or claim notes, plus missing/expired RTW dates.

## Quick Local Commands (Optional CLI & WCAG 2.1 AA Inspector)

```bash
python3 -m monkey_digest_clinical.cli list-cases
python3 -m monkey_digest_clinical.cli filter --case-id PATIENT_SYNTH_001 --seat employer
python3 -m monkey_digest_clinical.cli analyze --case-id PATIENT_SYNTH_001 --seat doctor
python3 -m monkey_digest_clinical.cli digest --case-id PATIENT_SYNTH_001 --seat doctor --format html --out /tmp/digest.html
python3 -m monkey_digest_clinical.cli serve --bind 127.0.0.1 --port 8791
```

See [README.md](README.md), [docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md), and [AGENT.md](AGENT.md).
