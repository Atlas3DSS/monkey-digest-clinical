# SPDX-License-Identifier: Apache-2.0
"""Deterministic 0-NN clinical & workers'-comp slop shape-attacker.

Detects five structural failure shapes grounded in public healthcare and
workers'-compensation documentation seams (no LLM calls, no black-box scoring,
canonical permutation-invariant anchors, ``certifies_zero_unknowns=False``):
  - CS-01: Dropped clinical negation or duty-polarity flip.
  - CS-02: Contradictory work restrictions or silent restriction drops across
    visits.
  - CS-03: Prior-authorization denial boilerplate lacking clinical rationale
    or duplicate pending requests.
  - CS-04: IME vs. treating-physician factual conflicts (duty level, MMI,
    surgery, causation).
  - CS-05: Unrelated medical/42-CFR-Part-2 history bleed into WC/employer
    slices or expired/missing RTW milestones.

Every finding emits a targeted human verification prompt. This analyzer never
makes medical diagnoses, treatment recommendations, or legal determinations.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .seat_wall import (
    SeatWallPolicy,
    _canonical_sort_repr,
    collect_strings_iterative,
    normalize_scan_text,
    note_all_text,
    validate_case_payload,
)

_NEG_TOK = (
    r"(?:not|no|never|unable|cannot|can't|won't|isn't|wasn't|aren't|weren't|"
    r"doesn't|didn't|hasn't|haven't|shouldn't|wouldn't|couldn't|declin\w*|"
    r"deni\w*|without)"
)
# Post-positioned negation omits bare 'without', bare 'no' (retaining 'no
# longer'), and 'pending'/'unreached' (scoped strictly to _NEGATED_MMI_RE) so
# consistent notes like "Knee surgery is pending payer authorization" or "Full
# duty without restrictions" never false-positive.
_POST_NEG_TOK = (
    r"(?:not|no longer|never|unable|cannot|can't|won't|isn't|wasn't|aren't|"
    r"weren't|doesn't|didn't|hasn't|haven't|shouldn't|wouldn't|couldn't|"
    r"declin\w*|deni\w*|refus\w*|defer\w*|avoid\w*|contraindicated|"
    r"prohibited|unnecessary|not indicated)"
)
_DOUBLE_NEG_PREFIX = (
    r"(?:not|no\s+longer|no|never|cannot|can't|won't|isn't|wasn't|aren't|"
    r"weren't|doesn't|does not|didn't|did not|hasn't|has not|haven't|"
    r"have not|couldn't|could not|unable\s+to)"
)
_FULL_DUTY_PHRASE = (
    r"(?:full[- ]duty|unrestricted(?:\s+(?:work|duty))?|regular[- ]duty)"
)

_NEGATED_FULL_DUTY_RE = re.compile(
    rf"\b{_NEG_TOK}\b[^.!?;,]{{0,35}}"
    rf"(?:(?:released|return\w*|cleared|back)[^.!?;,]{{0,20}}"
    rf"\b{_FULL_DUTY_PHRASE}\b|\b{_FULL_DUTY_PHRASE}\b)"
    rf"|\b{_FULL_DUTY_PHRASE}\b[^.!?;,]{{0,25}}\b{_POST_NEG_TOK}\b",
    re.I,
)
_NEGATED_SURGERY_RE = re.compile(
    rf"\b(?:{_NEG_TOK}|defer\w*|hold off|refus\w*|avoid\w*)\b[^.!?;,]{{0,35}}"
    r"\bsurg(?:ery|ical)\b"
    rf"|\bsurg(?:ery|ical)\b[^.!?;,]{{0,25}}\b{_POST_NEG_TOK}\b"
    r"|\bnot\s+a\s+surgical\s+candidate\b",
    re.I,
)
_NEGATED_MMI_RE = re.compile(
    rf"\b(?:{_NEG_TOK}|far from|nowhere near|no evidence of|prior to|"
    r"not yet)\b[^.!?;,]{0,25}(?:at|reach\w*|placed at)?\s*"
    r"(?:mmi|maximum medical improvement)\b"
    r"|\bpre[- ]?mmi\b"
    rf"|\b(?:mmi|maximum medical improvement)\b[^.!?;,]{{0,25}}"
    rf"\b(?:{_POST_NEG_TOK}|pending|unreached)\b",
    re.I,
)
_AFFIRMATIVE_MMI_RE = re.compile(
    r"\b(?:at|reached|achieved|placed at|declared|established)\s+"
    r"(?:mmi|maximum medical improvement)\b"
    r"|\b(?:mmi|maximum medical improvement)\b[^.!?;,]{0,16}"
    r"\b(?:reached|achieved|declared|established)\b",
    re.I,
)
_NEGATED_SYMPTOM_RE = re.compile(
    r"\b(?:denies|no|without|negative for|absence of|rules? out|"
    r"(?:doesn't|does not|didn't|did not|hasn't|has not)\s+"
    r"(?:have|report|experience|endorse))\s+"
    r"(chest pain|shortness of breath|radiculopathy|fracture|numbness|"
    r"weakness|fever|infection|cauda equina|red flags?)\b",
    re.I,
)
_LIFT_LBS_RE = re.compile(r"\b(\d{1,3})\s*(?:lbs?\b|pounds?)", re.I)
_HOURS_RE = re.compile(r"\b(\d{1,2})\s*(?:hours?|hrs?)\b", re.I)
_PA_BOILERPLATE_RE = re.compile(
    r"\b(?:not medically necessary|experimental or investigational|"
    r"does not meet guidelines?|insufficient documentation|"
    r"outside treatment guidelines?|non-covered benefit)\b",
    re.I,
)
_PA_SPECIFIC_RATIONALE_RE = re.compile(
    r"\b(?:page|p\.|mri|x-ray|emg|conservative care|weeks? of|failed|"
    r"documented on|visit of|\d{4}-\d{2}-\d{2}|\d{2}/\d{2}/\d{4})\b",
    re.I,
)
_DUTY_OFF_RE = re.compile(
    r"\b(?:off work|no work|total(?:ly)? disabled|unable to work)\b", re.I
)
_DUTY_MOD_RE = re.compile(
    r"\b(?:modified|light duty|restricted|sedentary)\b", re.I
)
_DUTY_FULL_RE = re.compile(
    r"\b(?:full[- ]duty|unrestricted|regular[- ]duty)\b", re.I
)
_SURG_SVC_RE = re.compile(r"\bsurg(?:ery|ical)\b", re.I)


def _short_hash(text: str) -> str:
    """Return an 8-character lowercase SHA-256 prefix for stable anchors.

    Args:
        text: Input string to hash.

    Returns:
        8-character hexadecimal digest prefix.
    """
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:8]


def _clip_label(text: str, max_chars: int = 44) -> str:
    """Normalize whitespace and clip a label to ``max_chars`` characters.

    Args:
        text: Raw label string.
        max_chars: Maximum character length including ellipsis.

    Returns:
        Normalized and length-bounded label string.
    """
    clean = " ".join(normalize_scan_text(text).split())
    if len(clean) <= max_chars:
        return clean
    return clean[: max(1, max_chars - 3)].rstrip() + "..."


def _note_anchor(note: dict[str, Any]) -> str:
    """Build a canonical permutation-invariant anchor for a clinical note.

    Args:
        note: Clinical note dictionary.

    Returns:
        Stable anchor formatted as ``clinical_note[<id-or-hash>] (<date>)``.
    """
    date = _clip_label(str(note.get("date") or "undated"), 20)
    nid = _clip_label(str(note.get("id") or "").strip(), 24)
    if not nid:
        nid = _short_hash(
            f"{date}|{note.get('author', '')}|"
            f"{note.get('text', '')}|{note.get('summary', '')}"
        )
    return f"clinical_note[{nid}] ({date})"


def _auth_anchor(auth: dict[str, Any]) -> str:
    """Build a canonical permutation-invariant anchor for an authorization.

    Args:
        auth: Prior-authorization record dictionary.

    Returns:
        Stable anchor formatted as ``authorization[<id-or-hash>] (<svc>)``.
    """
    service = normalize_scan_text(str(auth.get("service") or "")).strip()
    aid = _clip_label(str(auth.get("id") or "").strip(), 24)
    if not aid:
        aid = _short_hash(
            f"{service}|{auth.get('status', '')}|"
            f"{auth.get('decided_date', '')}|{auth.get('denial_reason', '')}"
        )
    return f"authorization[{aid}] ({_clip_label(service, 40)})"


def _classify_duty_tier(text: str) -> str | None:
    """Classify a duty-level statement into a canonical polarity tier.

    Args:
        text: Duty status text from a work note or IME opinion.

    Returns:
        One of ``"off_work"``, ``"modified"``, ``"not_full_duty"``,
        ``"full_duty"``, or ``None`` if unrecognized.
    """
    norm = normalize_scan_text(text)
    if not norm:
        return None
    if _DUTY_OFF_RE.search(norm):
        return "off_work"
    if _DUTY_MOD_RE.search(norm):
        return "modified"
    if _NEGATED_FULL_DUTY_RE.search(norm):
        return "not_full_duty"
    if _DUTY_FULL_RE.search(norm):
        return "full_duty"
    return None


def _classify_mmi_polarity(text: str) -> str | None:
    """Classify a Maximum Medical Improvement statement as at or not at MMI.

    Args:
        text: MMI status string from a work note or IME report.

    Returns:
        ``"not_mmi"``, ``"at_mmi"``, or ``None`` when absent/ambiguous.
    """
    norm = normalize_scan_text(text)
    if not norm:
        return None
    if _NEGATED_MMI_RE.search(norm):
        return "not_mmi"
    if _AFFIRMATIVE_MMI_RE.search(norm):
        return "at_mmi"
    return None


@dataclass(frozen=True)
class SlopFinding:
    """Immutable deterministic structural finding emitted by the analyzer.

    Attributes:
        shape_id: Failure-shape code (``CS-01`` through ``CS-05``).
        severity: Finding severity level (``"HIGH"`` or ``"MEDIUM"``).
        title: Concise description of the detected structural mismatch.
        anchor: Canonical permutation-invariant field or record anchor.
        excerpt: Short text excerpt illustrating the trigger.
        explanation: Factual explanation of the detected structural seam.
        verification_question: Targeted human clinician/coordinator prompt.
    """

    shape_id: str
    severity: str  # "HIGH" or "MEDIUM"
    title: str
    anchor: str
    excerpt: str
    explanation: str
    verification_question: str

    def to_dict(self) -> dict[str, str]:
        """Serialize this finding to a plain string dictionary.

        Returns:
            Dictionary containing all seven ``SlopFinding`` fields.
        """
        return {
            "shape_id": self.shape_id,
            "severity": self.severity,
            "title": self.title,
            "anchor": self.anchor,
            "excerpt": self.excerpt,
            "explanation": self.explanation,
            "verification_question": self.verification_question,
        }


def _parse_date(val: str) -> datetime | None:
    """Parse ``YYYY-MM-DD`` or ``MM/DD/YYYY`` date strings.

    Args:
        val: Raw date value string.

    Returns:
        Parsed ``datetime`` object, or ``None`` if unparseable.
    """
    s = str(val or "").strip()
    for fmt in ("%Y-%m-%d", "%m/%d/%Y"):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            continue
    return None


def _max_lift_lbs(restrictions: list[str]) -> int | None:
    """Return the strictest (minimum) lifting cap in pounds across strings.

    Args:
        restrictions: Sequence of work-restriction strings.

    Returns:
        Minimum integer pound value matched, or ``None`` if no lifting cap is
        present.
    """
    vals: list[int] = []
    for item in restrictions:
        for m in _LIFT_LBS_RE.finditer(normalize_scan_text(str(item))):
            vals.append(int(m.group(1)))
    return min(vals) if vals else None


class ClinicalSlopAnalyzer:
    """Deterministic 0-NN permutation-invariant clinical/WC shape-attacker."""

    def __init__(self, *, as_of: datetime | None = None) -> None:
        """Initialize the analyzer with an optional reference date.

        Args:
            as_of: Reference ``datetime`` used to detect expired work-status
                notes (defaults to ``datetime(2026, 12, 14)``).
        """
        self._as_of = as_of or datetime(2026, 12, 14)

    def analyze(
        self, case: dict[str, Any], *, seat: str | None = None
    ) -> list[SlopFinding]:
        """Run ``CS-01``..``CS-05`` fail-closed on a case or seat slice.

        Args:
            case: Case payload dictionary.
            seat: Optional canonical seat name. When provided, ``case`` is
                first projected via ``SeatWallPolicy().filter_case()``.

        Returns:
            Canonically sorted list of ``SlopFinding`` items (HIGH severity
            first, then ``shape_id``, ``anchor``, ``title``, ``excerpt``).

        Raises:
            ValueError: If ``case`` or ``seat`` fails structural validation.
        """
        validate_case_payload(case)
        target = (
            SeatWallPolicy().filter_case(case, seat)
            if seat is not None
            else case
        )
        findings: list[SlopFinding] = []
        findings.extend(self._check_cs01_negation(target))
        findings.extend(self._check_cs02_restrictions(target))
        findings.extend(self._check_cs03_prior_auth(target))
        findings.extend(self._check_cs04_ime_conflict(target))
        findings.extend(self._check_cs05_bleed_and_rtw(target))
        findings.sort(
            key=lambda f: (
                0 if f.severity == "HIGH" else 1,
                f.shape_id,
                f.anchor,
                f.title,
                f.excerpt,
            )
        )
        return findings

    def _check_cs01_negation(self, case: dict[str, Any]) -> list[SlopFinding]:
        """Detect dropped negations and duty, MMI, or surgery polarity flips.

        Args:
            case: Validated case or seat-projected dictionary.

        Returns:
            List of ``CS-01`` findings.
        """
        out: list[SlopFinding] = []
        ws = case.get("work_status") or {}
        duty_tier = _classify_duty_tier(str(ws.get("duty_level") or ""))
        mmi_pol = _classify_mmi_polarity(str(ws.get("mmi_status") or ""))
        notes = sorted(case.get("clinical_notes") or [], key=_note_anchor)
        auths = sorted(case.get("authorizations") or [], key=_auth_anchor)

        has_pending_surgery = any(
            bool(
                _SURG_SVC_RE.search(
                    normalize_scan_text(str(a.get("service") or ""))
                )
            )
            and normalize_scan_text(str(a.get("status") or "")).strip().lower()
            in ("pending", "under review", "requested")
            for a in auths
        )

        for note in notes:
            # Evaluate each distinct note field independently (ZERO cross-field
            # clause bleed), excluding top-level summary/id/date/author only
            # so nested plan.summary IS checked.
            raw_fields = collect_strings_iterative(
                note,
                top_level_exclude=(
                    "id",
                    "date",
                    "author",
                    "summary",
                    "segregation_tag",
                ),
                include_keys=False,
            )
            field_texts = [normalize_scan_text(s) for s in raw_fields]
            summary = normalize_scan_text(str(note.get("summary") or ""))
            anchor = _note_anchor(note)

            if duty_tier == "full_duty":
                hit_duty = next(
                    (
                        ft
                        for ft in field_texts
                        if _NEGATED_FULL_DUTY_RE.search(ft)
                    ),
                    None,
                )
                if hit_duty is not None:
                    out.append(
                        SlopFinding(
                            shape_id="CS-01",
                            severity="HIGH",
                            title=(
                                "Dropped clinical negation: note denies "
                                "full-duty clearance"
                            ),
                            anchor=anchor,
                            excerpt=hit_duty[:140],
                            explanation=(
                                "Clinical note explicitly negates full-duty "
                                "release, while work_status.duty_level reads "
                                "Full duty."
                            ),
                            verification_question=(
                                "Does the signed work status note actually "
                                "release the worker to full duty, or were "
                                "restrictions omitted?"
                            ),
                        )
                    )

            if mmi_pol == "at_mmi":
                hit_mmi = next(
                    (ft for ft in field_texts if _NEGATED_MMI_RE.search(ft)),
                    None,
                )
                if hit_mmi is not None:
                    out.append(
                        SlopFinding(
                            shape_id="CS-01",
                            severity="HIGH",
                            title=(
                                "Dropped clinical negation: note states not "
                                "at MMI"
                            ),
                            anchor=anchor,
                            excerpt=hit_mmi[:140],
                            explanation=(
                                "Clinical note states the patient has not "
                                "reached MMI, while work_status.mmi_status "
                                "reads At MMI."
                            ),
                            verification_question=(
                                "Did the treating clinician declare MMI in "
                                "the source note, or was a negation dropped "
                                "during transcription?"
                            ),
                        )
                    )

            if has_pending_surgery:
                hit_surg = next(
                    (
                        ft
                        for ft in field_texts
                        if _NEGATED_SURGERY_RE.search(ft)
                    ),
                    None,
                )
                if hit_surg is not None:
                    out.append(
                        SlopFinding(
                            shape_id="CS-01",
                            severity="HIGH",
                            title=(
                                "Dropped clinical negation: surgery declined "
                                "or deferred in note"
                            ),
                            anchor=anchor,
                            excerpt=hit_surg[:140],
                            explanation=(
                                "Clinical note states surgery was not "
                                "recommended or declined, while a pending "
                                "surgery authorization exists."
                            ),
                            verification_question=(
                                "Was the pending surgery authorization opened "
                                "in error or superseded by the latest visit "
                                "note?"
                            ),
                        )
                    )

            if summary:
                seen_sym: set[str] = set()
                for ft in field_texts:
                    for m in _NEGATED_SYMPTOM_RE.finditer(ft):
                        prefix_before = ft[: m.start()]
                        if re.search(
                            rf"\b{_DOUBLE_NEG_PREFIX}\s+(?:yet\s+)?$",
                            prefix_before,
                            re.I,
                        ):
                            continue
                        symptom = m.group(1).lower()
                        if symptom in seen_sym or not re.search(
                            rf"\b{re.escape(symptom)}\b", summary, re.I
                        ):
                            continue
                        dbl_neg = re.search(
                            rf"\b{_DOUBLE_NEG_PREFIX}\s+(?:yet\s+)?"
                            r"(?:(?:be|been)\s+)?"
                            r"(?:den(?:y|ies|ied|ying)|rul(?:e|es|ed|ing)\s+"
                            r"out|exclud(?:e|es|ed|ing)|without|"
                            r"negative\s+for|free\s+of|absent|lack\w*)"
                            rf"\b[^.!?;,]{{0,16}}\b{re.escape(symptom)}\b"
                            rf"|\b{re.escape(symptom)}\b[^.!?;,]{{0,20}}"
                            rf"\b{_DOUBLE_NEG_PREFIX}\s+(?:yet\s+)?"
                            r"(?:(?:be|been)\s+)?(?:denied|ruled\s+out|"
                            r"absent|negative|excluded|resolved)\b",
                            summary,
                            re.I,
                        )
                        sum_neg = (
                            None
                            if dbl_neg
                            else re.search(
                                rf"\b(?:{_NEG_TOK}|negative for|absence of|"
                                r"rules? out)\b[^.!?;,]{0,24}"
                                rf"\b{re.escape(symptom)}\b"
                                rf"|\b{re.escape(symptom)}\b[^.!?;,]{{0,20}}"
                                rf"\b(?:{_POST_NEG_TOK}|absent|ruled out|"
                                r"negative|resolved)\b",
                                summary,
                                re.I,
                            )
                        )
                        if not sum_neg:
                            seen_sym.add(symptom)
                            out.append(
                                SlopFinding(
                                    shape_id="CS-01",
                                    severity="HIGH",
                                    title=(
                                        "Dropped clinical negation in summary:"
                                        f" '{symptom}' inverted"
                                    ),
                                    anchor=anchor,
                                    excerpt=(
                                        f"Note: {m.group(0)} | "
                                        f"Summary: {summary[:90]}"
                                    ),
                                    explanation=(
                                        f"Source note negates '{symptom}', "
                                        "but the attached summary states "
                                        f"'{symptom}' affirmatively without "
                                        "negation."
                                    ),
                                    verification_question=(
                                        "Confirm against the original chart "
                                        f"whether '{symptom}' is absent as "
                                        "written in the raw note."
                                    ),
                                )
                            )
        return out

    def _check_cs02_restrictions(
        self, case: dict[str, Any]
    ) -> list[SlopFinding]:
        """Detect contradictory active limits and silent cross-visit drops.

        Args:
            case: Validated case or seat-projected dictionary.

        Returns:
            List of ``CS-02`` findings.
        """
        out: list[SlopFinding] = []
        ws = case.get("work_status") or {}
        cur = sorted(str(x) for x in (ws.get("restrictions") or []))
        prior = sorted(str(x) for x in (ws.get("prior_restrictions") or []))
        duty_tier = _classify_duty_tier(str(ws.get("duty_level") or ""))

        active_lifts = [
            int(m.group(1))
            for r in cur
            for m in _LIFT_LBS_RE.finditer(normalize_scan_text(r))
        ]
        if (
            len(set(active_lifts)) >= 2
            and (max(active_lifts) - min(active_lifts)) >= 10
        ):
            out.append(
                SlopFinding(
                    shape_id="CS-02",
                    severity="HIGH",
                    title=(
                        "Contradictory lifting limits inside active work "
                        "status"
                    ),
                    anchor="work_status.restrictions",
                    excerpt="; ".join(cur)[:140],
                    explanation=(
                        "Active restrictions contain conflicting lifting caps "
                        f"({min(active_lifts)} lbs vs "
                        f"{max(active_lifts)} lbs)."
                    ),
                    verification_question=(
                        "Which lifting limit controls on the signed work "
                        "status note before dispatch to the employer?"
                    ),
                )
            )

        active_hrs = [
            int(m.group(1))
            for r in cur
            for m in _HOURS_RE.finditer(normalize_scan_text(r))
        ]
        if len(set(active_hrs)) >= 2:
            out.append(
                SlopFinding(
                    shape_id="CS-02",
                    severity="MEDIUM",
                    title=(
                        "Conflicting hourly limits inside active work status"
                    ),
                    anchor="work_status.restrictions",
                    excerpt="; ".join(cur)[:140],
                    explanation=(
                        "Active restrictions contain conflicting hour caps "
                        f"({sorted(set(active_hrs))} hours)."
                    ),
                    verification_question=(
                        "Clarify the exact daily hour limit with the treating "
                        "clinician."
                    ),
                )
            )

        if prior and duty_tier != "full_duty":
            cur_low = {normalize_scan_text(x).lower().strip() for x in cur}
            dropped = sorted(
                p
                for p in prior
                if normalize_scan_text(p).lower().strip() not in cur_low
            )
            cur_lift = _max_lift_lbs(cur)
            prior_lift = _max_lift_lbs(prior)
            change_doc = ws.get("restriction_change_documented") is True
            if dropped and not change_doc:
                out.append(
                    SlopFinding(
                        shape_id="CS-02",
                        severity="HIGH" if not cur else "MEDIUM",
                        title=(
                            "Silent restriction drop between consecutive "
                            "visits"
                        ),
                        anchor="work_status.prior_restrictions",
                        excerpt=f"Dropped: {'; '.join(dropped)[:120]}",
                        explanation=(
                            "One or more restrictions from the prior work "
                            "note vanished without an explicit change or "
                            "clearance note."
                        ),
                        verification_question=(
                            "Were the omitted prior restrictions "
                            "intentionally lifted by the doctor, or "
                            "accidentally dropped?"
                        ),
                    )
                )
            elif (
                prior_lift is not None
                and cur_lift is not None
                and prior_lift > 0
                and cur_lift >= prior_lift * 2
                and not change_doc
            ):
                out.append(
                    SlopFinding(
                        shape_id="CS-02",
                        severity="MEDIUM",
                        title=(
                            "Abrupt undocumented lifting-limit jump across "
                            "visits"
                        ),
                        anchor="work_status.restrictions",
                        excerpt=(
                            f"Prior {prior_lift} lbs -> Current {cur_lift} lbs"
                        ),
                        explanation=(
                            f"Lifting cap jumped from {prior_lift} lbs to "
                            f"{cur_lift} lbs without a documented functional "
                            "progression note."
                        ),
                        verification_question=(
                            "Verify the signed work note confirms the jump "
                            "from prior lifting limit to current limit."
                        ),
                    )
                )
        return out

    def _check_cs03_prior_auth(
        self, case: dict[str, Any]
    ) -> list[SlopFinding]:
        """Detect boilerplate denials, missing appeal dates, and dup PA.

        Args:
            case: Validated case or seat-projected dictionary.

        Returns:
            List of ``CS-03`` findings.
        """
        out: list[SlopFinding] = []
        auths = sorted(case.get("authorizations") or [], key=_auth_anchor)
        pending_by_service: dict[str, list[tuple[str, str]]] = {}

        for auth in auths:
            service = normalize_scan_text(
                str(auth.get("service") or "")
            ).strip()
            status = (
                normalize_scan_text(str(auth.get("status") or ""))
                .strip()
                .lower()
            )
            reason = normalize_scan_text(
                str(auth.get("denial_reason") or "")
            ).strip()
            anchor = _auth_anchor(auth)

            if status == "denied":
                if _PA_BOILERPLATE_RE.search(
                    reason
                ) and not _PA_SPECIFIC_RATIONALE_RE.search(reason):
                    out.append(
                        SlopFinding(
                            shape_id="CS-03",
                            severity="HIGH",
                            title=(
                                "Boilerplate prior-auth denial lacks "
                                "patient-specific rationale"
                            ),
                            anchor=anchor,
                            excerpt=reason[:140],
                            explanation=(
                                "Denial uses generic boilerplate without "
                                "citing clinical records, dates, or failed "
                                "conservative care; appeal trigger candidate."
                            ),
                            verification_question=(
                                "Does the written denial cite specific "
                                "clinical records and peer-review criteria, "
                                "or should an appeal packet be queued?"
                            ),
                        )
                    )
                if not str(auth.get("appeal_deadline") or "").strip():
                    out.append(
                        SlopFinding(
                            shape_id="CS-03",
                            severity="MEDIUM",
                            title=(
                                "Denied authorization missing appeal-deadline "
                                "tracking"
                            ),
                            anchor=anchor,
                            excerpt=(
                                "Denied "
                                f"{auth.get('decided_date') or 'undated'}: "
                                f"{reason[:90]}"
                            ),
                            explanation=(
                                "Denied service carries no appeal_deadline "
                                "date, creating silent administrative "
                                "attrition risk."
                            ),
                            verification_question=(
                                "What is the statutory reconsideration or "
                                "appeal deadline for this denied "
                                "authorization?"
                            ),
                        )
                    )

            if status in ("pending", "under review", "requested"):
                norm_key = re.sub(r"[^a-z0-9]+", " ", service.lower()).strip()
                if norm_key:
                    pending_by_service.setdefault(norm_key, []).append(
                        (anchor, service)
                    )

        for norm_key in sorted(pending_by_service):
            group = sorted(
                pending_by_service[norm_key], key=lambda pair: pair[0]
            )
            if len(group) >= 2:
                anchors_joined = ", ".join(pair[0] for pair in group)
                svc_label = _clip_label(group[0][1], 40)
                key_label = _clip_label(norm_key, 32)
                out.append(
                    SlopFinding(
                        shape_id="CS-03",
                        severity="MEDIUM",
                        title="Duplicate pending authorization request",
                        anchor=f"authorizations.duplicate[{key_label}]",
                        excerpt=f"Matches {anchors_joined}: {svc_label}"[:140],
                        explanation=(
                            "Multiple open authorization requests target the "
                            "same service, risking duplicate review friction "
                            "or conflicting decisions."
                        ),
                        verification_question=(
                            "Is this a duplicate of an earlier pending "
                            "request or a distinct new clinical order?"
                        ),
                    )
                )
        return out

    def _check_cs04_ime_conflict(
        self, case: dict[str, Any]
    ) -> list[SlopFinding]:
        """Detect duty, MMI, and causation conflicts between IME and treater.

        Args:
            case: Validated case or seat-projected dictionary.

        Returns:
            List of ``CS-04`` findings.
        """
        out: list[SlopFinding] = []
        ime = case.get("ime_report")
        if not isinstance(ime, dict) or not ime:
            return out
        ws = case.get("work_status") or {}
        treating_tier = _classify_duty_tier(str(ws.get("duty_level") or ""))
        ime_tier = _classify_duty_tier(str(ime.get("duty_opinion") or ""))
        treating_mmi = _classify_mmi_polarity(str(ws.get("mmi_status") or ""))
        ime_mmi = _classify_mmi_polarity(str(ime.get("mmi_opinion") or ""))

        duty_conflict = bool(
            treating_tier
            and ime_tier
            and treating_tier != ime_tier
            and not (
                (
                    treating_tier == "not_full_duty"
                    and ime_tier in ("modified", "off_work")
                )
                or (
                    ime_tier == "not_full_duty"
                    and treating_tier in ("modified", "off_work")
                )
            )
        )
        ime_date = _clip_label(str(ime.get("date") or "undated"), 20)
        if duty_conflict:
            out.append(
                SlopFinding(
                    shape_id="CS-04",
                    severity="HIGH",
                    title="IME vs. treating-physician work-duty conflict",
                    anchor=f"ime_report ({ime_date})",
                    excerpt=(
                        f"Treating: {ws.get('duty_level') or ''} | "
                        f"IME: {ime.get('duty_opinion') or ''}"
                    ),
                    explanation=(
                        "Independent Medical Exam duty opinion directly "
                        "contradicts the treating physician's active work "
                        "status."
                    ),
                    verification_question=(
                        "Has the treating physician reviewed the IME physical "
                        "findings to issue a point-by-point response?"
                    ),
                )
            )

        if treating_mmi and ime_mmi and treating_mmi != ime_mmi:
            out.append(
                SlopFinding(
                    shape_id="CS-04",
                    severity="HIGH",
                    title="IME vs. treating-physician MMI conflict",
                    anchor=f"ime_report ({ime_date})",
                    excerpt=(
                        f"Treating: {ws.get('mmi_status') or ''} | "
                        f"IME: {ime.get('mmi_opinion') or ''}"
                    ),
                    explanation=(
                        "IME and treating clinician disagree on Maximum "
                        "Medical Improvement status."
                    ),
                    verification_question=(
                        "What objective clinical milestones remain active to "
                        "reconcile the MMI disagreement?"
                    ),
                )
            )

        if ime.get("causation_disputed") is True:
            out.append(
                SlopFinding(
                    shape_id="CS-04",
                    severity="MEDIUM",
                    title=(
                        "IME disputes industrial causation of requested care"
                    ),
                    anchor=f"ime_report ({ime_date})",
                    excerpt=str(ime.get("summary") or "Causation disputed")[
                        :140
                    ],
                    explanation=(
                        "IME attributes condition to pre-existing/"
                        "non-industrial factors, conflicting with the "
                        "accepted claim condition."
                    ),
                    verification_question=(
                        "Which pre-injury and post-injury records establish "
                        "the baseline vs. industrial aggravation?"
                    ),
                )
            )
        return out

    def _check_cs05_bleed_and_rtw(
        self, case: dict[str, Any]
    ) -> list[SlopFinding]:
        """Detect clinical/Part-2 bleed across fields and expired RTW dates.

        Args:
            case: Validated case or seat-projected dictionary.

        Returns:
            List of ``CS-05`` findings.
        """
        out: list[SlopFinding] = []
        ws = case.get("work_status") or {}
        restrictions = sorted(str(x) for x in (ws.get("restrictions") or []))

        for r in restrictions:
            if SeatWallPolicy.contains_clinical_bleed(r):
                out.append(
                    SlopFinding(
                        shape_id="CS-05",
                        severity="HIGH",
                        title=(
                            "Clinical or unrelated-history bleed in work "
                            "restriction text"
                        ),
                        anchor=f"work_status.restriction[{_short_hash(r)}]",
                        excerpt=normalize_scan_text(r)[:140],
                        explanation=(
                            "Work-note restriction names a clinical "
                            "diagnosis, procedure, or unrelated/"
                            "42-CFR-Part-2 history that must not cross into "
                            "employer disclosures (45 CFR 164.512(l))."
                        ),
                        verification_question=(
                            "Rewrite the work restriction as a functional "
                            "limit only (weight, posture, hours) before "
                            "sending to the employer."
                        ),
                    )
                )

        prior_restrictions = sorted(
            str(x) for x in (ws.get("prior_restrictions") or [])
        )
        for pr in prior_restrictions:
            if SeatWallPolicy.contains_clinical_bleed(pr):
                out.append(
                    SlopFinding(
                        shape_id="CS-05",
                        severity="HIGH",
                        title=(
                            "Clinical or unrelated-history bleed in prior "
                            "work restriction text"
                        ),
                        anchor=(
                            f"work_status.prior_restriction[{_short_hash(pr)}]"
                        ),
                        excerpt=normalize_scan_text(pr)[:140],
                        explanation=(
                            "Prior work-note restriction names a clinical "
                            "diagnosis, procedure, or unrelated/"
                            "42-CFR-Part-2 history (45 CFR 164.512(l))."
                        ),
                        verification_question=(
                            "Strip non-functional clinical or non-claim terms "
                            "from prior work restriction history?"
                        ),
                    )
                )

        last_sent = ws.get("last_sent_to_employer")
        if (
            isinstance(last_sent, dict)
            and ws.get("segregated_non_claim") is not True
            and last_sent.get("segregated_non_claim") is not True
        ):
            for lsr in sorted(
                str(x) for x in (last_sent.get("restrictions") or [])
            ):
                if SeatWallPolicy.contains_clinical_bleed(lsr):
                    out.append(
                        SlopFinding(
                            shape_id="CS-05",
                            severity="HIGH",
                            title=(
                                "Clinical or unrelated-history bleed in "
                                "last-sent employer restriction text"
                            ),
                            anchor=(
                                "work_status.last_sent_to_employer."
                                f"restriction[{_short_hash(lsr)}]"
                            ),
                            excerpt=normalize_scan_text(lsr)[:140],
                            explanation=(
                                "Last-sent employer restriction names a "
                                "clinical diagnosis, procedure, or unrelated/"
                                "42-CFR-Part-2 history (45 CFR 164.512(l))."
                            ),
                            verification_question=(
                                "Issue a corrected employer work note "
                                "removing clinical or non-claim terms from "
                                "the prior dispatch?"
                            ),
                        )
                    )

        for note in sorted(case.get("clinical_notes") or [], key=_note_anchor):
            combined = note_all_text(
                note, top_level_exclude=(), include_keys=True
            )
            if (
                SeatWallPolicy.contains_unrelated_history(combined)
                and note.get("segregated_non_claim") is not True
            ):
                out.append(
                    SlopFinding(
                        shape_id="CS-05",
                        severity="MEDIUM",
                        title=(
                            "Unrelated non-claim medical history mixed into "
                            "claim note"
                        ),
                        anchor=_note_anchor(note),
                        excerpt=normalize_scan_text(combined)[:140],
                        explanation=(
                            "Note references non-claim, behavioral, or "
                            "42-CFR-Part-2 history without a segregation "
                            "marker (45 CFR 164.502(b) minimum necessary)."
                        ),
                        verification_question=(
                            "Should unrelated medical history be redacted or "
                            "segregated before forwarding records to the "
                            "claim file?"
                        ),
                    )
                )

        # Universal CS-05 sweep across remaining record sections (ime_report,
        # records_reviews, authorizations, appointments, adjuster_notes,
        # nurse_chart_notes, non-restriction work_status fields,
        # accommodation).
        ime = case.get("ime_report")
        if (
            isinstance(ime, dict)
            and ime
            and ime.get("segregated_non_claim") is not True
        ):
            ime_txt = note_all_text(
                ime, top_level_exclude=(), include_keys=True
            )
            if SeatWallPolicy.contains_unrelated_history(ime_txt):
                ime_date = _clip_label(str(ime.get("date") or "undated"), 20)
                out.append(
                    SlopFinding(
                        shape_id="CS-05",
                        severity="MEDIUM",
                        title=(
                            "Unrelated non-claim medical history mixed into "
                            "IME report"
                        ),
                        anchor=f"ime_report ({ime_date})",
                        excerpt=normalize_scan_text(ime_txt)[:140],
                        explanation=(
                            "IME report references unrelated behavioral or "
                            "42-CFR-Part-2 history without segregation "
                            "(45 CFR 164.512(l))."
                        ),
                        verification_question=(
                            "Should unrelated medical history be redacted "
                            "from the IME report before claim distribution?"
                        ),
                    )
                )

        for section_key, label in (
            ("records_reviews", "records review"),
            ("authorizations", "authorization"),
            ("appointments", "appointment"),
            ("adjuster_notes", "adjuster note"),
            ("nurse_chart_notes", "nurse chart note"),
            ("team", "team contact"),
        ):
            items = case.get(section_key) or []
            for item in sorted(
                items,
                key=lambda d: _short_hash(
                    note_all_text(d, top_level_exclude=(), include_keys=True)
                ),
            ):
                if item.get("segregated_non_claim") is True:
                    continue
                item_txt = note_all_text(
                    item, top_level_exclude=(), include_keys=True
                )
                if SeatWallPolicy.contains_unrelated_history(item_txt):
                    if section_key == "authorizations":
                        sec_anchor = _auth_anchor(item)
                    else:
                        rec_id = _clip_label(
                            str(
                                item.get("id")
                                or item.get("date")
                                or _short_hash(item_txt)
                            ),
                            24,
                        )
                        sec_anchor = f"{section_key}[{rec_id}]"
                    out.append(
                        SlopFinding(
                            shape_id="CS-05",
                            severity="MEDIUM",
                            title=(
                                "Unrelated non-claim medical history mixed "
                                f"into {label}"
                            ),
                            anchor=sec_anchor,
                            excerpt=normalize_scan_text(item_txt)[:140],
                            explanation=(
                                f"Record in {section_key} references "
                                "unrelated behavioral or 42-CFR-Part-2 "
                                "history without segregation "
                                "(45 CFR 164.512(l))."
                            ),
                            verification_question=(
                                "Should unrelated history be redacted from "
                                f"this {label} before sharing across claim "
                                "seats?"
                            ),
                        )
                    )

        ws_non_restr = {
            k: v
            for k, v in ws.items()
            if k not in ("restrictions", "prior_restrictions")
        }
        if ws_non_restr and ws.get("segregated_non_claim") is not True:
            ws_txt = note_all_text(
                ws_non_restr, top_level_exclude=(), include_keys=True
            )
            if SeatWallPolicy.contains_unrelated_history(ws_txt):
                out.append(
                    SlopFinding(
                        shape_id="CS-05",
                        severity="HIGH",
                        title=(
                            "Unrelated non-claim medical history in work "
                            "status metadata"
                        ),
                        anchor="work_status",
                        excerpt=normalize_scan_text(ws_txt)[:140],
                        explanation=(
                            "Work-status metadata references unrelated "
                            "behavioral or 42-CFR-Part-2 history that must "
                            "not cross into employer or worker slices "
                            "(45 CFR 164.512(l))."
                        ),
                        verification_question=(
                            "Strip non-claim clinical history from "
                            "work-status fields before releasing the work "
                            "note?"
                        ),
                    )
                )

        accom = case.get("accommodation")
        if (
            isinstance(accom, dict)
            and accom
            and accom.get("segregated_non_claim") is not True
        ):
            accom_txt = note_all_text(
                accom, top_level_exclude=(), include_keys=True
            )
            if SeatWallPolicy.contains_unrelated_history(accom_txt):
                out.append(
                    SlopFinding(
                        shape_id="CS-05",
                        severity="HIGH",
                        title=(
                            "Unrelated non-claim medical history in "
                            "accommodation record"
                        ),
                        anchor="accommodation",
                        excerpt=normalize_scan_text(accom_txt)[:140],
                        explanation=(
                            "Accommodation record references unrelated "
                            "behavioral or 42-CFR-Part-2 history "
                            "(45 CFR 164.512(l))."
                        ),
                        verification_question=(
                            "Remove non-claim medical references from "
                            "accommodation notes before employer or worker "
                            "communication?"
                        ),
                    )
                )

        # Universal fallback sweep for any other top-level case section
        # (claim, worker, diagnosis, wage_benefits, team, or custom keys).
        checked_sections = frozenset({
            "clinical_notes",
            "ime_report",
            "records_reviews",
            "authorizations",
            "appointments",
            "adjuster_notes",
            "nurse_chart_notes",
            "team",
            "work_status",
            "accommodation",
            "synthetic",
            "seat",
            "segregated_notes_excluded_count",
            "policy_rules_enforced",
        })
        extra_keys = sorted(
            (
                k
                for k in case
                if not (isinstance(k, str) and k in checked_sections)
            ),
            key=lambda k: _canonical_sort_repr(k),
        )
        for extra_key in extra_keys:
            val = case[extra_key]
            key_label = (
                extra_key
                if isinstance(extra_key, str)
                else _clip_label(repr(extra_key), 40)
            )
            if (
                isinstance(val, dict)
                and val.get("segregated_non_claim") is True
            ):
                key_only_txt = (
                    "\n; ".join(
                        collect_strings_iterative(extra_key, include_keys=True)
                    )
                    if not isinstance(extra_key, str)
                    else extra_key
                )
                if not (
                    key_only_txt
                    and SeatWallPolicy.contains_unrelated_history(key_only_txt)
                ):
                    continue
                extra_txt = key_only_txt
            elif isinstance(val, (list, tuple)):
                unseg_items = [
                    item
                    for item in val
                    if not (
                        isinstance(item, dict)
                        and item.get("segregated_non_claim") is True
                    )
                ]
                extra_txt = note_all_text(
                    {extra_key: unseg_items},
                    top_level_exclude=(),
                    include_keys=True,
                )
            else:
                extra_txt = note_all_text(
                    {extra_key: val}, top_level_exclude=(), include_keys=True
                )
            if SeatWallPolicy.contains_unrelated_history(extra_txt):
                out.append(
                    SlopFinding(
                        shape_id="CS-05",
                        severity="MEDIUM",
                        title=(
                            "Unrelated non-claim medical history in "
                            f"{key_label}"
                        ),
                        anchor=key_label,
                        excerpt=normalize_scan_text(extra_txt)[:140],
                        explanation=(
                            f"Field '{key_label}' references unrelated "
                            "behavioral or 42-CFR-Part-2 history without "
                            "segregation (45 CFR 164.512(l))."
                        ),
                        verification_question=(
                            "Should unrelated medical history be removed from "
                            f"'{key_label}' before sharing across claim seats?"
                        ),
                    )
                )

        duty_tier = _classify_duty_tier(str(ws.get("duty_level") or ""))
        claim_status = (
            str(
                case.get("claim_status")
                or (case.get("claim") or {}).get("claim_status")
                or "open"
            )
            .strip()
            .lower()
        )
        if claim_status != "closed" and duty_tier and duty_tier != "full_duty":
            through_raw = str(ws.get("effective_through") or "")
            through_dt = _parse_date(through_raw)
            if not through_dt:
                out.append(
                    SlopFinding(
                        shape_id="CS-05",
                        severity="MEDIUM",
                        title=(
                            "Missing work-note expiration / RTW review date"
                        ),
                        anchor="work_status.effective_through",
                        excerpt=(
                            f"Duty: {ws.get('duty_level')} | "
                            "effective_through: empty"
                        ),
                        explanation=(
                            "Active off-work or modified-duty status lacks an "
                            "effective_through review date."
                        ),
                        verification_question=(
                            "When is the next scheduled re-evaluation to "
                            "update the work status note?"
                        ),
                    )
                )
            elif through_dt < self._as_of:
                out.append(
                    SlopFinding(
                        shape_id="CS-05",
                        severity="MEDIUM",
                        title="Expired work status note on open claim",
                        anchor="work_status.effective_through",
                        excerpt=(
                            f"Duty: {ws.get('duty_level')} | "
                            f"expired {through_raw}"
                        ),
                        explanation=(
                            f"Work status note ended on {through_raw}, "
                            "creating benefit/accommodation ambiguity until "
                            "refreshed."
                        ),
                        verification_question=(
                            "Has an updated work status note been requested "
                            "from the treating provider?"
                        ),
                    )
                )
        return out
