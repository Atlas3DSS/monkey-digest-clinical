# SPDX-License-Identifier: Apache-2.0
"""Seat-scoped <=400w WCAG 2.1 AA digest renderer and adapter protocol.

Designed to be embedded inside any existing clinical or workers'-compensation
workbench with zero framework lock-in:
  - ``IntegrationAdapter`` structural protocol (``load_case``,
    ``emit_audit``, ``render_digest``).
  - ``render_seat_digest()`` produces strictly seat-filtered, PII-redacted,
    permutation-invariant digests strictly <= ``max_words`` (100..400,
    default 400) across all three word counters (``str.split``, canonical,
    and tier-canonical) in Markdown, JSON, or standalone zero-CDN WCAG 2.1
    AA HTML (28 CFR Part 35).
  - Clips finding anchors and titles so no single verbose field can evict
    HIGH alerts.
  - Never silently suppresses HIGH-severity safety alerts: whenever alerts
    exceed the displayed window, emits an explicit non-suppressible overflow
    banner with exact omitted HIGH and total counts in Markdown, HTML, and
    JSON.
  - Always includes 3 targeted clinician/coordinator PVF-T verification
    questions.
  - Always stamps ``certifies_zero_unknowns: false`` and explicit non-advice
    notice: "NOT medical or legal advice; clinician retains 100% clinical
    authority."
"""

from __future__ import annotations

import html
import re
import unicodedata
from typing import Any, Protocol, Sequence, runtime_checkable

from .ledger import canonical_json
from .seat_wall import (
    SeatWallPolicy,
    normalize_scan_text,
    validate_case_payload,
)
from .slop_detector import ClinicalSlopAnalyzer, SlopFinding

DISCLAIMER = (
    "NOT medical or legal advice; clinician retains 100% clinical authority."
)
DEFAULT_MAX_WORDS = 400

_EDGE_UNDERSCORE_RE = re.compile(r"(?<![A-Za-z0-9])_+|_+(?![A-Za-z0-9])")
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")

_SEAT_TITLES: dict[str, str] = {
    "doctor": "Treating Physician",
    "nurse": "Nurse Case Manager",
    "adjuster": "Claims Adjuster",
    "worker": "Injured Worker",
    "employer": "Employer RTW Coordinator",
}

_FALLBACK_QUESTIONS: dict[str, tuple[str, str, str]] = {
    "doctor": (
        "Do active restrictions match the signed functional exam from the "
        "latest visit?",
        "Are any pending diagnostic or therapy orders blocked on an "
        "unanswered payer question?",
        "What objective clinical milestone governs the next duty-level or "
        "MMI reassessment?",
    ),
    "nurse": (
        "Have all updated work restrictions been confirmed free of clinical "
        "diagnosis bleed before employer dispatch?",
        "Has the worker been briefed directly before any unreleased status "
        "or accommodation denial appears?",
        "Are any open prior-authorization requests duplicated or nearing an "
        "appeal deadline?",
    ),
    "adjuster": (
        "Does every open authorization decision cite patient-specific "
        "clinical records rather than boilerplate?",
        "Has the latest approved work status note been dispatched to the "
        "employer contact on file?",
        "Are any IME vs. treating-provider conflicts queued for physician "
        "clarification?",
    ),
    "worker": (
        "Do your printed work restrictions match what your doctor reviewed "
        "with you at your last visit?",
        "Do you have the date, time, and clinic address for your next "
        "scheduled appointment?",
        "Have you contacted your nurse case manager with any questions about "
        "your work note or benefits?",
    ),
    "employer": (
        "Can current functional work restrictions be accommodated in full, "
        "in part, or not at this time?",
        "What is the effective-through date of the latest work note on file "
        "for scheduling follow-up?",
        "Has your accommodation response been sent back to the nurse and "
        "adjuster?",
    ),
}


@runtime_checkable
class IntegrationAdapter(Protocol):
    """Minimal structural protocol for embedding in a host workbench."""

    def load_case(self, case_id: str) -> dict[str, Any]:
        """Return a case dictionary by identifier.

        Args:
            case_id: Unique case identifier in the host store.

        Returns:
            Case dictionary compatible with ``SeatWallPolicy``.
        """
        ...

    def emit_audit(
        self, event: str, seat: str, case_id: str, state_obj: Any
    ) -> dict[str, Any]:
        """Record a tamper-evident zero-PHI audit receipt for a host action.

        Args:
            event: Allowlisted audit event name.
            seat: Canonical seat performing the action.
            case_id: Opaque case reference.
            state_obj: State payload whose canonical SHA-256 is bound.

        Returns:
            Serialized audit receipt dictionary.
        """
        ...

    def render_digest(
        self, case_id: str, seat: str, fmt: str = "markdown"
    ) -> str:
        """Return a seat-scoped <=400-word digest.

        Args:
            case_id: Unique case identifier.
            seat: Canonical seat receiving the digest.
            fmt: Output format (``"markdown"``, ``"html"``, or ``"json"``).

        Returns:
            Rendered seat-scoped digest string.
        """
        ...


def _is_nonvisible_char(ch: str) -> bool:
    """Return True if ``ch`` is a control, formatting, or combining character.

    Args:
        ch: Single Unicode character to inspect.

    Returns:
        ``True`` for non-visible/combining/control codepoints, ``False``
        otherwise.
    """
    cp = ord(ch)
    if (
        cp < 0x20
        or (0x7F <= cp <= 0x9F)
        or (0xFE00 <= cp <= 0xFE0F)
        or (0xE0100 <= cp <= 0xE01EF)
    ):
        return True
    return unicodedata.category(ch) in {
        "Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp", "Zs", "Mn", "Me", "Mc",
    }


def _canonical_words(text: str) -> list[str]:
    """Extract visible canonical word tokens after stripping markdown markers.

    Args:
        text: Input Markdown or plain text string.

    Returns:
        List of non-empty visible word tokens.
    """
    stripped = _EDGE_UNDERSCORE_RE.sub("", text.replace("*", ""))
    out: list[str] = []
    for tok in stripped.split():
        cleaned = "".join(c for c in tok if not _is_nonvisible_char(c))
        if cleaned:
            out.append(cleaned)
    return out


def count_words_all_three(text: str) -> dict[str, int]:
    """Compute ``str.split``, canonical, and tier-canonical word counts.

    Args:
        text: Input Markdown or plain text string.

    Returns:
        Dictionary with integer keys ``str_split``, ``canonical_words``, and
        ``tier_canonical_words``.
    """
    str_split = len(text.split())
    canonical = len(_canonical_words(text))
    tier_lines: list[str] = []
    in_fence = False
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if re.match(r"^\s*```", line):
            in_fence = not in_fence
            continue
        if in_fence:
            tier_lines.append(line)
        else:
            tier_lines.append(_MD_LINK_RE.sub(r"\1", line))
    tier_canonical = len(_canonical_words(" ".join(tier_lines)))
    return {
        "str_split": str_split,
        "canonical_words": canonical,
        "tier_canonical_words": tier_canonical,
    }


def _clip_field(text: str, *, max_words: int, max_chars: int) -> str:
    """Redact PII and clip a single metadata field by characters and words.

    Args:
        text: Raw field value.
        max_words: Maximum allowed whitespace-delimited words.
        max_chars: Maximum allowed characters before adding ``...``.

    Returns:
        Redacted and length-bounded string.
    """
    safe = SeatWallPolicy.redact_pii(str(text or "")).strip()
    if len(safe) > max_chars:
        safe = safe[: max(1, max_chars - 3)].rstrip() + "..."
    words = safe.split()
    if len(words) > max_words:
        return " ".join(words[: max(1, max_words - 1)]) + "..."
    return safe


def _clip_words(text: str, limit: int) -> str:
    """Redact PII and clip text to at most ``limit`` words.

    Args:
        text: Raw input text.
        limit: Maximum number of words to retain.

    Returns:
        Redacted string truncated to ``limit`` words (empty if ``limit <= 0``).
    """
    safe = SeatWallPolicy.redact_pii(str(text or "")).strip()
    if limit <= 0:
        return ""
    words = safe.split()
    if len(words) <= limit:
        return safe
    return " ".join(words[: max(1, limit - 1)]) + "..."


def _select_three_questions(
    seat: str, findings: Sequence[SlopFinding], *, q_words: int = 20
) -> tuple[str, str, str]:
    """Select exactly three deduplicated verification questions for a seat.

    Args:
        seat: Canonical seat identifier.
        findings: Ranked structural findings contributing primary questions.
        q_words: Maximum word length per question.

    Returns:
        Three-tuple of concise verification question strings.
    """
    qs: list[str] = []
    for f in findings:
        q = _clip_words(f.verification_question, q_words)
        if q and q not in qs:
            qs.append(q)
        if len(qs) == 3:
            break
    for fb in _FALLBACK_QUESTIONS[seat]:
        if len(qs) == 3:
            break
        q_fb = _clip_words(fb, q_words)
        if q_fb not in qs:
            qs.append(q_fb)
    return (qs[0], qs[1], qs[2])


def _sanitize_finding(f: SlopFinding) -> dict[str, str]:
    """Convert a ``SlopFinding`` into a PII-redacted, clipped dictionary.

    Args:
        f: Structural finding emitted by ``ClinicalSlopAnalyzer``.

    Returns:
        Sanitized finding dictionary safe for digest rendering.
    """
    return {
        "shape_id": f.shape_id,
        "severity": f.severity,
        "title": _clip_field(f.title, max_words=16, max_chars=96),
        "anchor": _clip_field(f.anchor, max_words=10, max_chars=64),
        "excerpt": SeatWallPolicy.redact_pii(f.excerpt),
        "explanation": SeatWallPolicy.redact_pii(f.explanation),
        "verification_question": SeatWallPolicy.redact_pii(
            f.verification_question
        ),
    }


def _overflow_notice(
    omitted_high: int,
    omitted_total: int,
    max_words: int,
    *,
    compact: bool = False,
) -> str:
    """Format the non-suppressible alert overflow banner when cap is exceeded.

    Args:
        omitted_high: Count of omitted HIGH-severity alerts.
        omitted_total: Total count of omitted alerts across severities.
        max_words: Active digest word ceiling.
        compact: Whether to emit the shorter banner form for tight budgets.

    Returns:
        Overflow warning string, or ``""`` when ``omitted_total <= 0``.
    """
    if omitted_total <= 0:
        return ""
    if compact:
        if omitted_high > 0:
            return (
                f"ALERT OVERFLOW: {omitted_high} additional HIGH safety "
                f"alert(s) ({omitted_total} omitted); inspect full output."
            )
        return (
            f"ALERT OVERFLOW: {omitted_total} additional MEDIUM alert(s) "
            f"omitted; inspect full output."
        )
    if omitted_high > 0:
        return (
            f"ALERT OVERFLOW: {omitted_high} additional HIGH safety alert(s) "
            f"({omitted_total} total omitted) exceed the {max_words}-word "
            f"summary window; inspect full analyzer output."
        )
    return (
        f"ALERT OVERFLOW: {omitted_total} additional MEDIUM alert(s) omitted "
        f"from the {max_words}-word summary window; inspect full analyzer "
        f"output."
    )


def _build_digest_model(
    case: dict[str, Any],
    seat: str,
    *,
    max_words: int = DEFAULT_MAX_WORDS,
    policy: SeatWallPolicy | None = None,
    analyzer: ClinicalSlopAnalyzer | None = None,
    findings: Sequence[SlopFinding] | None = None,
) -> dict[str, Any]:
    """Build the intermediate seat-scoped digest data model.

    Args:
        case: Raw case payload dictionary.
        seat: Canonical seat receiving the digest.
        max_words: Maximum target word count for overflow messaging.
        policy: Optional ``SeatWallPolicy`` override.
        analyzer: Optional ``ClinicalSlopAnalyzer`` override.
        findings: Optional precomputed sequence of ``SlopFinding`` items.

    Returns:
        Structured digest model dictionary containing seat-filtered facts,
        ranked findings, overflow counts, verification questions, and notice.

    Raises:
        ValueError: If ``case`` or ``seat`` fails validation.
    """
    validate_case_payload(case)
    pol = policy or SeatWallPolicy()
    seat = pol.validate_seat(seat)
    filtered = pol.filter_case(case, seat)

    # Run structural analyzer STRICTLY on the seat-filtered view so hidden
    # fields NEVER leak via findings.
    if findings is None:
        an = analyzer or ClinicalSlopAnalyzer()
        active_findings = an.analyze(filtered)
    else:
        active_findings = list(findings)

    ranked = sorted(
        active_findings,
        key=lambda x: (
            0 if x.severity == "HIGH" else 1,
            x.shape_id,
            x.anchor,
            x.title,
            x.excerpt,
        ),
    )
    shown = ranked[:4]
    omitted = ranked[len(shown) :]
    omitted_high = sum(1 for x in omitted if x.severity == "HIGH")
    high_total = sum(1 for x in ranked if x.severity == "HIGH")
    questions = _select_three_questions(seat, shown)

    case_id_safe = _clip_field(
        str(filtered.get("case_id") or ""), max_words=6, max_chars=48
    )
    claim_safe = (
        _clip_field(
            str(filtered.get("claim_number") or ""),
            max_words=4,
            max_chars=40,
        )
        or "N/A"
    )
    doi_safe = (
        _clip_field(
            str(filtered.get("injury_date") or ""), max_words=3, max_chars=24
        )
        or "N/A"
    )
    status_safe = (
        _clip_field(
            str(filtered.get("claim_status") or ""),
            max_words=3,
            max_chars=24,
        )
        or "open"
    )

    ws = filtered.get("work_status") or {}
    duty_safe = (
        _clip_field(
            str(ws.get("duty_level") or ""), max_words=8, max_chars=64
        )
        or "Not recorded"
    )
    through_safe = _clip_field(
        str(ws.get("effective_through") or ""), max_words=3, max_chars=24
    )
    restrictions = sorted(
        r_clean
        for r_clean in (
            SeatWallPolicy.redact_pii(str(r)).strip()
            for r in (ws.get("restrictions") or [])
        )
        if r_clean
    )[:4]

    facts: list[str] = [
        f"Claim `{claim_safe}` (DOI {doi_safe}, status: {status_safe}).",
        f"Duty level: {duty_safe}"
        + (f" through {through_safe}." if through_safe else "."),
    ]
    if restrictions:
        facts.append(
            "Restrictions: " + _clip_words("; ".join(restrictions), 20) + "."
        )
    else:
        facts.append("Restrictions: none listed on this seat slice.")

    if seat in ("doctor", "nurse") and filtered.get("diagnosis"):
        dx = filtered["diagnosis"]
        dx_desc = (
            _clip_field(
                str(dx.get("description") or ""), max_words=12, max_chars=80
            )
            or "Recorded"
        )
        dx_code = _clip_field(
            str(dx.get("icd10") or ""), max_words=2, max_chars=16
        )
        facts.append(
            f"Diagnosis: {dx_desc} ({dx_code})."
            if dx_code
            else f"Diagnosis: {dx_desc}."
        )
    elif seat == "employer" and "accommodation" in filtered:
        acc = filtered.get("accommodation") or {}
        ans = (
            _clip_field(
                str(acc.get("answer") or ""), max_words=6, max_chars=48
            )
            or "Pending"
        )
        facts.append(f"Accommodation status: {ans}.")
    elif seat == "worker":
        notice = ws.get("update_waiting_notice")
        if notice:
            facts.append(_clip_words(str(notice), 18))
    elif seat == "adjuster":
        pending_n = sum(
            1
            for a in filtered.get("authorizations", [])
            if normalize_scan_text(str(a.get("status") or "")).strip().lower()
            in ("pending", "under review", "requested")
        )
        facts.append(f"Pending authorization requests: {pending_n}.")

    return {
        "schema": "monkey_digest_clinical_digest/v1",
        "case_id": case_id_safe,
        "seat": seat,
        "seat_title": _SEAT_TITLES[seat],
        "synthetic": filtered.get("synthetic") is True,
        "facts": facts[:5],
        "findings": [_sanitize_finding(f) for f in shown],
        "all_ranked_findings": [_sanitize_finding(f) for f in ranked],
        "findings_total": len(ranked),
        "findings_high_total": high_total,
        "findings_shown": len(shown),
        "omitted_high_count": omitted_high,
        "omitted_total_count": len(omitted),
        "overflow_notice": _overflow_notice(
            omitted_high, len(omitted), max_words
        ),
        "cangjie_x_no_slop_detected": len(ranked) == 0,
        "verification_questions": list(questions),
        "disclaimer": DISCLAIMER,
        "certifies_zero_unknowns": False,
        "filtered_case": filtered,
    }


def _recompute_trimmed_view(
    model: dict[str, Any],
    *,
    keep_n: int,
    max_words: int,
    fact_words: int,
    q_words: int,
    max_facts: int,
    compact_chrome: bool = False,
) -> dict[str, Any]:
    """Create a trimmed digest view preserving exact omitted alert counts.

    Args:
        model: Full intermediate digest model from ``_build_digest_model``.
        keep_n: Number of top-ranked findings to display inline.
        max_words: Active digest word ceiling.
        fact_words: Maximum words retained per fact bullet.
        q_words: Maximum words retained per verification question.
        max_facts: Maximum number of fact bullets retained.
        compact_chrome: Whether to emit compact section headings and banner.

    Returns:
        Trimmed copy of ``model`` with recomputed overflow counts and notice.
    """
    all_ranked = model["all_ranked_findings"]
    shown = all_ranked[:keep_n]
    omitted = all_ranked[len(shown) :]
    omitted_high = sum(1 for x in omitted if x["severity"] == "HIGH")
    facts_trimmed = [
        _clip_words(f, fact_words) for f in model["facts"][:max_facts]
    ]
    qs_trimmed = [
        _clip_words(q, q_words) for q in model["verification_questions"]
    ]
    return {
        **model,
        "facts": facts_trimmed,
        "findings": shown,
        "findings_shown": len(shown),
        "omitted_high_count": omitted_high,
        "omitted_total_count": len(omitted),
        "overflow_notice": _overflow_notice(
            omitted_high,
            len(omitted),
            max_words,
            compact=compact_chrome,
        ),
        "verification_questions": qs_trimmed,
    }


def render_seat_digest(
    case: dict[str, Any],
    seat: str,
    *,
    fmt: str = "markdown",
    max_words: int = DEFAULT_MAX_WORDS,
    policy: SeatWallPolicy | None = None,
    analyzer: ClinicalSlopAnalyzer | None = None,
    findings: Sequence[SlopFinding] | None = None,
) -> str:
    """Render a seat-scoped <=``max_words`` digest in Markdown, HTML, or JSON.

    Args:
        case: Raw case payload dictionary.
        seat: Canonical seat receiving the digest.
        fmt: Output format: ``"markdown"``, ``"html"``, or ``"json"``.
        max_words: Maximum word ceiling in ``[100, 400]`` enforced across all
            three word counters for Markdown output.
        policy: Optional ``SeatWallPolicy`` override.
        analyzer: Optional ``ClinicalSlopAnalyzer`` override.
        findings: Optional precomputed sequence of ``SlopFinding`` items.

    Returns:
        Rendered digest string in the requested format.

    Raises:
        ValueError: If ``max_words`` is out of range, ``fmt`` is invalid,
            ``case``/``seat`` fail validation, or the word budget cannot be
            satisfied.
    """
    if (
        not isinstance(max_words, int)
        or isinstance(max_words, bool)
        or max_words < 100
        or max_words > 400
    ):
        raise ValueError("max_words must be an integer between 100 and 400.")
    if fmt not in ("markdown", "html", "json"):
        raise ValueError("fmt must be 'markdown', 'html', or 'json'.")

    model = _build_digest_model(
        case,
        seat,
        max_words=max_words,
        policy=policy,
        analyzer=analyzer,
        findings=findings,
    )

    if fmt == "json":
        compact = {
            k: v
            for k, v in model.items()
            if k not in ("filtered_case", "all_ranked_findings")
        }
        return canonical_json(compact)

    if fmt == "markdown":
        # Progressive budget-fitting: clip excerpts/facts BEFORE trimming
        # finding rows, and ALWAYS preserve exact omitted HIGH count in the
        # non-suppressible overflow banner.
        schedules = (
            (4, 14, 24, 20, 5, False),
            (4, 8, 18, 18, 5, False),
            (4, 4, 14, 16, 4, False),
            (4, 0, 12, 14, 4, False),
            (3, 6, 14, 14, 4, False),
            (2, 6, 12, 12, 4, False),
            (2, 0, 10, 10, 3, False),
            (1, 0, 10, 9, 3, False),
            (1, 0, 8, 7, 2, False),
            (1, 0, 6, 6, 2, True),
            (0, 0, 6, 5, 2, True),
            (0, 0, 5, 4, 1, True),
        )
        md = ""
        for keep_n, ex_w, fact_w, q_w, max_f, compact_chrome in schedules:
            view = _recompute_trimmed_view(
                model,
                keep_n=keep_n,
                max_words=max_words,
                fact_words=fact_w,
                q_words=q_w,
                max_facts=max_f,
                compact_chrome=compact_chrome,
            )
            md = _render_markdown(
                view, excerpt_words=ex_w, compact_chrome=compact_chrome
            )
            if max(count_words_all_three(md).values()) <= max_words:
                return md
        raise ValueError(
            "Rendered digest could not satisfy requested max_words ceiling."
        )

    return _render_wcag_html(model)


def _render_markdown(
    model: dict[str, Any], *, excerpt_words: int, compact_chrome: bool = False
) -> str:
    """Render a digest model dictionary into Markdown.

    Args:
        model: Trimmed or full digest model dictionary.
        excerpt_words: Maximum words to include from each finding excerpt
            (``0`` omits excerpts).
        compact_chrome: Whether to emit shortened section headings for tight
            word ceilings.

    Returns:
        Formatted Markdown digest string.
    """
    if compact_chrome:
        lines: list[str] = [
            f"# Digest ({model['seat']}): {model['case_id']}",
            f"> {model['disclaimer']}",
            "## Facts",
        ]
        for fact in model["facts"]:
            lines.append(f"- {fact}")
        lines.append("## Checks")
        if model["findings_total"] == 0:
            lines.append("- Cangjie X: 0 shapes.")
        else:
            if model["overflow_notice"]:
                lines.append(f"- **{model['overflow_notice']}**")
            for f in model["findings"]:
                t_short = _clip_words(str(f["title"]), 7)
                lines.append(
                    f"- `{f['shape_id']}` ({f['severity']}) {t_short}"
                )
        lines.append("## Questions")
        for idx, q in enumerate(model["verification_questions"], 1):
            lines.append(f"{idx}. {q}")
        lines.extend(
            [
                "## Limits",
                "Local text checks only. `certifies_zero_unknowns: false`",
                "",
            ]
        )
        return "\n".join(lines)

    lines = [
        f"# Clinical Digest ({model['seat_title']}): {model['case_id']}",
        "",
        f"> {model['disclaimer']}",
        "",
        "## Seat-Scoped Facts",
        "",
    ]
    for fact in model["facts"]:
        lines.append(f"- {fact}")
    lines.extend(["", "## Structural Shape Checks (0-NN)", ""])
    if model["findings_total"] == 0:
        lines.append(
            "- Cangjie X abstention: 0 deterministic structural shapes fired "
            "on this seat slice."
        )
    else:
        if model["overflow_notice"]:
            lines.append(f"- **{model['overflow_notice']}**")
        for f in model["findings"]:
            f_title = _clip_field(str(f["title"]), max_words=16, max_chars=96)
            f_anchor = _clip_field(
                str(f["anchor"]), max_words=10, max_chars=64
            )
            if excerpt_words > 0:
                ex = _clip_words(str(f["excerpt"]), excerpt_words)
                lines.append(
                    f"- `{f['shape_id']}` ({f['severity']}) {f_title} "
                    f"at `{f_anchor}`: \"{ex}\""
                )
            else:
                lines.append(
                    f"- `{f['shape_id']}` ({f['severity']}) {f_title} "
                    f"at `{f_anchor}`."
                )
    lines.extend(["", "## Three PVF-T Verification Questions", ""])
    for idx, q in enumerate(model["verification_questions"], 1):
        lines.append(f"{idx}. {q}")
    lines.extend(
        [
            "",
            "## What We Cannot Say",
            "",
            "Deterministic checks inspect text structure on this seat slice "
            "only; not clinical or legal certification.",
            "- `certifies_zero_unknowns: false`",
            "",
        ]
    )
    return "\n".join(lines)


def _render_wcag_html(model: dict[str, Any]) -> str:
    """Render standalone zero-CDN WCAG 2.1 AA HTML (28 CFR Part 35).

    Uses Paper Day palette (#FAF8F4 / #1A1D21, 15.95:1 contrast), skip-link
    navigation, escaped HTML output, and ``role="alert"`` overflow banners.

    Args:
        model: Intermediate digest model dictionary.

    Returns:
        Complete standalone HTML5 document string.
    """
    e = html.escape
    facts_li = "".join(f"<li>{e(f)}</li>" for f in model["facts"])
    overflow_html = (
        f'<p class="overflow-banner" role="alert">'
        f"<strong>{e(model['overflow_notice'])}</strong></p>"
        if model["overflow_notice"]
        else ""
    )
    if model["findings_total"] == 0:
        findings_html = (
            '<p class="muted">Cangjie X abstention: 0 deterministic '
            "structural shapes fired on this seat slice.</p>"
        )
    else:
        cards = []
        for f in model["findings"]:
            badge_cls = (
                "badge-high" if f["severity"] == "HIGH" else "badge-med"
            )
            cards.append(
                '<article class="finding">'
                f'<div class="f-head"><span class="badge {badge_cls}">'
                f"{e(f['shape_id'])} {e(f['severity'])}</span> "
                f"<strong>{e(f['title'])}</strong></div>"
                f'<p class="anchor">Anchor: <code>{e(f["anchor"])}</code></p>'
                f"<blockquote>{e(_clip_words(f['excerpt'], 20))}</blockquote>"
                f"<p>{e(f['explanation'])}</p>"
                "</article>"
            )
        findings_html = overflow_html + "".join(cards)
    q_li = "".join(f"<li>{e(q)}</li>" for q in model["verification_questions"])
    title = f"Clinical Digest ({model['seat_title']}): {model['case_id']}"
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width,'
        ' initial-scale=1">\n'
        f"<title>{e(title)}</title>\n"
        "<style>\n"
        ":root{--bg:#FAF8F4;--fg:#1A1D21;--card:#FFFFFF;--border:#C7C2B8;"
        "--accent:#163A5F;--muted:#4A4F55;--high-bg:#FBE9E7;--high-fg:#7F1D1D;"
        "--med-bg:#FEF3C7;--med-fg:#6B4E00;}\n"
        "*{box-sizing:border-box;}\n"
        "body{margin:0;padding:1.5rem;background:var(--bg);color:var(--fg);"
        "font-family:system-ui,-apple-system,sans-serif;line-height:1.6;"
        "max-width:52rem;margin-inline:auto;}\n"
        ".skip-link{position:absolute;left:-9999px;top:0;"
        "background:var(--accent);"
        "color:#FFFFFF;padding:0.75rem 1rem;min-height:44px;}\n"
        ".skip-link:focus{left:1rem;top:1rem;"
        "outline:3px solid #D97706;z-index:10;}\n"
        "a:focus,button:focus{outline:3px solid #D97706;outline-offset:2px;}\n"
        "header,section{background:var(--card);border:1px solid var(--border);"
        "border-radius:10px;padding:1.1rem 1.3rem;margin-bottom:1rem;}\n"
        "h1{margin:0 0 0.5rem;font-size:1.45rem;color:var(--accent);}\n"
        "h2{margin:0 0 0.6rem;font-size:1.15rem;color:var(--accent);}\n"
        ".notice{background:#EEF3F8;border-left:4px solid var(--accent);"
        "padding:0.7rem 0.9rem;font-weight:600;}\n"
        ".overflow-banner{background:var(--high-bg);color:var(--high-fg);"
        "border-left:4px solid var(--high-fg);padding:0.7rem 0.9rem;"
        "margin:0.5rem 0 0.75rem;}\n"
        ".finding{border-top:1px solid var(--border);padding-top:0.75rem;"
        "margin-top:0.75rem;}\n"
        ".badge{display:inline-block;padding:0.15rem 0.5rem;border-radius:4px;"
        "font-size:0.82rem;font-weight:700;}\n"
        ".badge-high{background:var(--high-bg);color:var(--high-fg);}\n"
        ".badge-med{background:var(--med-bg);color:var(--med-fg);}\n"
        "blockquote{margin:0.4rem 0;padding:0.4rem 0.8rem;"
        "border-left:3px solid var(--border);background:var(--bg);}\n"
        ".muted{color:var(--muted);font-size:0.94rem;}\n"
        "nav a{display:inline-flex;align-items:center;min-height:44px;"
        "padding:0 0.75rem;margin-right:0.5rem;color:var(--accent);"
        "font-weight:600;}\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        '<a class="skip-link" href="#main-content">Skip to main content</a>\n'
        '<nav aria-label="Digest sections">'
        '<a href="#facts">Facts</a>'
        '<a href="#checks">Shape Checks</a>'
        '<a href="#questions">Verification Questions</a>'
        '<a href="#limits">Limits</a>'
        "</nav>\n"
        '<main id="main-content">\n'
        f'<header><h1>{e(title)}</h1>'
        f'<p class="notice">{e(model["disclaimer"])}</p></header>\n'
        f'<section id="facts"><h2>Seat-Scoped Facts</h2>'
        f"<ul>{facts_li}</ul></section>\n"
        f'<section id="checks"><h2>Structural Shape Checks (0-NN)</h2>'
        f"{findings_html}</section>\n"
        f'<section id="questions"><h2>Three PVF-T Verification Questions</h2>'
        f"<ol>{q_li}</ol></section>\n"
        '<section id="limits"><h2>What We Cannot Say</h2>'
        '<p class="muted">Deterministic checks inspect text structure on this '
        "seat slice only; they do not verify clinical truth or legal "
        "compliance. <code>certifies_zero_unknowns: false</code></p>"
        "</section>\n"
        "</main>\n"
        "</body>\n"
        "</html>\n"
    )
