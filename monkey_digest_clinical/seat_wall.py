# SPDX-License-Identifier: Apache-2.0
"""HIPAA 45 CFR 164.512(l), 164.502(b) & 42 CFR Part 2 Seat-Wall Engine.

Implements an EXP3R M2 factored bitmask rule index for 5 clinical and
workers'-compensation seats (doctor, nurse, adjuster, worker, employer):
  - Shared MAX_JSON_DEPTH = 32 enforced fail-closed across JSON intake and
    iterative recursive case/note screening (zero silent depth truncation).
  - Non-paginated Hard-Invariant Bypass for statutory minimum-necessary walls
    (45 CFR 164.512(l), 45 CFR 164.502(b), 45 CFR 164.312(a), 42 CFR Part 2).
  - Strict hard-lane alias ban: synonym aliases are forbidden on hard
    statutory axes/predicates and permitted only on soft triage silos.
  - 3+1 Magic Eye soft triage window (<=3 primary + <=1 secondary soft cards)
    with strictly causal Zhou/Shu exponentially-decayed MTF hot-zoning and
    explicit Cangjie X abstention when no soft triage card matches.
  - Fail-closed deep-copy case projection (`filter_case`) honoring custom
    HARD rules across all 5 seats, iterative key+value clinical-note
    screening, server-side per-seat write allowlist (`check_write`),
    NFKC/diacritic/confusable/filler/alphanumeric-skeleton clinical and
    42-CFR-Part-2 bleed screening, and deterministic PII detection/redaction.
"""

from __future__ import annotations

import copy
import json
import math
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Sequence

MAX_JSON_DEPTH = 32

CANONICAL_SEATS: tuple[str, ...] = (
    "doctor",
    "nurse",
    "adjuster",
    "worker",
    "employer",
)

POLICY_AXES: tuple[str, ...] = (
    "seat",
    "data_class",
    "release_state",
    "workflow_lane",
)

# Strictly scoped per-seat record write allowlist (defense-in-depth).
DEFAULT_SEAT_WRITE_ALLOWLIST: dict[str, frozenset[str]] = {
    "doctor": frozenset({
        "clinical_orders",
        "physician_answers",
        "work_note_draft",
        "ime_rebuttal",
    }),
    "nurse": frozenset({
        "visit_updates",
        "clinical_orders",
        "work_status_release",
        "accommodation_told",
        "care_coordination_notes",
        "review_drafts",
        "review_releases",
    }),
    "adjuster": frozenset({
        "authorization_decisions",
        "adjuster_questions",
        "employer_dispatch",
        "employer_contact",
        "claim_milestones",
    }),
    "worker": frozenset({"worker_questions", "mileage_log"}),
    "employer": frozenset({"accommodation_response"}),
}

# Invisible/blank filler codepoints stripped during Unicode folding.
_INVISIBLE_FILLERS: frozenset[str] = frozenset({
    "\u00ad", "\u034f", "\u061c", "\u115f", "\u1160",
    "\u180e", "\u2800", "\u3164", "\uffa0",
})

# Internal segregation sentinel strings emitted by nurse filter_case().
_INTERNAL_SEG_SENTINELS: frozenset[str] = frozenset({
    "NON_CLAIM_SEGREGATED_45_CFR_164_512_L",
    "UNSEGREGATED_NON_CLAIM_DETECTED",
})
# Schema boolean flag key names that must not trigger non-claim regexes.
_SCHEMA_BOOL_FLAG_KEYS: frozenset[str] = frozenset({"segregated_non_claim"})

# Cyrillic/Greek/Latin confusables, typographic quotes, and Unicode dashes
# folded to ASCII for fail-closed clinical, Part-2, and negation screening.
_CONFUSABLE_MAP: dict[int, str] = str.maketrans({
    # Cyrillic uppercase
    "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E",
    "\u041d": "H", "\u0406": "I", "\u0408": "J", "\u041a": "K",
    "\u041c": "M", "\u041e": "O", "\u0420": "P", "\u0405": "S",
    "\u0422": "T", "\u0425": "X", "\u0423": "Y", "\u0474": "V",
    "\u04ae": "Y", "\u04ba": "H", "\u04c0": "I", "\u0500": "D",
    "\u051c": "W",
    # Cyrillic lowercase
    "\u0430": "a", "\u0435": "e", "\u0456": "i", "\u0458": "j",
    "\u043a": "k", "\u043c": "m", "\u043d": "h", "\u043e": "o",
    "\u0440": "p", "\u0441": "c", "\u0455": "s", "\u0442": "t",
    "\u0443": "y", "\u0445": "x", "\u0475": "v", "\u04bb": "h",
    "\u04af": "y", "\u04cf": "l", "\u0501": "d", "\u051d": "w",
    # Greek uppercase & lunate
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z",
    "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M",
    "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T",
    "\u03a5": "Y", "\u03a7": "X", "\u03d2": "Y", "\u03f9": "C",
    # Greek lowercase, lunate/final sigma & dotless/script Latin
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k",
    "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c2": "c",
    "\u03c4": "t", "\u03c5": "u", "\u03c7": "x", "\u03d0": "b",
    "\u03f0": "k", "\u03f1": "p", "\u03f2": "c", "\u03f3": "j",
    "\u03f5": "e", "\u0131": "i", "\u0237": "j", "\u0251": "a",
    "\u0261": "g",
    # Unicode dashes
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-",
    "\u2014": "-", "\u2015": "-", "\u2212": "-", "\ufe58": "-",
    "\ufe63": "-", "\uff0d": "-",
    # Typographic apostrophes & quotes (including guillemets and primes)
    "\u2018": "'", "\u2019": "'", "\u02bc": "'", "\u02b9": "'",
    "\u2032": "'", "\uff07": "'", "\u2039": "'", "\u203a": "'",
    "\u201c": '"', "\u201d": '"', "\u2033": '"', "\uff02": '"',
    "\u00ab": '"', "\u00bb": '"',
})

_ALNUM_FRAG_RE = re.compile(r"[A-Za-z0-9]+")
_TOKEN_EDGE_WRAP = "\"()[]{};,"
_TOKEN_INTERNAL_SPLIT_RE = re.compile(
    r"(?<=[A-Za-z0-9])[^A-Za-z0-9\s.]+(?=[A-Za-z0-9])"
)
_TOKEN_LETTER_DOT_RE = re.compile(r"(?<=[A-Za-z])\.+(?=[A-Za-z])")
_ICD10_PREFIX3_RE = re.compile(
    r"^(?:[A-TV-Z][0-9]{2}|O[0-9][0-9A-Za-z])$", re.I
)
_STRICT_DATE_RE = re.compile(r"^(?:\d{4}-\d{2}-\d{2}|\d{2}/\d{2}/\d{4})$")
_ALLOWED_CLAIM_STATUSES = frozenset(
    {"open", "closed", "pending", "resolved", "reopened", ""}
)
_ALLOWED_ACCOM_ANSWERS = frozenset({"yes", "no", "part", "pending", ""})


def _fold_unicode_preserving_newlines(
    text: str, *, strip_special_ws: bool = False
) -> str:
    """Fold Unicode confusables, NFKC, diacritics, and fillers with newlines.

    Args:
        text: Raw input text to normalize.
        strip_special_ws: When ``True``, removes ASCII tabs and non-ASCII
            Unicode ``Zs`` spaces before NFKC normalization so hidden
            intra-token whitespace does not split words.

    Returns:
        Normalized string with line breaks mapped to ``\\n``.
    """
    if not text:
        return ""
    raw = str(text)
    # Strip non-ASCII Zs compatibility spaces and ASCII tabs (\t) BEFORE NFKC
    # so U+00A0/U+2002/U+2003/U+2009/U+200A/U+202F/U+3000/\t are removed
    # instead of normalized into ASCII 0x20 spaces.
    if strip_special_ws:
        raw = "".join(
            ch
            for ch in raw
            if ch != "\t"
            and not (unicodedata.category(ch) == "Zs" and ch != " ")
        )
    pre_folded = raw.translate(_CONFUSABLE_MAP)
    nfkc = unicodedata.normalize("NFKC", pre_folded)
    nfd = unicodedata.normalize("NFD", nfkc)
    chars: list[str] = []
    for ch in nfd:
        if ch in _INVISIBLE_FILLERS:
            continue
        cat = unicodedata.category(ch)
        if cat in ("Cf", "Mn", "Me", "Mc"):
            continue
        if ch in ("\r", "\n") or cat in ("Zl", "Zp"):
            chars.append("\n")
        elif ch == "\t":
            if not strip_special_ws:
                chars.append(" ")
        elif cat == "Zs" and ch != " ":
            if not strip_special_ws:
                chars.append(" ")
        elif cat == "Cc":
            continue
        else:
            chars.append(ch)
    return "".join(chars).translate(_CONFUSABLE_MAP)


def normalize_scan_text(text: str) -> str:
    """Normalize text via NFKC, diacritic/filler removal, and confusable fold.

    Args:
        text: Raw input text.

    Returns:
        Single-line normalized scan string with newlines replaced by spaces.
    """
    folded = _fold_unicode_preserving_newlines(text)
    return folded.replace("\n", " ")


def _fold_for_window_scan(text: str) -> str:
    """Fold Unicode while preserving raw separator kinds for window scans.

    Keeps ``\\t``, ``\\n``, and non-ASCII ``Zs`` (mapped to ``\\u00a0``)
    distinct from plain ASCII space so sliding fragment windows separate
    normal spaces from obfuscation gaps.

    Args:
        text: Raw input text.

    Returns:
        Folded string retaining separator markers.
    """
    if not text:
        return ""
    out: list[str] = []
    for ch in str(text):
        if ch in _INVISIBLE_FILLERS:
            continue
        if ch in ("\t", "\r", "\n"):
            out.append("\n" if ch == "\r" else ch)
            continue
        cat_raw = unicodedata.category(ch)
        if cat_raw in ("Zl", "Zp"):
            out.append("\n")
            continue
        if cat_raw == "Zs" and ch != " ":
            out.append("\u00a0")
            continue
        if cat_raw in ("Cf", "Cc"):
            continue
        mapped = ch.translate(_CONFUSABLE_MAP)
        nfd = unicodedata.normalize(
            "NFD", unicodedata.normalize("NFKC", mapped)
        )
        for sub in nfd:
            if sub in _INVISIBLE_FILLERS:
                continue
            sub_cat = unicodedata.category(sub)
            if sub_cat in ("Cf", "Mn", "Me", "Mc", "Cc"):
                continue
            out.append(sub.translate(_CONFUSABLE_MAP))
    return "".join(out)


def _norm_gap(gap: str) -> str:
    """Collapse repeated ASCII spaces and identical punctuation runs in a gap.

    Args:
        gap: Raw separator substring between two alphanumeric fragments.

    Returns:
        Collapsed gap string (for example, ``"-------"`` -> ``"-"``).
    """
    g = re.sub(r" +", " ", gap)
    g = re.sub(r"([^A-Za-z0-9\s])\1+", r"\1", g)
    g = re.sub(r"(?: ([^A-Za-z0-9\s]))+(?= )", r" \1", g)
    return g


def _is_balanced_single_char_bracket_gaps(norm_gaps: list[str]) -> bool:
    """Check whether single-char fragments use balanced bracket/quote gaps.

    Args:
        norm_gaps: Normalized separator strings between adjacent fragments.

    Returns:
        ``True`` if gaps match balanced space-adjacent bracket or quote pairs
        (such as ``H (I) V`` or ``H [I] V``).
    """
    allowed = {' (', ') ', ' [', '] ', ' {', '} ', ' "', '" ', ' '}
    if not all(g in allowed for g in norm_gaps):
        return False
    pairs = {(' (', ') '), (' [', '] '), (' {', '} '), (' "', '" ')}
    return any(o in norm_gaps and c in norm_gaps for o, c in pairs)


def _is_valid_icd_spaced_dot_gap(
    norm_g: str, left_frag: str, right_frag: str
) -> bool:
    """Allow ``". "`` between an ICD-10 prefix and a digit-starting suffix.

    Args:
        norm_g: Normalized separator between fragments.
        left_frag: Fragment immediately preceding the separator.
        right_frag: Fragment immediately following the separator.

    Returns:
        ``True`` for spaced-dot ICD-10 patterns (e.g. ``B. 20``, ``F. 11.20``).
    """
    if norm_g != ". ":
        return False
    if not right_frag or not right_frag[0].isdigit():
        return False
    return (
        (len(left_frag) == 1 and left_frag.isalpha())
        or bool(_ICD10_PREFIX3_RE.fullmatch(left_frag))
    )


def _is_valid_obf_gap(gap: str) -> bool:
    """Check whether a separator between multi-char fragments is obfuscation.

    Rejects clause breaks (comma/semicolon), sentence-ending ``". "``, and
    spaced parentheses or quotes.

    Args:
        gap: Raw separator string between adjacent fragments.

    Returns:
        ``True`` if ``gap`` is a bounded obfuscation separator.
    """
    if not gap:
        return False
    norm_g = _norm_gap(gap)
    if len(norm_g) > 6:
        return False
    if "," in norm_g or ";" in norm_g:
        return False
    if norm_g.startswith(".") and " " in norm_g:
        return False
    if " " in norm_g and any(c in norm_g for c in '()[]{}"'):
        return False
    return True


def _inplace_token_clean_view(base_text: str) -> str:
    """Collapse intra-token obfuscation punctuation while keeping word spaces.

    Restores multi-word phrase detection (e.g. ``men-tal health``,
    ``sub-stance abuse``, ``C-T scan``) and arbitrary-length single-token
    splits (e.g. ``d-e-p-r-e-s-s-i-o-n``) without gluing adjacent words.

    Args:
        base_text: Space-delimited normalized text.

    Returns:
        Cleaned string with intra-token separators collapsed.
    """
    out: list[str] = []
    for tok in base_text.split():
        core = (
            tok.strip(_TOKEN_EDGE_WRAP)
            .strip(".")
            .rstrip(":!?")
            .strip(_TOKEN_EDGE_WRAP)
            .strip(".")
        )
        if not core:
            continue
        core = _TOKEN_INTERNAL_SPLIT_RE.sub("", core)
        core = _TOKEN_LETTER_DOT_RE.sub("", core)
        if core:
            out.append(core)
    return " ".join(out)


def _sliding_fragment_window_view(text: str) -> str:
    """Emit isolated k-fragment window candidates (k=2..16) across obf gaps.

    Args:
        text: Raw input text.

    Returns:
        Space-joined deduplicated candidate tokens reconstructed from
        obfuscated alphanumeric fragments.
    """
    folded = _fold_for_window_scan(text)
    frags = list(_ALNUM_FRAG_RE.finditer(folded))
    n = len(frags)
    if n < 2:
        return ""
    all_parts = [f.group(0) for f in frags]
    all_gaps = [
        folded[frags[j].end() : frags[j + 1].start()] for j in range(n - 1)
    ]
    all_norm_gaps = [_norm_gap(g) for g in all_gaps]
    all_ok_len = [bool(ng) and len(ng) <= 6 for ng in all_norm_gaps]
    all_valid_obf = [
        ok and _is_valid_obf_gap(g) for ok, g in zip(all_ok_len, all_gaps)
    ]
    all_has_dot = ["." in g for g in all_gaps]

    cands: list[str] = []
    for i in range(n):
        max_k = min(16, n - i)
        for k in range(2, max_k + 1):
            end_g = i + k - 1
            if not all_ok_len[end_g - 1]:
                break
            parts = all_parts[i : i + k]
            norm_gaps = all_norm_gaps[i:end_g]
            all_single_char = all(len(p) == 1 for p in parts)

            if all_single_char and k >= 3:
                # Single-char initialisms: allow spaces, uniform '. '/','/';',
                # balanced brackets/quotes, or standard obf gaps.
                ok_window = (
                    all(all_valid_obf[i:end_g])
                    or set(norm_gaps) <= {". "}
                    or set(norm_gaps) <= {", "}
                    or set(norm_gaps) <= {"; "}
                    or set(norm_gaps) <= {","}
                    or set(norm_gaps) <= {";"}
                    or _is_balanced_single_char_bracket_gaps(norm_gaps)
                )
                if not ok_window:
                    continue
            else:
                # Multi-char fragments: allow standard obf gaps or ICD-10
                # spaced-dot gaps; never merge across plain ASCII ' '.
                ok_multi = True
                for j in range(i, end_g):
                    ng = all_norm_gaps[j]
                    if ng.strip(" ") == "":
                        ok_multi = False
                        break
                    if all_valid_obf[j]:
                        continue
                    if _is_valid_icd_spaced_dot_gap(
                        ng, all_parts[j], all_parts[j + 1]
                    ):
                        continue
                    ok_multi = False
                    break
                if not ok_multi:
                    continue

            cands.append("".join(parts))
            if any(all_has_dot[i:end_g]):
                cands.append("".join(parts[:-1]) + "." + parts[-1])
                if k >= 3:
                    cands.append(
                        "".join(parts[:-2]) + "." + "".join(parts[-2:])
                    )
    return " ".join(dict.fromkeys(cands))


def _deobfuscate_variants(text: str) -> tuple[str, ...]:
    """Build 5 orthogonal, boundary-preserving scan views of input text.

    Views constructed:
      1. ``raw_norm``: NFKC + diacritic/filler/confusable-folded text
         preserving spaces and punctuation.
      2. ``sep_spaced``: non-alphanumeric delimiters replaced by spaces
         (catches dict keys like ``HIV_B20``, ``42_CFR_Part_2``).
      3. ``inplace_clean``: per-token intra-word collapse preserving spaces
         (multi-word phrases and arbitrary-length words).
      4. ``no_special_ws_inplace``: same after stripping ``\\t`` and
         non-ASCII ``Zs`` (catches ``'men\\ttal health'``, ``'C\\tT scan'``).
      5. ``window_view``: isolated sliding alphanumeric fragment windows
         (k=2..16) immune to prefix/suffix gluing.

    Args:
        text: Raw input text to deobfuscate.

    Returns:
        Deduplicated tuple of normalized scan views.
    """
    if not text:
        return ("",)
    folded_nl = _fold_unicode_preserving_newlines(
        text, strip_special_ws=False
    )
    raw_norm = folded_nl.replace("\n", " ")
    sep_spaced = re.sub(r"[^A-Za-z0-9.\s-]+", " ", raw_norm)
    inplace_clean = _inplace_token_clean_view(raw_norm)
    no_special_ws = _fold_unicode_preserving_newlines(
        text, strip_special_ws=True
    ).replace("\n", " ")
    no_special_ws_inplace = _inplace_token_clean_view(no_special_ws)
    window_view = _sliding_fragment_window_view(text)
    views = [
        v
        for v in (
            raw_norm,
            sep_spaced,
            inplace_clean,
            no_special_ws,
            no_special_ws_inplace,
            window_view,
        )
        if v
    ]
    return tuple(dict.fromkeys(views)) or ("",)


_ID_LABEL_SEP = (
    r"(?:\s+(?:number\b|num\.?(?![A-Za-z0-9])|no\.?(?![A-Za-z0-9])|#)"
    r"|\s*#)?(?:\s*[:#-]){0,2}\s*"
)

_ADDR_NON_STREET_WORDS = (
    r"lbs?|pounds?|kg|kgs?|oz|mg|mcg|ml|hours?|hrs?|minutes?|mins?|days?|"
    r"weeks?|wks?|months?|mos?|years?|yrs?|visits?|sessions?|times?|reps?|"
    r"sets?|steps?|"
    r"ft|feet|foot|inches?|cm|mm|meters?|degrees?|deg|percent|pct|"
    r"per|with|by|from|to|for|in|on|at|of|into|onto|after|before|under|"
    r"over|during|without|via|"
    r"each|both|every|either|neither|any|only|max|min|total|limit|no|not|"
    r"or|and|than|"
    r"approved|ordered|denied|pending|completed|remaining|scheduled|"
    r"recommended|prescribed"
)
_ADDR_WORD = rf"(?!(?:{_ADDR_NON_STREET_WORDS})\b)[A-Za-z0-9]+"
_ADDR_DR_TITLE_LOOKAHEAD = (
    r"(?!(?-i:\.?\s+(?!Suite\b|Ste\b|Apt\b|Unit\b|Bldg\b|Building\b|Floor\b|"
    r"Fl\b|Room\b|Rm\b|"
    r"North\b|South\b|East\b|West\b)[A-Z]"
    r"(?:\.|[A-Za-z'\-]*[a-z]\b|\b(?=\s+[A-Z][A-Za-z'\-]*[a-z]\b))))"
)

# Deterministic identifier scanner (45 CFR 164.514(b) subset), covering
# repeated [-./_:\s]+ separators, compact YYYYMMDD/MMDDYYYY/DDMMYYYY DOBs,
# DD-MM-YYYY, spaced DOBs, YYYY-Mon-DD, unified multi-char label connectors,
# digit-bearing MRNs, and street addresses without clobbering restrictions.
_DEID_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ssn",
        re.compile(
            r"(?<!\d)\d{3}[-./_:\s]+\d{2}[-./_:\s]+\d{4}(?!\d)"
            r"|(?:\b(?:ssn|social\s+security)\b|\bs\.s\.n\.?(?![A-Za-z0-9])"
            r"|\bss(?=\s*(?:no\.?(?![A-Za-z0-9])|num(?:ber)?\b|#)))"
            rf"{_ID_LABEL_SEP}\d{{3}}[-./_:\s]*\d{{2}}[-./_:\s]*\d{{4}}(?!\d)",
            re.I,
        ),
    ),
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    (
        "phone",
        re.compile(
            r"(?:\+?1[-./_:\s]*)?"
            r"(?:\(\s*[2-9]\d{2}\s*\)[-./_:\s]*|(?<!\d)[2-9]\d{2}[-./_:\s]+)"
            r"(?!555)\d{3}[-./_:\s]*\d{4}(?!\d)"
            r"|(?<!\d)1?[2-9]\d{2}(?!555)\d{7}(?!\d)",
        ),
    ),
    (
        "dob",
        re.compile(
            r"(?:\b(?:dob|date of birth|birthdate|birth date|"
            r"born(?:\s+on)?)\b|\bd\.o\.b\.?(?![A-Za-z0-9]))"
            r"[^0-9A-Za-z]{0,12}"
            r"(?:\d{1,2}[/._:\s-]+\d{1,2}[/._:\s-]+\d{2,4}|"
            r"\d{4}[/._:\s-]+\d{1,2}[/._:\s-]+\d{1,2}|"
            r"(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])|"
            r"(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?:19|20)\d{2}|"
            r"(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])(?:19|20)\d{2}|"
            r"\d{4}[-./_:\s]+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|"
            r"dec)[a-z]*[-./_:\s]+\d{1,2}\b|"
            r"\d{1,2}[-./_:\s]+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|"
            r"nov|dec)[a-z]*[-./_:\s]+\d{2,4}|"
            r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*"
            r"[-./_:\s]+\d{1,2},?[-./_:\s]+\d{2,4})",
            re.I,
        ),
    ),
    (
        "npi",
        re.compile(
            rf"(?:\bnpi\b|\bn\.p\.i\.?(?![A-Za-z0-9])){_ID_LABEL_SEP}"
            r"\d{10}(?!\d)",
            re.I,
        ),
    ),
    (
        "mrn",
        re.compile(
            r"(?:\bmrn\b|\bm\.r\.n\.?(?![A-Za-z0-9])|\bmedical\s+record"
            r"(?=\s*(?:number\b|num\.?(?![A-Za-z0-9])|no\.?(?![A-Za-z0-9])"
            rf"|#|:))){_ID_LABEL_SEP}"
            r"(?=[A-Za-z0-9-]*\d)[A-Za-z0-9-]{4,}\b",
            re.I,
        ),
    ),
    (
        "address",
        re.compile(
            r"\bP\.?\s*O\.?\s*Box\s+\d+\b"
            rf"|\b\d{{1,6}}\s+(?:[NSEW]\.?\s+)?{_ADDR_WORD}"
            rf"(?:\s+{_ADDR_WORD}){{0,3}}\s+"
            r"(?:"
            r"(?:St|Street|Ave|Avenue|Rd|Road|Blvd|Boulevard|Ln|Lane|Drive|"
            r"Ct|Court|"
            r"Way|Pl|Place|Cir|Circle|Pkwy|Parkway|Ter|Terrace|Trl|Trail|"
            r"Loop|Sq|Square)\b\.?"
            rf"|Dr\b\.?{_ADDR_DR_TITLE_LOOKAHEAD}"
            r")",
            re.I,
        ),
    ),
)

# Unrelated non-claim, behavioral health, psychotherapy, reproductive,
# HIV/STI, and 42 CFR Part 2 terms.
UNRELATED_HISTORY_RE = re.compile(
    r"\b(?:"
    r"psychotherap\w*|psychiatric|psychos(?:is|es)|psychotic|ptsd|"
    r"post[- ]?traumatic stress|schizophren\w*|bipolar|"
    r"depression|depressive|anxiety|counseling|suicid\w*|self[- ]?harm|"
    r"antidepressant|ssri|snri|mental health|behavioral health|"
    r"methadone|suboxone|buprenorphine|naloxone|narcan|naltrexone|vivitrol|"
    r"disulfiram|antabuse|acamprosate|"
    r"opioid|addiction|(?:substance|drug|alcohol|addiction|opioid|detox|"
    r"behavioral|inpatient\s+(?:substance|drug|alcohol|addiction|"
    r"psychiatric))\s+rehab\w*|"
    r"rehab\w*\s+(?:clinic\s+for\s+(?:addiction|alcohol|opioid|substance|"
    r"drug)|for\s+(?:addiction|alcohol|opioid|substance|drug)|detox)|"
    r"alcohol\s*(?:detox|use|abuse|disorder)|detox\w*|aa\s+counseling|"
    r"narcotics anonymous|"
    r"substance\s*(?:use|abuse|disorder)|42\s*cfr\s*part[\s-]*2|"
    r"part[\s-]*2[\s-]+(?:program|clinic|record)|"
    r"sud|oud|aud|moud|bup|ect|mdd|cbt|dbt|emdr|iop|php|"
    r"mat\s+(?:clinic|dosing|program|visit|treatment|therapy|med\w*|"
    r"maint\w*|group|counsel\w*)|"
    r"art\s+(?:clinic|refill|therapy|regimen|med\w*|follow[- ]?up|visit|"
    r"care|dosing)|"
    r"pre[- ]?exposure\s+prophylaxis|hiv\s+prep|prep\s+(?:clinic|refill|"
    r"therapy|regimen|med\w*|follow[- ]?up|visit|care|dosing|hiv|script|"
    r"prescription)|"
    r"ob[/ -]?gyn|obgyn|miscarriage|pregnan\w*|prenatal|fertility|ivf|"
    r"abortion|contraception|gynecolog\w*|obstetric\w*|mammogram|"
    r"hiv|aids|antiretroviral|haart|hcv|hbv|hep\s*[bc]|hepatitis|syphilis|"
    r"gonorrhea|chlamydia|herpes|sti|std|"
    r"insulin(?:[- ]?dependent)?|diabet\w*|chemotherap\w*|oncolog\w*|"
    r"cancer|dialysis|lupus|colonoscopy|"
    r"unrelated prior|non[- ]?industrial|non[- ]?claim"
    r")\b",
    re.I,
)

# Long unambiguous stems (>=7 chars) matched against alphanumeric skeleton to
# catch arbitrary non-alphanumeric interleaving (e.g. m!e@t#h$a%d^o&n*e).
_SKELETON_UNRELATED_RE = re.compile(
    r"(?:psychotherap|psychiatric|psychosis|psychotic|schizophren|"
    r"antidepressant|depression|depressive|"
    r"bipolar|counseling|addiction|methadone|suboxone|buprenorphine|"
    r"naloxone|naltrexone|vivitrol|"
    r"disulfiram|antabuse|acamprosate|cfrpart2|miscarriage|pregnan|prenatal|"
    r"fertility|abortion|"
    r"contraception|gynecolog|obstetric|mammogram|antiretroviral|hepatitis|"
    r"syphilis|gonorrhea|"
    r"chlamydia|chemotherap|oncolog|dialysis|colonoscopy|selfharm)",
    re.I,
)
_SKELETON_CLINICAL_EXTRA_RE = re.compile(
    r"(?:herniation|radiculopath|rotatorcuff|meniscus|arthroscop|surgery|"
    r"surgical|"
    r"fracture|stenosis|diagnos|pathology|neuropath|tendonitis|bursitis|"
    r"discectom|laminectom|carpaltunnel|concussion|spondyl|epidural|"
    r"steroidinjection)",
    re.I,
)

# Case-sensitive clinical/Part-2 acronyms matched anywhere in uppercase.
_SENSITIVE_ABBREV_CS_RE = re.compile(
    r"\b(?:SUD|OUD|AUD|MOUD|MAT|BUP|ECT|MDD|PrEP|ART|HIV|AIDS|HCV|HBV|"
    r"PTSD|CBT|DBT|EMDR|SNRI|IOP|PHP|STI|STD)\b"
)

# Dotted ICD-10 (case-insensitive, incl. O9A.*) vs 3-char undotted ICD-10
# (case-sensitive), plus sensitive Part-2/HIV/psych/OB ICD-10 codes.
_ICD10_DOTTED_RE = re.compile(
    r"\b(?:[A-TV-Z][0-9]{2}|O[0-9][0-9A-Z])\.[0-9A-Za-z]{1,4}\b", re.I
)
_ICD10_3CHAR_CS_RE = re.compile(
    r"\b(?:A5[0-9]|B1[5-9]|B20|C[0-9]{2}|E1[0-4]|F[0-9]{2}|G[0-9]{2}|"
    r"I[0-9]{2}|M[0-9]{2}|N[0-9]{2}|O[0-9][0-9A-Z]|S[0-9]{2}|T[0-8][0-9]|"
    r"Z21)\b"
)
_ICD10_SENSITIVE_ANY_CS_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:A5[0-9]|B1[5-9]|B20|F[0-9]{2}|O[0-9][0-9A-Z]|Z21)"
    r"(?:\.[0-9A-Za-z]{1,4})?(?![A-Za-z0-9])"
)
_ICD10_SENSITIVE_DOTTED_CI_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:A5[0-9]|B1[5-9]|B20|F[0-9]{2}|O[0-9][0-9A-Z]|Z21)"
    r"\.[0-9A-Za-z]{1,4}(?![A-Za-z0-9])",
    re.I,
)

# Clinical diagnosis, imaging, and procedure terms barred from employer view.
_CLINICAL_BLEED_WORDS_RE = re.compile(
    r"\b(?:"
    r"icd[- ]?10|herniat\w*|radiculopath\w*|rotator cuff|meniscus|tear|"
    r"fracture|stenosis|spondyl\w*|"
    r"mri|ct scan|epidural|steroid injection|arthroscop\w*|surgery|surgical|"
    r"discectom\w*|laminectom\w*|carpal tunnel|concussion|"
    r"diagnos\w*|pathology|neuropath\w*|tendonitis|bursitis|lumbar disc|"
    r"cervical disc"
    r")\b",
    re.I,
)

_REDACT_EMPLOYER_MSG = "Redacted under 45 CFR 164.512(l)"


def _typed_key(
    k: Any, *, depth: int = 0, max_depth: int = MAX_JSON_DEPTH
) -> tuple[Any, ...] | None:
    """Recursively type-tag dict keys and set elements.

    Distinguishes ``1``, ``True``, and ``1.0`` inside tuples and frozensets.

    Args:
        k: Key or set element to type-tag.
        depth: Current recursion depth.
        max_depth: Maximum permitted nesting depth.

    Returns:
        Type-tagged hashable tuple, or ``None`` on NaN or unhashable input.

    Raises:
        ValueError: If ``depth`` exceeds ``max_depth``.
    """
    if depth > max_depth:
        raise ValueError(f"Nested payload depth exceeds limit {max_depth}.")
    if isinstance(k, float) and math.isnan(k):
        return None
    if isinstance(k, tuple):
        elems: list[Any] = []
        for elem in k:
            te = _typed_key(elem, depth=depth + 1, max_depth=max_depth)
            if te is None:
                return None
            elems.append(te)
        return (tuple, tuple(elems))
    if isinstance(k, frozenset):
        f_elems: list[Any] = []
        for elem in k:
            te = _typed_key(elem, depth=depth + 1, max_depth=max_depth)
            if te is None:
                return None
            f_elems.append(te)
        return (frozenset, frozenset(f_elems))
    try:
        hash(k)
    except TypeError:
        return None
    return (type(k), k)


def _typed_dict_items(
    d: dict[Any, Any], *, max_depth: int = MAX_JSON_DEPTH
) -> dict[tuple[Any, ...], tuple[Any, Any]] | None:
    """Build a recursive type-tagged dict key map.

    Args:
        d: Source dictionary.
        max_depth: Maximum permitted key nesting depth.

    Returns:
        Mapping from type-tagged key to ``(raw_key, value)``, or ``None``
        if any key is NaN or unhashable.
    """
    out: dict[tuple[Any, ...], tuple[Any, Any]] = {}
    for k, v in d.items():
        tk = _typed_key(k, max_depth=max_depth)
        if tk is None:
            return None
        out[tk] = (k, v)
    return out


def _values_strictly_equal(
    a: Any, b: Any, *, max_depth: int = MAX_JSON_DEPTH
) -> bool:
    """Compare two values iteratively with strict type preservation.

    Covers dicts, lists, tuples, sets, frozensets, and scalar values.

    Args:
        a: First value.
        b: Second value.
        max_depth: Maximum permitted nesting depth.

    Returns:
        ``True`` if ``a`` and ``b`` are recursively equal with identical
        types at every level.

    Raises:
        ValueError: If container nesting exceeds ``max_depth``.
    """
    stack: list[tuple[Any, Any, int]] = [(a, b, 0)]
    while stack:
        x, y, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(
                f"Nested payload depth exceeds limit {max_depth}."
            )
        if type(x) is not type(y):
            return False
        if isinstance(x, dict):
            if depth + 1 > max_depth:
                raise ValueError(
                    f"Nested payload depth exceeds limit {max_depth}."
                )
            if len(x) != len(y):
                return False
            tx = _typed_dict_items(x, max_depth=max_depth)
            ty = _typed_dict_items(y, max_depth=max_depth)
            if tx is None or ty is None or tx.keys() != ty.keys():
                return False
            for tk, (_, vx) in tx.items():
                stack.append((vx, ty[tk][1], depth + 1))
        elif isinstance(x, (list, tuple)):
            if depth + 1 > max_depth:
                raise ValueError(
                    f"Nested payload depth exceeds limit {max_depth}."
                )
            if len(x) != len(y):
                return False
            for xi, yi in zip(x, y):
                stack.append((xi, yi, depth + 1))
        elif isinstance(x, (set, frozenset)):
            if depth + 1 > max_depth:
                raise ValueError(
                    f"Nested payload depth exceeds limit {max_depth}."
                )
            if len(x) != len(y):
                return False
            sx: set[tuple[Any, ...]] = set()
            sy: set[tuple[Any, ...]] = set()
            for ex in x:
                tx_e = _typed_key(ex, depth=depth + 1, max_depth=max_depth)
                if tx_e is None:
                    return False
                sx.add(tx_e)
            for ey in y:
                ty_e = _typed_key(ey, depth=depth + 1, max_depth=max_depth)
                if ty_e is None:
                    return False
                sy.add(ty_e)
            if sx != sy:
                return False
        elif isinstance(x, float):
            if math.isnan(x) or math.isnan(y) or x != y:
                return False
        elif x != y:
            return False
    return True


def check_object_depth(obj: Any, *, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Enforce iterative fail-closed nesting depth matching safe JSON parsing.

    Args:
        obj: Arbitrary Python object to validate.
        max_depth: Maximum permitted container nesting depth.

    Raises:
        ValueError: If container nesting exceeds ``max_depth``.
    """
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if isinstance(cur, dict):
            nd = depth + 1
            if nd > max_depth:
                raise ValueError(
                    f"Nested payload depth exceeds limit {max_depth}."
                )
            for k, v in cur.items():
                if isinstance(k, (tuple, frozenset)):
                    stack.append((k, nd))
                if isinstance(v, (dict, list, tuple, set, frozenset)):
                    stack.append((v, nd))
        elif isinstance(cur, (list, tuple, set, frozenset)):
            nd = depth + 1
            if nd > max_depth:
                raise ValueError(
                    f"Nested payload depth exceeds limit {max_depth}."
                )
            for item in cur:
                if isinstance(item, (dict, list, tuple, set, frozenset)):
                    stack.append((item, nd))


def _canonical_sort_repr(
    obj: Any, *, depth: int = 0, max_depth: int = MAX_JSON_DEPTH
) -> str:
    """Serialize any object into a hash-seed-independent sort key string.

    Args:
        obj: Object to serialize for total deterministic ordering.
        depth: Current recursion depth.
        max_depth: Maximum permitted container nesting depth.

    Returns:
        Canonical type-tagged sort string.

    Raises:
        ValueError: If container nesting exceeds ``max_depth``.
    """
    if depth > max_depth:
        raise ValueError(f"Nested payload depth exceeds limit {max_depth}.")
    t = type(obj)
    if t is str:
        return "S:" + json.dumps(obj, ensure_ascii=True)
    if obj is None:
        return "N"
    if t is bool:
        return "B:1" if obj else "B:0"
    if t is int:
        return f"I:{obj}"
    if t is float:
        return "F:nan" if math.isnan(obj) else f"F:{obj!r}"
    if isinstance(obj, str):
        return (
            f"S({t.__qualname__}):" + json.dumps(str(obj), ensure_ascii=True)
        )
    if isinstance(obj, (bytes, bytearray)):
        return f"Y({t.__qualname__}):{bytes(obj).hex()}"
    if isinstance(obj, dict):
        nd = depth + 1
        if nd > max_depth:
            raise ValueError(
                f"Nested payload depth exceeds limit {max_depth}."
            )
        pairs = sorted(
            (
                _canonical_sort_repr(k, depth=nd, max_depth=max_depth),
                _canonical_sort_repr(v, depth=nd, max_depth=max_depth),
            )
            for k, v in obj.items()
        )
        return "D{" + ",".join(f"{ck}={cv}" for ck, cv in pairs) + "}"
    if isinstance(obj, (list, tuple)):
        nd = depth + 1
        if nd > max_depth:
            raise ValueError(
                f"Nested payload depth exceeds limit {max_depth}."
            )
        tag = "L[" if isinstance(obj, list) else "T("
        end = "]" if isinstance(obj, list) else ")"
        inner = ",".join(
            _canonical_sort_repr(x, depth=nd, max_depth=max_depth) for x in obj
        )
        return tag + inner + end
    if isinstance(obj, (set, frozenset)):
        nd = depth + 1
        if nd > max_depth:
            raise ValueError(
                f"Nested payload depth exceeds limit {max_depth}."
            )
        tag = "SET{" if isinstance(obj, set) else "FSET{"
        parts = sorted(
            _canonical_sort_repr(x, depth=nd, max_depth=max_depth) for x in obj
        )
        return tag + ",".join(parts) + "}"
    return f"O({t.__qualname__}):{repr(obj)}"


def collect_strings_iterative(
    obj: Any,
    *,
    top_level_exclude: Sequence[str] = (),
    include_keys: bool = True,
    max_depth: int = MAX_JSON_DEPTH,
) -> list[str]:
    """Iteratively collect strings and optional keys up to ``max_depth``.

    ``top_level_exclude`` applies only at ``depth == 0`` (never nested dicts).

    Args:
        obj: Root object to traverse.
        top_level_exclude: Top-level dict keys to skip at depth 0.
        include_keys: Whether to include string/tuple/frozenset/bytes dict
            keys in the collected text list.
        max_depth: Maximum permitted nesting depth.

    Returns:
        Ordered list of non-blank extracted string fragments.

    Raises:
        ValueError: If container nesting exceeds ``max_depth``.
    """
    top_exc = frozenset(top_level_exclude)
    out: list[str] = []
    # Stack stores (value, depth) in reverse so output preserves order.
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(
                f"Nested payload depth exceeds limit {max_depth}."
            )
        if isinstance(cur, str):
            if cur.strip():
                out.append(cur)
        elif isinstance(cur, (bytes, bytearray)):
            dec = bytes(cur).decode("utf-8", errors="replace")
            if dec.strip():
                out.append(dec)
        elif isinstance(cur, dict):
            if depth + 1 > max_depth:
                raise ValueError(
                    f"Nested payload depth exceeds limit {max_depth}."
                )
            items = sorted(
                cur.items(),
                key=lambda kv: _canonical_sort_repr(
                    kv[0], depth=depth + 1, max_depth=max_depth
                ),
            )
            for k, v in reversed(items):
                if depth == 0 and isinstance(k, str) and k in top_exc:
                    continue
                # Skip only exact internal segregation sentinel values on
                # top-level segregation_tag.
                if (
                    depth == 0
                    and k == "segregation_tag"
                    and isinstance(v, str)
                    and v in _INTERNAL_SEG_SENTINELS
                ):
                    continue
                stack.append((v, depth + 1))
                # Do not feed literal schema boolean-flag key names (e.g.
                # 'segregated_non_claim') into narrative text scanning.
                if include_keys:
                    if isinstance(k, str):
                        if k.strip() and k not in _SCHEMA_BOOL_FLAG_KEYS:
                            stack.append((k, depth + 1))
                    elif isinstance(k, (tuple, frozenset, bytes, bytearray)):
                        stack.append((k, depth + 1))
        elif isinstance(cur, (list, tuple)):
            if depth + 1 > max_depth:
                raise ValueError(
                    f"Nested payload depth exceeds limit {max_depth}."
                )
            for item in reversed(cur):
                stack.append((item, depth + 1))
        elif isinstance(cur, (set, frozenset)):
            if depth + 1 > max_depth:
                raise ValueError(
                    f"Nested payload depth exceeds limit {max_depth}."
                )
            ordered = sorted(
                cur,
                key=lambda x: _canonical_sort_repr(
                    x, depth=depth + 1, max_depth=max_depth
                ),
            )
            for item in reversed(ordered):
                stack.append((item, depth + 1))
    return out


def note_all_text(
    note: dict[str, Any],
    *,
    top_level_exclude: Sequence[str] = (),
    include_keys: bool = True,
) -> str:
    """Collect all narrative strings from a note with explicit field breaks.

    Args:
        note: Note dictionary to flatten.
        top_level_exclude: Top-level dict keys excluded at depth 0.
        include_keys: Whether to include dictionary keys in the output.

    Returns:
        Strings joined by ``"\\n; "``.
    """
    return "\n; ".join(
        collect_strings_iterative(
            note,
            top_level_exclude=top_level_exclude,
            include_keys=include_keys,
            max_depth=MAX_JSON_DEPTH,
        )
    )


def validate_case_payload(case: Any) -> dict[str, Any]:
    """Validate case payload structure and nesting depth fail-closed.

    Args:
        case: Untrusted case object to validate.

    Returns:
        The validated case dictionary.

    Raises:
        ValueError: If any section has an invalid type or exceeds
            ``MAX_JSON_DEPTH``.
    """
    if not isinstance(case, dict):
        raise ValueError("case payload must be a dict.")
    check_object_depth(case, max_depth=MAX_JSON_DEPTH)

    for dict_key in (
        "claim",
        "worker",
        "work_status",
        "accommodation",
        "diagnosis",
        "wage_benefits",
    ):
        if dict_key in case:
            val = case[dict_key]
            if not isinstance(val, dict):
                raise ValueError(f"case[{dict_key!r}] must be a dict.")

    if (
        "ime_report" in case
        and case["ime_report"] is not None
        and not isinstance(case["ime_report"], dict)
    ):
        raise ValueError("case['ime_report'] must be a dict or None.")

    for list_key in (
        "clinical_notes",
        "authorizations",
        "appointments",
        "team",
        "records_reviews",
        "adjuster_notes",
        "nurse_chart_notes",
    ):
        if list_key in case:
            val = case[list_key]
            if not isinstance(val, list):
                raise ValueError(
                    f"case[{list_key!r}] must be a list of dicts."
                )
            for i, item in enumerate(val):
                if not isinstance(item, dict):
                    raise ValueError(
                        f"case[{list_key!r}][{i}] must be a dict."
                    )

    ws = case.get("work_status")
    if isinstance(ws, dict):
        for rkey in ("restrictions", "prior_restrictions"):
            if rkey in ws:
                rval = ws[rkey]
                if isinstance(rval, (str, bytes)) or not isinstance(
                    rval, (list, tuple)
                ):
                    raise ValueError(
                        f"work_status[{rkey!r}] must be a list of strings."
                    )
                for i, item in enumerate(rval):
                    if not isinstance(item, str):
                        raise ValueError(
                            f"work_status[{rkey!r}][{i}] must be str."
                        )
        for sub_ws_key in (
            "last_sent_to_employer",
            "last_released_to_worker",
        ):
            if sub_ws_key in ws and ws[sub_ws_key] is not None:
                sub_ws = ws[sub_ws_key]
                if not isinstance(sub_ws, dict):
                    raise ValueError(
                        f"work_status[{sub_ws_key!r}] must be a dict or None."
                    )
                if "restrictions" in sub_ws:
                    rval = sub_ws["restrictions"]
                    if isinstance(rval, (str, bytes)) or not isinstance(
                        rval, (list, tuple)
                    ):
                        raise ValueError(
                            f"work_status[{sub_ws_key!r}]['restrictions'] "
                            "must be a list of strings."
                        )
                    for i, item in enumerate(rval):
                        if not isinstance(item, str):
                            raise ValueError(
                                f"work_status[{sub_ws_key!r}]"
                                f"['restrictions'][{i}] must be str."
                            )

    return case


def _stable_dict_sort_key(item: dict[str, Any]) -> tuple[str, ...]:
    """Compute a total canonical sort key across all fields of a dict.

    Guarantees 0% permutation variance and TypeError-free sorting on mixed
    dictionary key types.

    Args:
        item: Record dictionary to key for deterministic sorting.

    Returns:
        Tuple of canonical string sort components.
    """
    return (
        str(item.get("id", "")),
        str(item.get("date", "")),
        str(item.get("time", "")),
        str(item.get("decided_date", "")),
        str(item.get("requested_date", "")),
        str(item.get("role", "")),
        str(item.get("service", "")),
        str(item.get("status", "")),
        str(item.get("kind", "")),
        str(item.get("provider", "")),
        str(item.get("name", "")),
        str(item.get("phone", "")),
        _canonical_sort_repr(item),
    )


@dataclass(frozen=True)
class PolicyRule:
    """Immutable hard statutory or soft triage bitmask policy rule.

    Attributes:
        idx: Dense zero-based rule index (``0..N-1``).
        rule_id: Unique rule identifier.
        lane: Rule lane, either ``"HARD"`` or ``"SOFT"``.
        statute_or_family: Statutory citation or triage family label.
        title: Human-readable rule summary.
        required_axes: Axis-to-allowed-values requirements.
        excluded_axes: Axis-to-excluded-values constraints.
        base_priority: Static tie-breaking priority weight.
    """

    idx: int
    rule_id: str
    lane: str  # "HARD" or "SOFT"
    statute_or_family: str
    title: str
    required_axes: dict[str, frozenset[str]]
    excluded_axes: dict[str, frozenset[str]]
    base_priority: int


@dataclass(frozen=True)
class PolicyQueryResult:
    """Result of evaluating commutative bitmask rules against query cues.

    Attributes:
        hard_ids: All matching non-paginated HARD statutory rule IDs.
        soft_primary: Top up to 3 ranked SOFT triage rule IDs.
        soft_secondary: Optional 4th ranked SOFT triage rule ID.
        soft_pool_ids: Complete ranked pool of matching SOFT rule IDs.
        cangjie_x_abstain: ``True`` when no SOFT rule matched.
        monkey_bound_overflow: ``True`` when more than 4 SOFT rules matched.
        alias_fallback_used: ``True`` when soft alias expansion matched.
    """

    hard_ids: tuple[str, ...]
    soft_primary: tuple[str, ...]
    soft_secondary: tuple[str, ...]
    soft_pool_ids: tuple[str, ...]
    cangjie_x_abstain: bool
    monkey_bound_overflow: bool
    alias_fallback_used: bool

    @property
    def soft_magic_eye(self) -> tuple[str, ...]:
        """Return the combined 3+1 soft triage window rule identifiers."""
        return self.soft_primary + self.soft_secondary


def _extract_bits(mask: int, id_by_idx: tuple[str, ...]) -> list[str]:
    """Extract rule identifiers corresponding to set bits in ``mask``.

    Args:
        mask: Bitmask integer of matching rule indices.
        id_by_idx: Tuple mapping bit index to rule identifier.

    Returns:
        List of matching rule IDs in ascending bit order.
    """
    out: list[str] = []
    while mask:
        lsb = mask & -mask
        out.append(id_by_idx[lsb.bit_length() - 1])
        mask ^= lsb
    return out


def default_clinical_policy_rules() -> tuple[PolicyRule, ...]:
    """Return canonical HIPAA and 42 CFR Part 2 hard rules plus soft silos.

    Returns:
        Tuple of dense-indexed ``PolicyRule`` objects covering all 5 seats.
    """
    raw_specs: list[
        tuple[
            str,
            str,
            str,
            str,
            dict[str, set[str]],
            dict[str, set[str]],
            int,
        ]
    ] = [
        # --- HARD STATUTORY INVARIANTS (NEVER PAGINATED, ZERO ALIASES) ---
        (
            "HARD-EMP-DX-BLOCK",
            "HARD",
            "45 CFR 164.512(l), 164.502(b) & 42 CFR Part 2",
            (
                "Block diagnosis, ICD-10, imaging, psychotherapy, and "
                "Part-2 history from employer seat"
            ),
            {
                "seat": {"employer"},
                "data_class": {
                    "diagnosis",
                    "imaging",
                    "clinical_notes",
                    "unrelated_history",
                },
            },
            {},
            100,
        ),
        (
            "HARD-EMP-AUTH-BLOCK",
            "HARD",
            "45 CFR 164.502(b)",
            (
                "Block treatment authorizations and provider direct phones "
                "from employer seat"
            ),
            {
                "seat": {"employer"},
                "data_class": {
                    "authorizations",
                    "provider_contact",
                    "wage_benefits",
                },
            },
            {},
            100,
        ),
        (
            "HARD-EMP-UNSENT-BLOCK",
            "HARD",
            "45 CFR 164.512(l)",
            (
                "Block unsent work-status changes from employer seat until "
                "explicit dispatch"
            ),
            {
                "seat": {"employer"},
                "data_class": {"work_status"},
                "release_state": {"unsent"},
            },
            {},
            100,
        ),
        (
            "HARD-DOC-WAGE-BLOCK",
            "HARD",
            "45 CFR 164.502(b)",
            (
                "Block TTD/wage indemnity and internal nurse-adjuster notes "
                "from doctor seat"
            ),
            {
                "seat": {"doctor"},
                "data_class": {
                    "wage_benefits",
                    "adjuster_private_note",
                    "nurse_billing_note",
                    "untold_accom_flag",
                },
            },
            {},
            95,
        ),
        (
            "HARD-WRK-UNREL-BLOCK",
            "HARD",
            "45 CFR 164.502(b)",
            (
                "Block unreleased work-status text and untold employer "
                "denial from worker seat"
            ),
            {
                "seat": {"worker"},
                "data_class": {"work_status", "accommodation"},
                "release_state": {"unreleased", "untold"},
            },
            {},
            95,
        ),
        (
            "HARD-WRK-INTERNAL-BLOCK",
            "HARD",
            "45 CFR 164.502(b)",
            (
                "Block internal billing notes, adjuster reserves, and "
                "review drafts from worker seat"
            ),
            {
                "seat": {"worker"},
                "data_class": {
                    "nurse_billing_note",
                    "adjuster_private_note",
                    "review_draft",
                    "unrelated_history",
                },
            },
            {},
            95,
        ),
        (
            "HARD-ADJ-BILLING-BLOCK",
            "HARD",
            "45 CFR 164.502(b)",
            (
                "Block private nurse billing scratch notes and unsigned "
                "review drafts from adjuster seat"
            ),
            {
                "seat": {"adjuster"},
                "data_class": {
                    "nurse_billing_note",
                    "review_draft",
                    "unrelated_history",
                },
            },
            {},
            95,
        ),
        (
            "HARD-NURSE-UNREL-SIGN",
            "HARD",
            "45 CFR 164.312(a)",
            (
                "Require signed nurse attestation before releasing "
                "records-review drafts"
            ),
            {
                "seat": {"nurse"},
                "data_class": {"review_draft"},
                "release_state": {"unsigned"},
            },
            {},
            90,
        ),
        (
            "HARD-ALL-UNRELATED-BLOCK",
            "HARD",
            "45 CFR 164.512(l) & 42 CFR Part 2",
            (
                "Exclude unrelated non-claim medical, psychotherapy, and "
                "Part-2 substance-use history from non-nurse seats"
            ),
            {"data_class": {"unrelated_history"}},
            {"seat": {"nurse"}},
            100,
        ),
        # --- SOFT TRIAGE SILOS (3+1 MAGIC EYE + ZHOU/SHU MTF + CANGJIE X) ---
        (
            "SOFT-RTW-DRIFT",
            "SOFT",
            "WC-RTW-TRIAGE",
            (
                "Review modified-duty lifting or postural restriction "
                "changes across visits"
            ),
            {
                "data_class": {"work_status"},
                "workflow_lane": {"rtw_tracking"},
            },
            {},
            50,
        ),
        (
            "SOFT-PA-APPEAL",
            "SOFT",
            "WC-PA-TRIAGE",
            "Check prior-authorization denial rationale and appeal deadline",
            {
                "data_class": {"authorizations"},
                "workflow_lane": {"prior_auth"},
            },
            {},
            48,
        ),
        (
            "SOFT-IME-CONFLICT",
            "SOFT",
            "WC-IME-TRIAGE",
            (
                "Compare IME opinion against treating-physician restrictions "
                "and MMI"
            ),
            {
                "data_class": {"clinical_notes"},
                "workflow_lane": {"ime_review"},
            },
            {},
            46,
        ),
        (
            "SOFT-NEGATION-CHECK",
            "SOFT",
            "CLINICAL-NEGATION",
            (
                "Verify negated symptoms or non-cleared duty statements "
                "before dispatch"
            ),
            {
                "data_class": {"clinical_notes", "work_status"},
                "workflow_lane": {"visit_summary"},
            },
            {},
            45,
        ),
        (
            "SOFT-ACCOM-FOLLOWUP",
            "SOFT",
            "WC-ACCOM-TRIAGE",
            "Follow up on pending or partial employer accommodation offer",
            {
                "data_class": {"accommodation"},
                "workflow_lane": {"rtw_tracking"},
            },
            {},
            40,
        ),
    ]
    return tuple(
        PolicyRule(
            idx=i,
            rule_id=rid,
            lane=lane,
            statute_or_family=fam,
            title=title,
            required_axes={k: frozenset(v) for k, v in req.items()},
            excluded_axes={k: frozenset(v) for k, v in exc.items()},
            base_priority=prio,
        )
        for i, (rid, lane, fam, title, req, exc, prio) in enumerate(raw_specs)
    )


class SeatWallPolicy:
    """Factored M2 bitmask seat-wall policy engine and HIPAA projector."""

    def __init__(
        self,
        rules: Sequence[PolicyRule] | None = None,
        *,
        decay_gamma: float = 0.96,
        mtf_weight: float = 0.25,
        soft_aliases: dict[str, dict[str, tuple[str, ...]]] | None = None,
        write_allowlist: dict[str, frozenset[str]] | None = None,
    ) -> None:
        """Initialize the bitmask policy index and validate hard-lane bans.

        Args:
            rules: Optional sequence of dense-indexed ``PolicyRule`` items.
                Defaults to ``default_clinical_policy_rules()``.
            decay_gamma: Exponential decay factor in ``(0, 1]`` for causal
                soft-rule frequency tracking.
            mtf_weight: Non-negative recency boost weight for move-to-front
                soft triage ordering.
            soft_aliases: Optional mapping ``axis -> {alias: (targets...)}``
                restricted strictly to non-hard axes.
            write_allowlist: Optional per-seat writable field allowlist.

        Raises:
            ValueError: If parameters, rules, allowlists, or soft aliases
                violate container, type, or hard-lane alias invariants.
        """
        if (
            isinstance(decay_gamma, bool)
            or not isinstance(decay_gamma, (int, float))
            or not math.isfinite(decay_gamma)
            or not (0.0 < decay_gamma <= 1.0)
        ):
            raise ValueError("decay_gamma must be a finite number in (0, 1].")
        if (
            isinstance(mtf_weight, bool)
            or not isinstance(mtf_weight, (int, float))
            or not math.isfinite(mtf_weight)
            or mtf_weight < 0.0
        ):
            raise ValueError(
                "mtf_weight must be a finite non-negative number."
            )
        self._rules = tuple(
            rules if rules is not None else default_clinical_policy_rules()
        )
        self._id_by_idx = tuple(r.rule_id for r in self._rules)
        seen_ids: set[str] = set()
        for r in self._rules:
            if not r.rule_id or r.rule_id in seen_ids:
                raise ValueError("Duplicate or empty rule_id rejected.")
            seen_ids.add(r.rule_id)
        self._rule_by_id = {r.rule_id: r for r in self._rules}
        self._prio_by_id = {r.rule_id: r.base_priority for r in self._rules}
        self._gamma = float(decay_gamma)
        self._mtf_weight = float(mtf_weight)
        self._step = 0
        self._freq: dict[str, float] = {}
        self._last_seen: dict[str, int] = {}
        if write_allowlist is None:
            self._write_allowlist = DEFAULT_SEAT_WRITE_ALLOWLIST
        else:
            if not isinstance(write_allowlist, dict):
                raise ValueError(
                    "write_allowlist must be a dict mapping "
                    "seat -> collection of str."
                )
            norm_wal: dict[str, frozenset[str]] = {}
            for seat_raw, fields_raw in write_allowlist.items():
                sk = self.validate_seat(seat_raw)
                if isinstance(fields_raw, (str, bytes)) or not isinstance(
                    fields_raw, (set, frozenset, list, tuple)
                ):
                    raise ValueError(
                        "write_allowlist seat value must be a collection "
                        "of str."
                    )
                norm_fields: set[str] = set()
                for fld in fields_raw:
                    if not isinstance(fld, str) or not fld.strip():
                        raise ValueError(
                            "write_allowlist field name must be a "
                            "non-empty str."
                        )
                    norm_fields.add(fld)
                frozen_fields = frozenset(norm_fields)
                if sk in norm_wal and norm_wal[sk] != frozen_fields:
                    raise ValueError(
                        "Conflicting duplicate seat in write_allowlist."
                    )
                norm_wal[sk] = frozen_fields
            self._write_allowlist = norm_wal

        n = len(self._rules)
        self._all_mask = (1 << n) - 1
        hard_mask = 0
        soft_mask = 0
        hard_vocab: dict[str, set[str]] = {ax: set() for ax in POLICY_AXES}
        all_vocab: dict[str, set[str]] = {ax: set() for ax in POLICY_AXES}
        all_vocab["seat"].update(CANONICAL_SEATS)
        norm_req_by_idx: list[dict[str, frozenset[str]]] = []
        norm_exc_by_idx: list[dict[str, frozenset[str]]] = []

        for expected_idx, r in enumerate(self._rules):
            if r.idx != expected_idx:
                raise ValueError("Rule idx must be dense 0..N-1.")
            if r.lane not in ("HARD", "SOFT"):
                raise ValueError("Rule lane must be HARD or SOFT.")
            bit = 1 << r.idx
            if r.lane == "HARD":
                hard_mask |= bit
            else:
                soft_mask |= bit

            if not isinstance(r.required_axes, dict):
                raise ValueError("Rule required_axes must be a dict.")
            n_req: dict[str, frozenset[str]] = {}
            for ax, vals in r.required_axes.items():
                if not isinstance(ax, str) or not ax.strip():
                    raise ValueError(
                        "Rule required_axes key must be a non-empty str."
                    )
                norm_ax = ax.strip().lower()
                if isinstance(vals, (str, bytes)) or not isinstance(
                    vals, (set, frozenset, list, tuple)
                ):
                    raise ValueError(
                        "Rule required_axes values must be a collection "
                        "of str."
                    )
                norm_vals_set: set[str] = set()
                for v in vals:
                    if not isinstance(v, str) or not v.strip():
                        raise ValueError(
                            "Rule required_axes value must be a "
                            "non-empty str."
                        )
                    norm_vals_set.add(v.strip().lower())
                frozen_vals = frozenset(norm_vals_set)
                if norm_ax in n_req and n_req[norm_ax] != frozen_vals:
                    raise ValueError(
                        "Conflicting duplicate required_axes key after "
                        "normalization."
                    )
                n_req[norm_ax] = frozen_vals
                all_vocab.setdefault(norm_ax, set()).update(frozen_vals)
                if r.lane == "HARD":
                    hard_vocab.setdefault(norm_ax, set()).update(frozen_vals)

            if not isinstance(r.excluded_axes, dict):
                raise ValueError("Rule excluded_axes must be a dict.")
            n_exc: dict[str, frozenset[str]] = {}
            for ax, vals in r.excluded_axes.items():
                if not isinstance(ax, str) or not ax.strip():
                    raise ValueError(
                        "Rule excluded_axes key must be a non-empty str."
                    )
                norm_ax = ax.strip().lower()
                if isinstance(vals, (str, bytes)) or not isinstance(
                    vals, (set, frozenset, list, tuple)
                ):
                    raise ValueError(
                        "Rule excluded_axes values must be a collection "
                        "of str."
                    )
                norm_vals_set = set()
                for v in vals:
                    if not isinstance(v, str) or not v.strip():
                        raise ValueError(
                            "Rule excluded_axes value must be a "
                            "non-empty str."
                        )
                    norm_vals_set.add(v.strip().lower())
                frozen_vals = frozenset(norm_vals_set)
                if norm_ax in n_exc and n_exc[norm_ax] != frozen_vals:
                    raise ValueError(
                        "Conflicting duplicate excluded_axes key after "
                        "normalization."
                    )
                n_exc[norm_ax] = frozen_vals
                all_vocab.setdefault(norm_ax, set()).update(frozen_vals)
                if r.lane == "HARD":
                    hard_vocab.setdefault(norm_ax, set()).update(frozen_vals)

            norm_req_by_idx.append(n_req)
            norm_exc_by_idx.append(n_exc)

        self._hard_mask = hard_mask
        self._soft_mask = soft_mask
        self._hard_vocab: dict[str, frozenset[str]] = {
            ax: frozenset(vs) for ax, vs in hard_vocab.items()
        }
        self._all_vocab: dict[str, frozenset[str]] = {
            ax: frozenset(vs) for ax, vs in all_vocab.items()
        }

        # Strict hard-lane alias ban (EXP3R M2 invariant) with container
        # type validation.
        validated_aliases: dict[str, dict[str, tuple[str, ...]]] = {}
        if soft_aliases is not None:
            if not isinstance(soft_aliases, dict):
                raise ValueError(
                    "soft_aliases must be a dict mapping "
                    "axis -> {alias: (targets...)}."
                )
            for ax_raw, mapping in soft_aliases.items():
                if not isinstance(ax_raw, str) or not ax_raw.strip():
                    raise ValueError(
                        "soft_aliases axis must be a non-empty str."
                    )
                ax = ax_raw.strip().lower()
                if not isinstance(mapping, dict):
                    raise ValueError(
                        "soft_aliases axis mapping must be a dict."
                    )
                hv = hard_vocab.get(ax, set())
                if hv:
                    raise ValueError(
                        "Hard-lane alias ban violated: statutory hard axes "
                        "cannot be aliased."
                    )
                for src_raw, targets in mapping.items():
                    if not isinstance(src_raw, str) or not src_raw.strip():
                        raise ValueError(
                            "Alias key must be a non-empty str."
                        )
                    if isinstance(targets, (str, bytes)) or not isinstance(
                        targets, (tuple, list, frozenset, set)
                    ):
                        raise ValueError(
                            "Alias targets must be a tuple, list, or set "
                            "of str."
                        )
                    norm_targets: list[str] = []
                    for t in targets:
                        if not isinstance(t, str) or not t.strip():
                            raise ValueError(
                                "Alias target must be a non-empty str."
                            )
                        nt = t.strip().lower()
                        if nt in hv:
                            raise ValueError("Hard-lane alias ban violated.")
                        norm_targets.append(nt)
                    if not norm_targets:
                        raise ValueError("Alias targets must be non-empty.")
                    src_val = src_raw.strip().lower()
                    if src_val in hv:
                        raise ValueError("Hard-lane alias ban violated.")
                    ax_map = validated_aliases.setdefault(ax, {})
                    norm_tuple = tuple(norm_targets)
                    if src_val in ax_map and ax_map[src_val] != norm_tuple:
                        raise ValueError(
                            "Conflicting duplicate soft_aliases key after "
                            "normalization."
                        )
                    ax_map[src_val] = norm_tuple
        self._soft_aliases = validated_aliases

        # Precompute commutative per-axis bitmasks (0.00 pp order variance).
        self._axis_masks: dict[str, dict[str, int]] = {}
        for ax, vocab in all_vocab.items():
            per_val: dict[str, int] = {}
            for val in vocab:
                m = 0
                for r in self._rules:
                    req = norm_req_by_idx[r.idx].get(ax)
                    exc = norm_exc_by_idx[r.idx].get(ax)
                    ok_req = (req is None) or (val in req)
                    ok_exc = (exc is None) or (val not in exc)
                    if ok_req and ok_exc:
                        m |= 1 << r.idx
                per_val[val] = m
            self._axis_masks[ax] = per_val

        self._unspecified_mask: dict[str, int] = {}
        for ax in all_vocab:
            m = 0
            for r in self._rules:
                if ax not in norm_req_by_idx[r.idx]:
                    m |= 1 << r.idx
            self._unspecified_mask[ax] = m

    def _canonicalize_cues(self, cues: dict[str, str]) -> dict[str, str]:
        """Normalize and validate axis-value query cues fail-closed.

        Args:
            cues: Raw axis-to-value query dictionary.

        Returns:
            Lowercased, whitespace-trimmed cue dictionary.

        Raises:
            ValueError: If any key/value is invalid, duplicated after
                normalization, or unknown on a hard statutory axis.
        """
        if not isinstance(cues, dict):
            raise ValueError("cues must be a dict[str, str].")
        norm: dict[str, str] = {}
        for k, v in cues.items():
            if not isinstance(k, str) or not k.strip():
                raise ValueError("Invalid cue axis key.")
            if not isinstance(v, str):
                raise ValueError("Cue value must be str.")
            nk = k.strip().lower()
            nv = v.strip().lower()
            if nk in norm and norm[nk] != nv:
                raise ValueError(
                    "Conflicting duplicate cue axis after normalization."
                )
            norm[nk] = nv

        if norm.get("seat"):
            self.validate_seat(norm["seat"])

        for ax, val in norm.items():
            if not val:
                continue
            if self._hard_vocab.get(ax) and val not in self._all_vocab.get(
                ax, frozenset()
            ):
                raise ValueError(
                    f"Unknown value for statutory hard axis {ax!r}."
                )
        return norm

    def _eval_mask(
        self, cues: dict[str, str], lane_mask: int, *, use_aliases: bool
    ) -> int:
        """Intersect per-axis rule bitmasks for a given lane and cue dict.

        Args:
            cues: Canonicalized cue dictionary.
            lane_mask: Starting lane bitmask (hard or soft).
            use_aliases: Whether to expand soft axis aliases.

        Returns:
            Bitmask of all rules satisfied by ``cues``.
        """
        mask = lane_mask
        for ax, ax_table in self._axis_masks.items():
            if ax not in cues or cues[ax] == "":
                mask &= self._unspecified_mask[ax]
                continue
            val = cues[ax]
            hit = ax_table.get(val, self._unspecified_mask[ax])
            if (
                use_aliases
                and ax in self._soft_aliases
                and val in self._soft_aliases[ax]
            ):
                for alias_target in self._soft_aliases[ax][val]:
                    hit |= ax_table.get(
                        alias_target, self._unspecified_mask[ax]
                    )
            mask &= hit
        return mask

    def query_rules(self, cues: dict[str, str]) -> PolicyQueryResult:
        """Evaluate commutative bitmask rules: HARD + 3+1 SOFT Magic Eye.

        Args:
            cues: Axis-to-value cue mapping.

        Returns:
            ``PolicyQueryResult`` containing all matching hard rule IDs and
            the bounded 3+1 soft triage window (or Cangjie X abstention).
        """
        norm_cues = self._canonicalize_cues(cues)
        hard_hit = self._eval_mask(
            norm_cues, self._hard_mask, use_aliases=False
        )
        hard_ids = tuple(
            sorted(
                _extract_bits(hard_hit, self._id_by_idx),
                key=lambda rid: (-self._prio_by_id[rid], rid),
            )
        )

        soft_hit = self._eval_mask(
            norm_cues, self._soft_mask, use_aliases=False
        )
        alias_used = False
        if soft_hit == 0 and self._soft_aliases:
            alias_hit = self._eval_mask(
                norm_cues, self._soft_mask, use_aliases=True
            )
            if alias_hit:
                soft_hit = alias_hit
                alias_used = True

        soft_pool = _extract_bits(soft_hit, self._id_by_idx)
        if not soft_pool:
            return PolicyQueryResult(
                hard_ids=hard_ids,
                soft_primary=(),
                soft_secondary=(),
                soft_pool_ids=(),
                cangjie_x_abstain=True,
                monkey_bound_overflow=False,
                alias_fallback_used=False,
            )

        def _score(rid: str) -> tuple[float, int, str]:
            """Compute causal decayed frequency + MTF recency sort tuple."""
            freq = self._freq.get(rid, 0.0)
            last = self._last_seen.get(rid, -1)
            recency = (
                self._mtf_weight / (1.0 + max(0, self._step - last))
                if last >= 0
                else 0.0
            )
            return (freq + recency, self._prio_by_id[rid], rid)

        ranked = tuple(sorted(soft_pool, key=_score, reverse=True))
        return PolicyQueryResult(
            hard_ids=hard_ids,
            soft_primary=ranked[:3],
            soft_secondary=ranked[3:4],
            soft_pool_ids=ranked,
            cangjie_x_abstain=False,
            monkey_bound_overflow=len(ranked) > 4,
            alias_fallback_used=alias_used,
        )

    def _hard_blocks_data_class(self, seat: str, data_class: str) -> bool:
        """Return ``True`` if any HARD rule blocks ``data_class`` on seat."""
        if data_class not in self._all_vocab.get("data_class", frozenset()):
            return bool(self.query_rules({"seat": seat}).hard_ids)
        return bool(
            self.query_rules(
                {"seat": seat, "data_class": data_class}
            ).hard_ids
        )

    def _hard_blocks_any(self, seat: str, *data_classes: str) -> bool:
        """Return ``True`` if any HARD rule blocks any listed data class."""
        vocab = self._all_vocab.get("data_class", frozenset())
        known = [dc for dc in data_classes if dc in vocab]
        if known:
            return any(
                bool(
                    self.query_rules({"seat": seat, "data_class": dc}).hard_ids
                )
                for dc in known
            )
        return bool(self.query_rules({"seat": seat}).hard_ids)

    def record_soft_selection(self, rule_id: str) -> None:
        """Apply causal Zhou/Shu decayed-frequency + MTF update for a rule.

        Args:
            rule_id: Identifier of a confirmed ``SOFT`` rule.

        Raises:
            ValueError: If ``rule_id`` is unknown or belongs to ``HARD``.
        """
        if (
            rule_id not in self._rule_by_id
            or self._rule_by_id[rule_id].lane != "SOFT"
        ):
            raise ValueError("Unknown or non-SOFT rule_id.")
        self._step += 1
        for k in list(self._freq):
            self._freq[k] *= self._gamma
        self._freq[rule_id] = self._freq.get(rule_id, 0.0) + 1.0
        self._last_seen[rule_id] = self._step

    @staticmethod
    def validate_seat(seat: str) -> str:
        """Validate canonical seat without echoing untrusted values.

        Args:
            seat: Untrusted seat name.

        Returns:
            Canonical lowercase seat name.

        Raises:
            ValueError: If ``seat`` is not a string or not in
                ``CANONICAL_SEATS``.
        """
        if not isinstance(seat, str):
            raise ValueError(
                f"Unknown seat; must be one of {CANONICAL_SEATS}."
            )
        norm = seat.strip().lower()
        if norm not in CANONICAL_SEATS:
            raise ValueError(
                f"Unknown seat; must be one of {CANONICAL_SEATS}."
            )
        return norm

    @staticmethod
    def check_deidentification(text: str) -> list[str]:
        """Return detected personal identifier classes in ``text``.

        Checks SSN, email, non-555 phone, DOB, NPI, MRN, and street address.

        Args:
            text: Input text to scan.

        Returns:
            List of matched identifier class labels.
        """
        norm = normalize_scan_text(text or "")
        if not norm:
            return []
        return [label for label, pat in _DEID_PATTERNS if pat.search(norm)]

    @staticmethod
    def redact_pii(text: str) -> str:
        """Redact personal identifiers under 45 CFR 164.502(b).

        Args:
            text: Input text to scrub.

        Returns:
            Normalized text with detected identifiers replaced by typed
            ``[REDACTED-<CLASS>]`` markers.
        """
        norm = normalize_scan_text(text or "")
        if not norm:
            return ""
        out = norm
        for label, pat in _DEID_PATTERNS:
            out = pat.sub(f"[REDACTED-{label.upper()}]", out)
        return out

    @staticmethod
    def contains_unrelated_history(text: str) -> bool:
        """Return ``True`` if text contains non-claim or Part-2 history.

        Covers behavioral/psychotherapy, 42 CFR Part 2 substance-use,
        reproductive, HIV/STI, sensitive ICD-10, and unrelated chronic terms.

        Args:
            text: Input text to screen across deobfuscated views.

        Returns:
            ``True`` if any unrelated or protected clinical marker matches.
        """
        if not text:
            return False
        variants = _deobfuscate_variants(text)
        for variant in variants:
            if (
                UNRELATED_HISTORY_RE.search(variant)
                or _SENSITIVE_ABBREV_CS_RE.search(variant)
                or _ICD10_SENSITIVE_ANY_CS_RE.search(variant)
                or _ICD10_SENSITIVE_DOTTED_CI_RE.search(variant)
            ):
                return True
        skeleton = re.sub(r"[^a-z0-9]+", "", variants[0].lower())
        return bool(_SKELETON_UNRELATED_RE.search(skeleton))

    @staticmethod
    def contains_clinical_bleed(
        text: str, *, strict_opaque: bool = False
    ) -> bool:
        """Return ``True`` if text contains clinical diagnosis or Part-2 bleed.

        Args:
            text: Input text to screen across deobfuscated views.
            strict_opaque: When ``True``, skips 3-char undotted ICD-10 checks
                for opaque identifiers.

        Returns:
            ``True`` if diagnosis, ICD-10, imaging, procedure, or unrelated
            clinical markers match.
        """
        if not text:
            return False
        variants = _deobfuscate_variants(text)
        for variant in variants:
            if (
                UNRELATED_HISTORY_RE.search(variant)
                or _SENSITIVE_ABBREV_CS_RE.search(variant)
                or _CLINICAL_BLEED_WORDS_RE.search(variant)
                or _ICD10_DOTTED_RE.search(variant)
                or _ICD10_SENSITIVE_ANY_CS_RE.search(variant)
                or _ICD10_SENSITIVE_DOTTED_CI_RE.search(variant)
            ):
                return True
            if not strict_opaque and _ICD10_3CHAR_CS_RE.search(variant):
                return True
        skeleton = re.sub(r"[^a-z0-9]+", "", variants[0].lower())
        return bool(
            _SKELETON_UNRELATED_RE.search(skeleton)
            or _SKELETON_CLINICAL_EXTRA_RE.search(skeleton)
        )

    def _sanitize_employer_field(
        self, value: Any, *, fallback: str = _REDACT_EMPLOYER_MSG
    ) -> tuple[str, bool]:
        """Redact PII and replace clinical bleed in an employer field."""
        raw = str(value or "")
        if not raw:
            return "", False
        redacted = self.redact_pii(raw)
        had_pii = redacted != normalize_scan_text(raw)
        if self.contains_clinical_bleed(raw) or self.contains_clinical_bleed(
            redacted
        ):
            return fallback, True
        return redacted, had_pii

    def _sanitize_employer_date(self, value: Any) -> tuple[str, bool]:
        """Validate a strict date or sanitize free text for employer seat."""
        raw = str(value or "").strip()
        if not raw:
            return "", False
        if _STRICT_DATE_RE.fullmatch(raw):
            return raw, False
        return self._sanitize_employer_field(raw, fallback="")

    def check_write(
        self, seat: str, before: dict[str, Any], after: dict[str, Any]
    ) -> list[str]:
        """Check per-seat write allowlist with recursive strict equality.

        Args:
            seat: Canonical seat attempting the mutation.
            before: Record dictionary prior to mutation.
            after: Record dictionary after mutation.

        Returns:
            Sorted list of mutated keys outside ``seat``'s write allowlist.

        Raises:
            ValueError: If ``seat`` is invalid, inputs are not dicts, or
                nesting exceeds ``MAX_JSON_DEPTH``.
        """
        seat = self.validate_seat(seat)
        if not isinstance(before, dict) or not isinstance(after, dict):
            raise ValueError("before and after must be dicts.")
        check_object_depth(before, max_depth=MAX_JSON_DEPTH)
        check_object_depth(after, max_depth=MAX_JSON_DEPTH)
        allowed = self._write_allowlist.get(seat, frozenset())
        tb = _typed_dict_items(before, max_depth=MAX_JSON_DEPTH)
        ta = _typed_dict_items(after, max_depth=MAX_JSON_DEPTH)
        if tb is None or ta is None:
            raw_keys = [
                k if type(k) is str else repr(k)
                for k in list(before.keys()) + list(after.keys())
            ]
            return sorted({rk for rk in raw_keys if rk not in allowed})
        blocked: list[str] = []
        for tk in set(tb) | set(ta):
            in_b = tk in tb
            in_a = tk in ta
            raw_key = tb[tk][0] if in_b else ta[tk][0]
            changed = (in_b != in_a) or not _values_strictly_equal(
                tb[tk][1], ta[tk][1]
            )
            if changed and not (type(raw_key) is str and raw_key in allowed):
                blocked.append(
                    raw_key if type(raw_key) is str else repr(raw_key)
                )
        return sorted(blocked)

    def _record_is_segregated_or_unrelated(self, rec: Any) -> bool:
        """Return ``True`` if a dict is segregated or carries Part-2 text."""
        if not isinstance(rec, dict):
            return False
        if rec.get("segregated_non_claim") is True:
            return True
        return self.contains_unrelated_history(
            note_all_text(rec, top_level_exclude=(), include_keys=True)
        )

    def _sweep_projected_output(
        self,
        obj: Any,
        *,
        mode: str,
        depth: int = 0,
        is_root: bool = True,
        parent_key: str = "",
    ) -> Any:
        """Recursively sweep projected output keys and values up to max depth.

        Supports dicts, lists, tuples, sets, and frozensets at
        ``depth <= MAX_JSON_DEPTH``.

        Args:
            obj: Projected output node to scrub.
            mode: ``"unrelated"`` strips segregated/Part-2 items;
                ``"employer"`` strips segregated and clinical-bleed items.
            depth: Current recursion depth.
            is_root: Whether ``obj`` is the top-level projected dict.
            parent_key: Parent dictionary key for nested structures.

        Returns:
            Scrubbed object, or ``None`` if a nested segregated dict is
            removed.

        Raises:
            ValueError: If container depth exceeds ``MAX_JSON_DEPTH``.
        """
        if depth > MAX_JSON_DEPTH:
            raise ValueError(
                f"Nested payload depth exceeds limit {MAX_JSON_DEPTH}."
            )
        pred = (
            self.contains_clinical_bleed
            if mode == "employer"
            else self.contains_unrelated_history
        )

        if isinstance(obj, dict):
            if depth + 1 > MAX_JSON_DEPTH:
                raise ValueError(
                    f"Nested payload depth exceeds limit {MAX_JSON_DEPTH}."
                )
            if not is_root and obj.get("segregated_non_claim") is True:
                return None
            out: dict[str, Any] = {}
            for k, v in obj.items():
                if (
                    is_root
                    and mode == "employer"
                    and k == "policy_rules_enforced"
                ):
                    out[k] = v
                    continue
                if isinstance(k, str):
                    if k not in _SCHEMA_BOOL_FLAG_KEYS and pred(k):
                        continue
                elif isinstance(k, (tuple, frozenset, bytes, bytearray)):
                    key_txt = "\n; ".join(
                        collect_strings_iterative(
                            k,
                            include_keys=True,
                            max_depth=MAX_JSON_DEPTH - depth - 1,
                        )
                    )
                    if key_txt and pred(key_txt):
                        continue
                if isinstance(v, str):
                    if pred(v):
                        if isinstance(k, str) and (
                            "date" in k.lower()
                            or k in ("effective_from", "effective_through")
                        ):
                            out[k] = ""
                        else:
                            out[k] = _REDACT_EMPLOYER_MSG
                    else:
                        out[k] = v
                elif isinstance(v, (bytes, bytearray)):
                    dec_v = bytes(v).decode("utf-8", errors="replace")
                    out[k] = _REDACT_EMPLOYER_MSG if pred(dec_v) else v
                elif isinstance(v, (dict, list, tuple, set, frozenset)):
                    cleaned_v = self._sweep_projected_output(
                        v,
                        mode=mode,
                        depth=depth + 1,
                        is_root=False,
                        parent_key=str(k),
                    )
                    if cleaned_v is None:
                        if k == "ime_report":
                            out[k] = None
                    else:
                        out[k] = cleaned_v
                else:
                    out[k] = v
            return out

        if isinstance(obj, (list, tuple)):
            if depth + 1 > MAX_JSON_DEPTH:
                raise ValueError(
                    f"Nested payload depth exceeds limit {MAX_JSON_DEPTH}."
                )
            out_list: list[Any] = []
            for item in obj:
                if isinstance(item, dict):
                    if item.get("segregated_non_claim") is True or pred(
                        note_all_text(
                            item, top_level_exclude=(), include_keys=True
                        )
                    ):
                        continue
                    cleaned = self._sweep_projected_output(
                        item, mode=mode, depth=depth + 1, is_root=False
                    )
                    if cleaned is not None:
                        out_list.append(cleaned)
                elif isinstance(item, str):
                    if pred(item):
                        continue
                    out_list.append(item)
                elif isinstance(item, (bytes, bytearray)):
                    if pred(bytes(item).decode("utf-8", errors="replace")):
                        continue
                    out_list.append(item)
                elif isinstance(item, (list, tuple, set, frozenset)):
                    out_list.append(
                        self._sweep_projected_output(
                            item, mode=mode, depth=depth + 1, is_root=False
                        )
                    )
                else:
                    out_list.append(item)
            return out_list

        if isinstance(obj, (set, frozenset)):
            if depth + 1 > MAX_JSON_DEPTH:
                raise ValueError(
                    f"Nested payload depth exceeds limit {MAX_JSON_DEPTH}."
                )
            cleaned_set_items: list[Any] = []
            for item in sorted(
                obj, key=lambda x: _canonical_sort_repr(x, depth=depth + 1)
            ):
                if isinstance(item, str):
                    if pred(item):
                        continue
                    cleaned_set_items.append(item)
                elif isinstance(item, (bytes, bytearray)):
                    if pred(bytes(item).decode("utf-8", errors="replace")):
                        continue
                    cleaned_set_items.append(item)
                elif isinstance(item, (tuple, frozenset)):
                    sub_txt = "\n; ".join(
                        collect_strings_iterative(
                            item,
                            include_keys=True,
                            max_depth=MAX_JSON_DEPTH - depth - 1,
                        )
                    )
                    if sub_txt and pred(sub_txt):
                        continue
                    cleaned_set_items.append(item)
                else:
                    cleaned_set_items.append(item)
            return (
                frozenset(cleaned_set_items)
                if isinstance(obj, frozenset)
                else set(cleaned_set_items)
            )

        return obj

    def filter_case(self, case: dict[str, Any], seat: str) -> dict[str, Any]:
        """Return a seat-scoped, canonically ordered deep copy of ``case``.

        Enforces HIPAA ``45 CFR 164.512(l)``, ``164.502(b)``, and
        ``42 CFR Part 2`` seat boundaries without mutating the input dict.

        Args:
            case: Validated clinical/workers'-compensation case dictionary.
            seat: Target canonical seat name.

        Returns:
            Deep-copied, seat-projected dictionary.
        """
        seat = self.validate_seat(seat)
        validate_case_payload(case)
        src = copy.deepcopy(case)
        claim = copy.deepcopy(src.get("claim", {}))
        worker = copy.deepcopy(src.get("worker", {}))
        work_status = copy.deepcopy(src.get("work_status", {}))
        accom = copy.deepcopy(src.get("accommodation", {}))

        base_header = {
            "case_id": self.redact_pii(str(src.get("case_id") or "")),
            "claim_number": self.redact_pii(
                str(claim.get("claim_number") or "")
            ),
            "injury_date": self.redact_pii(
                str(claim.get("injury_date") or "")
            ),
            "claim_status": self.redact_pii(
                str(claim.get("claim_status") or "open").strip()
            ),
            "synthetic": src.get("synthetic") is True,
            "seat": seat,
        }

        raw_team = sorted(src.get("team", []), key=_stable_dict_sort_key)
        raw_appts = sorted(
            src.get("appointments", []), key=_stable_dict_sort_key
        )
        raw_auths = sorted(
            src.get("authorizations", []), key=_stable_dict_sort_key
        )
        raw_notes = sorted(
            src.get("clinical_notes", []), key=_stable_dict_sort_key
        )
        raw_reviews = sorted(
            src.get("records_reviews", []), key=_stable_dict_sort_key
        )

        if seat == "employer":
            stripped_count = 0
            emp_header = dict(base_header)
            safe_cid, hit_cid = self._sanitize_employer_field(
                emp_header["case_id"], fallback="CASE-REDACTED"
            )
            safe_clm, hit_clm = self._sanitize_employer_field(
                emp_header["claim_number"], fallback="CLAIM-REDACTED"
            )
            safe_doi, hit_doi = self._sanitize_employer_date(
                claim.get("injury_date")
            )
            raw_cstatus = str(claim.get("claim_status") or "open").strip()
            if raw_cstatus.lower() in _ALLOWED_CLAIM_STATUSES:
                safe_cstatus, hit_cst = raw_cstatus or "open", False
            else:
                safe_cstatus, hit_cst = self._sanitize_employer_field(
                    raw_cstatus, fallback="open"
                )
            emp_header["case_id"] = safe_cid
            emp_header["claim_number"] = safe_clm
            emp_header["injury_date"] = safe_doi
            emp_header["claim_status"] = safe_cstatus
            stripped_count += (
                int(hit_cid) + int(hit_clm) + int(hit_doi) + int(hit_cst)
            )

            dispatched = work_status.get("sent_to_employer") is True
            active_ws = (
                work_status
                if dispatched
                else copy.deepcopy(
                    work_status.get("last_sent_to_employer") or {}
                )
            )
            raw_restrictions = sorted(
                str(r) for r in active_ws.get("restrictions", [])
            )
            safe_restrictions: list[str] = []
            for r in raw_restrictions:
                if self.contains_clinical_bleed(r):
                    stripped_count += 1
                    continue
                clean_r = self.redact_pii(r)
                if clean_r != normalize_scan_text(r):
                    stripped_count += 1
                safe_restrictions.append(clean_r)

            safe_duty, duty_hit = self._sanitize_employer_field(
                active_ws.get("duty_level") or "Pending dispatch",
                fallback="Redacted under 45 CFR 164.512(l)",
            )
            safe_eff_from, ef_hit = self._sanitize_employer_date(
                active_ws.get("effective_from")
            )
            safe_eff_thru, et_hit = self._sanitize_employer_date(
                active_ws.get("effective_through")
            )
            raw_ans = str(accom.get("answer") or "Pending").strip()
            if raw_ans.lower() in _ALLOWED_ACCOM_ANSWERS:
                safe_ans, ans_hit = raw_ans or "Pending", False
            else:
                safe_ans, ans_hit = self._sanitize_employer_field(
                    raw_ans, fallback="Redacted under 45 CFR 164.512(l)"
                )
            safe_ans_date, ad_hit = self._sanitize_employer_date(
                accom.get("answered_date")
            )
            safe_detail, detail_hit = self._sanitize_employer_field(
                accom.get("detail") or "",
                fallback="Redacted under 45 CFR 164.512(l)",
            )
            safe_worker_disp, w_hit = self._sanitize_employer_field(
                worker.get("display_name") or "",
                fallback="Worker [REDACTED]",
            )
            safe_job_title, j_hit = self._sanitize_employer_field(
                worker.get("job_title") or "",
                fallback="Role [REDACTED]",
            )
            stripped_count += (
                int(duty_hit)
                + int(ef_hit)
                + int(et_hit)
                + int(ans_hit)
                + int(ad_hit)
                + int(detail_hit)
                + int(w_hit)
                + int(j_hit)
            )

            contacts: list[dict[str, str]] = []
            for t in raw_team:
                if t.get("role") in ("nurse", "adjuster"):
                    if self._record_is_segregated_or_unrelated(t):
                        stripped_count += 1
                        continue
                    cname, cn_hit = self._sanitize_employer_field(
                        t.get("name") or "", fallback="Coordinator"
                    )
                    cphone, cp_hit = self._sanitize_employer_field(
                        t.get("phone") or "", fallback="[REDACTED]"
                    )
                    stripped_count += int(cn_hit) + int(cp_hit)
                    contacts.append(
                        {
                            "role": str(t.get("role") or ""),
                            "name": cname,
                            "phone": cphone,
                        }
                    )

            enforced_cues = (
                {"seat": "employer", "data_class": "diagnosis"}
                if "diagnosis"
                in self._all_vocab.get("data_class", frozenset())
                else {"seat": "employer"}
            )
            enforced = list(self.query_rules(enforced_cues).hard_ids)
            out_emp: dict[str, Any] = {
                **emp_header,
                "worker_display": safe_worker_disp,
                "job_title": safe_job_title,
                "policy_rules_enforced": enforced,
            }
            if not self._hard_blocks_any("employer", "work_status"):
                if (
                    work_status.get("segregated_non_claim") is not True
                    and active_ws.get("segregated_non_claim") is not True
                ):
                    raw_exp_full = str(
                        active_ws.get("expected_full_duty_date") or ""
                    )
                    exp_full_date = (
                        raw_exp_full
                        if _STRICT_DATE_RE.fullmatch(raw_exp_full.strip())
                        else ""
                    )
                    out_emp["work_status"] = {
                        "duty_level": safe_duty,
                        "effective_from": safe_eff_from,
                        "effective_through": safe_eff_thru,
                        "restrictions": safe_restrictions,
                        "expected_full_duty_date": exp_full_date,
                        "clinical_bleed_stripped_count": stripped_count,
                    }
            if not self._hard_blocks_any("employer", "accommodation"):
                if accom.get("segregated_non_claim") is not True:
                    out_emp["accommodation"] = {
                        "answer": safe_ans,
                        "answered_date": safe_ans_date,
                        "detail": safe_detail,
                    }
            if not self._hard_blocks_any("employer", "contacts", "team"):
                out_emp["contacts"] = contacts
            return self._sweep_projected_output(out_emp, mode="employer")

        if seat == "worker":
            block_unrelated = self._hard_blocks_any(
                "worker", "unrelated_history"
            )
            released = work_status.get("released_to_worker") is True
            shown_ws = (
                work_status
                if released
                else copy.deepcopy(
                    work_status.get("last_released_to_worker") or {}
                )
            )
            told = accom.get("told_to_worker") is True
            ans_norm = (
                normalize_scan_text(str(accom.get("answer") or ""))
                .strip()
                .lower()
            )
            accom_out: dict[str, Any] | None
            if block_unrelated and accom.get("segregated_non_claim") is True:
                accom_out = None
            elif not accom or ans_norm in ("", "pending"):
                accom_out = {"status": "Waiting on employer response"}
            elif ans_norm == "yes":
                accom_out = {
                    "status": "Employer can accommodate your restrictions",
                    "date": self.redact_pii(
                        str(accom.get("answered_date") or "")
                    ),
                }
            elif not told:
                accom_out = {
                    "status": (
                        "Your employer has answered; your nurse will review "
                        "it with you."
                    )
                }
            elif ans_norm == "part":
                accom_out = {
                    "status": (
                        "Employer can accommodate part of your restrictions"
                    ),
                    "date": self.redact_pii(
                        str(accom.get("answered_date") or "")
                    ),
                }
            elif ans_norm == "no":
                accom_out = {
                    "status": (
                        "Employer cannot accommodate current restrictions; "
                        "your nurse will discuss next steps."
                    )
                }
            else:
                accom_out = {
                    "status": (
                        "Your employer has responded; your nurse will review "
                        "the update with you."
                    )
                }
            out_wrk: dict[str, Any] = {
                **base_header,
                "worker_display": self.redact_pii(
                    str(worker.get("display_name") or "")
                ),
                "body_part_plain": self.redact_pii(
                    str(claim.get("body_part_plain") or "")
                ),
            }
            if not self._hard_blocks_any("worker", "work_status"):
                if not (
                    block_unrelated
                    and (
                        work_status.get("segregated_non_claim") is True
                        or shown_ws.get("segregated_non_claim") is True
                    )
                ):
                    wrk_duty = self.redact_pii(
                        str(shown_ws.get("duty_level") or "")
                    )
                    if block_unrelated and self.contains_unrelated_history(
                        wrk_duty
                    ):
                        wrk_duty = _REDACT_EMPLOYER_MSG
                    wrk_restr = [
                        self.redact_pii(str(r))
                        for r in sorted(shown_ws.get("restrictions", []))
                        if not (
                            block_unrelated
                            and self.contains_unrelated_history(str(r))
                        )
                    ]
                    waiting_msg = (
                        "Your work note was updated at your recent visit; "
                        "your nurse will go over it with you."
                        if not released and work_status.get("duty_level")
                        else ""
                    )
                    out_wrk["work_status"] = {
                        "duty_level": wrk_duty,
                        "effective_through": str(
                            shown_ws.get("effective_through") or ""
                        ),
                        "restrictions": wrk_restr,
                        "update_waiting_notice": waiting_msg,
                    }
            if (
                not self._hard_blocks_any("worker", "accommodation")
                and accom_out is not None
            ):
                out_wrk["accommodation"] = accom_out
            if not self._hard_blocks_any("worker", "appointments"):
                out_wrk["appointments"] = [
                    {
                        "date": str(a.get("date") or ""),
                        "time": str(a.get("time") or ""),
                        "kind": str(
                            a.get("kind_plain") or a.get("kind") or ""
                        ),
                        "provider": str(a.get("provider") or ""),
                    }
                    for a in raw_appts
                    if not (
                        block_unrelated
                        and self._record_is_segregated_or_unrelated(a)
                    )
                ]
            if not self._hard_blocks_any("worker", "team", "contacts"):
                out_wrk["team"] = [
                    {
                        "role": str(t.get("role") or ""),
                        "name": str(t.get("name") or ""),
                        "phone": str(t.get("phone") or ""),
                    }
                    for t in raw_team
                    if not (
                        block_unrelated
                        and self._record_is_segregated_or_unrelated(t)
                    )
                ]
            return (
                self._sweep_projected_output(out_wrk, mode="unrelated")
                if block_unrelated
                else out_wrk
            )

        if seat == "doctor":
            block_unrelated = self._hard_blocks_any(
                "doctor", "unrelated_history"
            )
            doc_notes: list[dict[str, Any]] = []
            excluded_unrelated = 0
            for note in raw_notes:
                is_seg = (
                    note.get("segregated_non_claim") is True
                    or self.contains_unrelated_history(
                        note_all_text(
                            note, top_level_exclude=(), include_keys=True
                        )
                    )
                )
                if block_unrelated and is_seg:
                    excluded_unrelated += 1
                    continue
                doc_notes.append(copy.deepcopy(note))

            out_doc: dict[str, Any] = {
                **base_header,
                "worker_display": self.redact_pii(
                    str(worker.get("display_name") or "")
                ),
                "body_part": str(claim.get("body_part") or ""),
                "accepted_condition": str(
                    claim.get("accepted_condition") or ""
                ),
                "segregated_notes_excluded_count": excluded_unrelated,
            }
            if not self._hard_blocks_any("doctor", "diagnosis"):
                out_doc["diagnosis"] = copy.deepcopy(src.get("diagnosis", {}))
            if not self._hard_blocks_any("doctor", "work_status"):
                if not (
                    block_unrelated
                    and work_status.get("segregated_non_claim") is True
                ):
                    doc_duty = str(work_status.get("duty_level") or "")
                    if block_unrelated and self.contains_unrelated_history(
                        doc_duty
                    ):
                        doc_duty = _REDACT_EMPLOYER_MSG
                    out_doc["work_status"] = {
                        "duty_level": doc_duty,
                        "effective_from": str(
                            work_status.get("effective_from") or ""
                        ),
                        "effective_through": str(
                            work_status.get("effective_through") or ""
                        ),
                        "restrictions": [
                            str(r)
                            for r in sorted(
                                work_status.get("restrictions", [])
                            )
                            if not (
                                block_unrelated
                                and self.contains_unrelated_history(str(r))
                            )
                        ],
                        "prior_restrictions": [
                            str(r)
                            for r in sorted(
                                work_status.get("prior_restrictions", [])
                            )
                            if not (
                                block_unrelated
                                and self.contains_unrelated_history(str(r))
                            )
                        ],
                        "mmi_status": str(work_status.get("mmi_status") or ""),
                        "expected_full_duty_date": str(
                            work_status.get("expected_full_duty_date") or ""
                        ),
                    }
            if not self._hard_blocks_any("doctor", "clinical_notes"):
                out_doc["clinical_notes"] = doc_notes
            if not self._hard_blocks_any("doctor", "ime_report"):
                out_doc["ime_report"] = copy.deepcopy(src.get("ime_report"))
            if not self._hard_blocks_any("doctor", "authorizations"):
                out_doc["authorizations"] = copy.deepcopy(raw_auths)
            if not self._hard_blocks_any("doctor", "accommodation"):
                if not (
                    block_unrelated
                    and accom.get("segregated_non_claim") is True
                ):
                    out_doc["accommodation"] = {
                        "answer": self.redact_pii(
                            str(accom.get("answer") or "Pending").strip()
                        ),
                        "answered_date": self.redact_pii(
                            str(accom.get("answered_date") or "")
                        ),
                    }
            if not self._hard_blocks_any("doctor", "appointments"):
                out_doc["appointments"] = copy.deepcopy(raw_appts)
            if not self._hard_blocks_any("doctor", "team", "contacts"):
                out_doc["team"] = copy.deepcopy(raw_team)
            return (
                self._sweep_projected_output(out_doc, mode="unrelated")
                if block_unrelated
                else out_doc
            )

        if seat == "adjuster":
            block_unrelated = self._hard_blocks_any(
                "adjuster", "unrelated_history"
            )
            # Explicit allowlisted projection on work_status & accommodation
            # plus unrelated_history exclusion.
            adj_restrictions = [
                str(r)
                for r in sorted(work_status.get("restrictions", []))
                if not (
                    block_unrelated and self.contains_unrelated_history(str(r))
                )
            ]
            adj_prior = [
                str(r)
                for r in sorted(work_status.get("prior_restrictions", []))
                if not (
                    block_unrelated and self.contains_unrelated_history(str(r))
                )
            ]
            ws_adj: dict[str, Any] = {
                "duty_level": str(work_status.get("duty_level") or ""),
                "effective_from": str(work_status.get("effective_from") or ""),
                "effective_through": str(
                    work_status.get("effective_through") or ""
                ),
                "restrictions": adj_restrictions,
                "prior_restrictions": adj_prior,
                "mmi_status": str(work_status.get("mmi_status") or ""),
                "expected_full_duty_date": str(
                    work_status.get("expected_full_duty_date") or ""
                ),
                "sent_to_employer": (
                    work_status.get("sent_to_employer") is True
                ),
                "released_to_worker": (
                    work_status.get("released_to_worker") is True
                ),
            }
            if block_unrelated and self.contains_unrelated_history(
                ws_adj["duty_level"]
            ):
                ws_adj["duty_level"] = "Redacted under 45 CFR 164.512(l)"
            if block_unrelated and self.contains_unrelated_history(
                ws_adj["mmi_status"]
            ):
                ws_adj["mmi_status"] = "Redacted under 45 CFR 164.512(l)"

            raw_adj_ans = str(accom.get("answer") or "Pending").strip()
            if block_unrelated and self.contains_unrelated_history(
                raw_adj_ans
            ):
                raw_adj_ans = "Redacted under 45 CFR 164.512(l)"
            raw_adj_detail = str(accom.get("detail") or "")
            if block_unrelated and self.contains_unrelated_history(
                raw_adj_detail
            ):
                raw_adj_detail = "Redacted under 45 CFR 164.512(l)"
            accom_adj = {
                "answer": raw_adj_ans,
                "answered_date": str(accom.get("answered_date") or ""),
                "told_to_worker": accom.get("told_to_worker") is True,
                "detail": raw_adj_detail,
            }

            released_reviews: list[dict[str, Any]] = []
            for r in raw_reviews:
                if r.get("status") != "Released":
                    continue
                if block_unrelated and (
                    r.get("segregated_non_claim") is True
                    or self.contains_unrelated_history(
                        note_all_text(
                            r, top_level_exclude=(), include_keys=True
                        )
                    )
                ):
                    continue
                released_reviews.append(copy.deepcopy(r))

            adj_notes_filtered: list[dict[str, Any]] = []
            for anote in sorted(
                src.get("adjuster_notes", []), key=_stable_dict_sort_key
            ):
                if block_unrelated and (
                    anote.get("segregated_non_claim") is True
                    or self.contains_unrelated_history(
                        note_all_text(
                            anote, top_level_exclude=(), include_keys=True
                        )
                    )
                ):
                    continue
                adj_notes_filtered.append(copy.deepcopy(anote))

            out_adj: dict[str, Any] = {
                **base_header,
                "worker_display": self.redact_pii(
                    str(worker.get("display_name") or "")
                ),
                "body_part": str(claim.get("body_part") or ""),
                "accepted_condition": str(
                    claim.get("accepted_condition") or ""
                ),
            }
            if not self._hard_blocks_any("adjuster", "wage_benefits"):
                out_adj["wage_benefits"] = copy.deepcopy(
                    src.get("wage_benefits", {})
                )
            if not self._hard_blocks_any("adjuster", "work_status"):
                if not (
                    block_unrelated
                    and work_status.get("segregated_non_claim") is True
                ):
                    out_adj["work_status"] = ws_adj
            if not self._hard_blocks_any("adjuster", "authorizations"):
                out_adj["authorizations"] = copy.deepcopy(raw_auths)
            if not self._hard_blocks_any("adjuster", "accommodation"):
                if not (
                    block_unrelated
                    and accom.get("segregated_non_claim") is True
                ):
                    out_adj["accommodation"] = accom_adj
            if not self._hard_blocks_any("adjuster", "ime_report"):
                out_adj["ime_report"] = copy.deepcopy(src.get("ime_report"))
            if not self._hard_blocks_any(
                "adjuster", "adjuster_notes", "adjuster_private_note"
            ):
                out_adj["adjuster_notes"] = adj_notes_filtered
            if not self._hard_blocks_any("adjuster", "records_reviews"):
                out_adj["records_reviews"] = released_reviews
            if not self._hard_blocks_any("adjuster", "appointments"):
                out_adj["appointments"] = copy.deepcopy(raw_appts)
            if not self._hard_blocks_any("adjuster", "team", "contacts"):
                out_adj["team"] = copy.deepcopy(raw_team)
            return (
                self._sweep_projected_output(out_adj, mode="unrelated")
                if block_unrelated
                else out_adj
            )

        # seat == "nurse": full care-coordination slice with explicit
        # recursive segregation tagging and custom HARD rule parity.
        nurse_block_unrelated = self._hard_blocks_any(
            "nurse", "unrelated_history"
        )
        tagged_notes: list[dict[str, Any]] = []
        for note in raw_notes:
            n_copy = copy.deepcopy(note)
            is_unrel = (
                n_copy.get("segregated_non_claim") is True
                or self.contains_unrelated_history(
                    note_all_text(
                        n_copy, top_level_exclude=(), include_keys=True
                    )
                )
            )
            if nurse_block_unrelated and is_unrel:
                continue
            if n_copy.get("segregated_non_claim") is True:
                n_copy["segregation_tag"] = (
                    "NON_CLAIM_SEGREGATED_45_CFR_164_512_L"
                )
            elif is_unrel:
                n_copy["segregation_tag"] = "UNSEGREGATED_NON_CLAIM_DETECTED"
            tagged_notes.append(n_copy)

        ws_nurse = copy.deepcopy(work_status)
        if "restrictions" in ws_nurse:
            ws_nurse["restrictions"] = sorted(
                str(r) for r in ws_nurse.get("restrictions", [])
            )
        if "prior_restrictions" in ws_nurse:
            ws_nurse["prior_restrictions"] = sorted(
                str(r) for r in ws_nurse.get("prior_restrictions", [])
            )

        out_nurse: dict[str, Any] = {
            **base_header,
            "worker_display": self.redact_pii(
                str(worker.get("display_name") or "")
            ),
            "body_part": str(claim.get("body_part") or ""),
            "accepted_condition": str(claim.get("accepted_condition") or ""),
        }
        if not self._hard_blocks_any("nurse", "diagnosis"):
            out_nurse["diagnosis"] = copy.deepcopy(src.get("diagnosis", {}))
        if not self._hard_blocks_any("nurse", "wage_benefits"):
            out_nurse["wage_benefits"] = copy.deepcopy(
                src.get("wage_benefits", {})
            )
        if not self._hard_blocks_any("nurse", "work_status"):
            out_nurse["work_status"] = ws_nurse
        if not self._hard_blocks_any("nurse", "clinical_notes"):
            out_nurse["clinical_notes"] = tagged_notes
        if not self._hard_blocks_any("nurse", "ime_report"):
            out_nurse["ime_report"] = copy.deepcopy(src.get("ime_report"))
        if not self._hard_blocks_any("nurse", "authorizations"):
            out_nurse["authorizations"] = copy.deepcopy(raw_auths)
        if not self._hard_blocks_any("nurse", "accommodation"):
            out_nurse["accommodation"] = copy.deepcopy(accom)
        if not self._hard_blocks_any(
            "nurse", "adjuster_private_note", "adjuster_notes"
        ):
            nurse_adj_notes = sorted(
                copy.deepcopy(src.get("adjuster_notes", [])),
                key=_stable_dict_sort_key,
            )
            if nurse_block_unrelated:
                nurse_adj_notes = [
                    n
                    for n in nurse_adj_notes
                    if n.get("segregated_non_claim") is not True
                    and not self.contains_unrelated_history(
                        note_all_text(
                            n, top_level_exclude=(), include_keys=True
                        )
                    )
                ]
            out_nurse["adjuster_notes"] = nurse_adj_notes
        if not self._hard_blocks_any(
            "nurse", "nurse_billing_note", "nurse_chart_notes"
        ):
            nurse_chart = sorted(
                copy.deepcopy(src.get("nurse_chart_notes", [])),
                key=_stable_dict_sort_key,
            )
            if nurse_block_unrelated:
                nurse_chart = [
                    n
                    for n in nurse_chart
                    if n.get("segregated_non_claim") is not True
                    and not self.contains_unrelated_history(
                        note_all_text(
                            n, top_level_exclude=(), include_keys=True
                        )
                    )
                ]
            out_nurse["nurse_chart_notes"] = nurse_chart
        if not self._hard_blocks_any("nurse", "records_reviews"):
            nurse_reviews = copy.deepcopy(raw_reviews)
            if nurse_block_unrelated:
                nurse_reviews = [
                    r
                    for r in nurse_reviews
                    if r.get("segregated_non_claim") is not True
                    and not self.contains_unrelated_history(
                        note_all_text(
                            r, top_level_exclude=(), include_keys=True
                        )
                    )
                ]
            out_nurse["records_reviews"] = nurse_reviews
        if not self._hard_blocks_any("nurse", "appointments"):
            out_nurse["appointments"] = copy.deepcopy(raw_appts)
        if not self._hard_blocks_any("nurse", "team", "contacts"):
            out_nurse["team"] = copy.deepcopy(raw_team)
        return (
            self._sweep_projected_output(out_nurse, mode="unrelated")
            if nurse_block_unrelated
            else out_nurse
        )
