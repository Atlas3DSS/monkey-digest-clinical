# SPDX-License-Identifier: Apache-2.0
"""Thin optional CLI for monkey-digest-clinical.

Provides subcommands for inspecting bundled synthetic cases, projecting
cases through the HIPAA seat wall, running deterministic structural shape
checks, rendering digests, managing local audit ledgers, and running the
loopback-only WCAG 2.1 AA inspector server.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from .digest import render_seat_digest
from .fixtures import get_synthetic_case, synthetic_cases
from .ledger import ClinicalAuditLedger, canonical_json, safe_json_loads
from .seat_wall import CANONICAL_SEATS, SeatWallPolicy
from .slop_detector import ClinicalSlopAnalyzer


def _load_case_arg(case_id: str | None, input_path: str | None) -> dict:
    """Load a case dictionary from a JSON file path or synthetic case ID.

    Args:
        case_id: Identifier of a bundled synthetic case (for example,
            ``PATIENT_SYNTH_001``).
        input_path: Filesystem path to a UTF-8 JSON file containing a case
            object. Takes precedence over ``case_id`` when provided.

    Returns:
        Parsed case dictionary ready for filtering or analysis.

    Raises:
        ValueError: If neither argument is provided or the input JSON is
            not a JSON object.
        LedgerIntegrityError: If the JSON file fails safe JSON parsing.
    """
    if input_path:
        raw = Path(input_path).read_text(encoding="utf-8")
        obj = safe_json_loads(raw)
        if not isinstance(obj, dict):
            raise ValueError("Input JSON must be a case object.")
        return obj
    if case_id:
        return get_synthetic_case(case_id)
    raise ValueError(
        "Provide either --case-id (synthetic fixture) or --input PATH."
    )


def build_parser() -> argparse.ArgumentParser:
    """Construct the command-line argument parser.

    Returns:
        Configured ``argparse.ArgumentParser`` with all supported
        ``monkey-digest-clinical`` subcommands.
    """
    p = argparse.ArgumentParser(
        prog="monkey-digest-clinical",
        description=(
            "Local-first clinical & workers'-comp seat-wall, slop "
            "shape-attack, and ledger CLI."
        ),
    )
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser(
        "list-cases",
        help=(
            "List bundled generic synthetic fixtures "
            "(PATIENT_SYNTH_001..010)."
        ),
    )

    p_filt = sub.add_parser(
        "filter",
        help=(
            "Project a case through the HIPAA "
            "45 CFR 164.512(l)/164.502(b) seat wall."
        ),
    )
    p_filt.add_argument("--seat", required=True, choices=CANONICAL_SEATS)
    p_filt.add_argument("--case-id", default=None)
    p_filt.add_argument("--input", default=None)

    p_an = sub.add_parser(
        "analyze",
        help="Run 0-NN clinical/WC structural shape-attack (CS-01..CS-05).",
    )
    p_an.add_argument("--seat", default=None, choices=CANONICAL_SEATS)
    p_an.add_argument("--case-id", default=None)
    p_an.add_argument("--input", default=None)

    p_dig = sub.add_parser(
        "digest",
        help="Render a seat-scoped <=400w digest (markdown, html, json).",
    )
    p_dig.add_argument("--seat", required=True, choices=CANONICAL_SEATS)
    p_dig.add_argument(
        "--format",
        dest="fmt",
        default="markdown",
        choices=("markdown", "html", "json"),
    )
    p_dig.add_argument("--case-id", default=None)
    p_dig.add_argument("--input", default=None)
    p_dig.add_argument("--out", default=None)

    p_la = sub.add_parser(
        "ledger-append",
        help="Append a content_sha256-bound zero-PHI receipt.",
    )
    p_la.add_argument("--ledger-dir", required=True)
    p_la.add_argument("--event", required=True)
    p_la.add_argument("--seat", required=True, choices=CANONICAL_SEATS)
    p_la.add_argument("--actor", required=True)
    p_la.add_argument("--case-id", default=None)
    p_la.add_argument("--input", default=None)
    p_la.add_argument("--nonce", default=None)

    p_lv = sub.add_parser(
        "ledger-verify",
        help="Verify hash chain and integrity of a local ledger.",
    )
    p_lv.add_argument("--ledger-dir", required=True)

    p_srv = sub.add_parser(
        "serve",
        help="Run optional loopback-only WCAG 2.1 AA web inspector.",
    )
    p_srv.add_argument("--bind", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8791)
    p_srv.add_argument("--ledger-dir", default=None)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    """Run the monkey-digest-clinical CLI entry point.

    Args:
        argv: Optional sequence of CLI argument strings. Defaults to
            ``sys.argv[1:]`` when omitted.

    Returns:
        Process exit code: ``0`` on success, ``2`` on failed ledger
        verification or unrecognized command.
    """
    ns = build_parser().parse_args(argv)
    if ns.command == "list-cases":
        items = [
            {
                "case_id": k,
                "claim_number": v["claim"]["claim_number"],
                "status": v["claim"]["claim_status"],
            }
            for k, v in synthetic_cases().items()
        ]
        print(
            canonical_json(
                {"cases": items, "certifies_zero_unknowns": False}
            )
        )
        return 0

    if ns.command == "filter":
        case = _load_case_arg(ns.case_id, ns.input)
        out = SeatWallPolicy().filter_case(case, ns.seat)
        print(canonical_json(out))
        return 0

    if ns.command == "analyze":
        case = _load_case_arg(ns.case_id, ns.input)
        if ns.seat is not None:
            projected = SeatWallPolicy().filter_case(case, ns.seat)
            findings = ClinicalSlopAnalyzer().analyze(projected)
            out_case_id = str(projected.get("case_id") or "")
        else:
            findings = ClinicalSlopAnalyzer().analyze(case)
            out_case_id = str(case.get("case_id") or "")
        print(
            canonical_json(
                {
                    "case_id": out_case_id,
                    "seat": ns.seat or "full_record",
                    "findings": [f.to_dict() for f in findings],
                    "certifies_zero_unknowns": False,
                }
            )
        )
        return 0

    if ns.command == "digest":
        case = _load_case_arg(ns.case_id, ns.input)
        rendered = render_seat_digest(case, ns.seat, fmt=ns.fmt)
        if ns.out:
            Path(ns.out).write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
            if not rendered.endswith("\n"):
                sys.stdout.write("\n")
        return 0

    if ns.command == "ledger-append":
        case = _load_case_arg(ns.case_id, ns.input)
        led = ClinicalAuditLedger(ns.ledger_dir)
        rcpt = led.append(
            event=ns.event,
            seat=ns.seat,
            actor=ns.actor,
            case_ref=str(case.get("case_id") or "CASE-0000"),
            state_obj=case,
            nonce=ns.nonce,
        )
        print(rcpt.to_canonical_json())
        return 0

    if ns.command == "ledger-verify":
        led = ClinicalAuditLedger(ns.ledger_dir)
        res = led.verify_chain()
        print(canonical_json(res))
        return 0 if res["ok"] else 2

    if ns.command == "serve":
        from .server import run_server

        run_server(bind=ns.bind, port=ns.port, ledger_dir=ns.ledger_dir)
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
