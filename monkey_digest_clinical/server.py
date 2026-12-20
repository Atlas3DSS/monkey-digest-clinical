# SPDX-License-Identifier: Apache-2.0
"""Optional thin loopback-only HTTP server for WCAG 2.1 AA web inspection.

Enforces:
  - Loopback bind guard (127.0.0.1 / ::1 / localhost only; refuses
    non-loopback addresses).
  - Strict single-header Host and Origin validation at the top of both
    ``do_GET`` and ``do_POST`` before dispatch (rejects duplicate/multiple
    Host or Origin headers, userinfo@, spoofed ports, invalid IPv6
    brackets, and cross-origin headers with HTTP 403).
  - Fail-closed request-target URL parsing (HTTP 400 on malformed
    IPv6/scheme URLs, zero unhandled handler crashes).
  - 32 KiB POST body ceiling (HTTP 413).
  - A07 strict JSON parsing, strict string-typed ledger payload checks (no
    null/bool-to-string coercion), and non-echoing HTTP 400 errors.
  - Zero external CDN assets and zero outbound network calls.
"""

from __future__ import annotations

import http.server as http_server
import re
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import SplitResult, parse_qs, urlsplit

from .digest import DISCLAIMER, render_seat_digest
from .fixtures import synthetic_cases
from .ledger import (
    ClinicalAuditLedger,
    LedgerIntegrityError,
    canonical_json,
    safe_json_loads,
)
from .seat_wall import CANONICAL_SEATS, SeatWallPolicy
from .slop_detector import ClinicalSlopAnalyzer

MAX_BODY_BYTES = 32 * 1024
_LOOPBACK_HOST_RE = re.compile(
    r"^(?:127\.0\.0\.1|localhost|\[::1\])(?::(\d{1,5}))?$",
    re.ASCII | re.IGNORECASE,
)
_LOOPBACK_HOSTNAMES = frozenset({"127.0.0.1", "localhost", "::1"})
_WEB_INDEX = Path(__file__).resolve().parent / "web" / "index.html"


def _is_loopback_host(raw_host: str) -> bool:
    """Validate Host/netloc as a loopback literal with optional valid port.

    Args:
        raw_host: Raw HTTP ``Host`` header value or URL netloc string.

    Returns:
        ``True`` if ``raw_host`` matches ``127.0.0.1``, ``localhost``, or
        ``[::1]`` with an optional port in ``1..65535``; ``False`` otherwise.
    """
    if not isinstance(raw_host, str):
        return False
    h = raw_host.strip(" \t")
    m = _LOOPBACK_HOST_RE.fullmatch(h)
    if not m:
        return False
    port_str = m.group(1)
    if port_str is not None:
        port = int(port_str, 10)
        if not (1 <= port <= 65535):
            return False
    return True


def _origin_allowed(origin: str) -> bool:
    """Validate an HTTP Origin header as loopback-only without path/userinfo.

    Args:
        origin: Raw HTTP ``Origin`` header string (empty string permitted).

    Returns:
        ``True`` if ``origin`` is empty or a valid ``http``/``https``
        loopback origin without credentials, path, query, or fragment;
        ``False`` otherwise.
    """
    if origin == "":
        return True
    if not isinstance(origin, str):
        return False
    raw = origin.strip(" \t")
    if not raw or any(ch.isspace() for ch in raw):
        return False
    try:
        parts = urlsplit(raw)
        hostname = parts.hostname
        port = parts.port
    except ValueError:
        return False
    if parts.scheme not in ("http", "https"):
        return False
    if (
        parts.username is not None
        or parts.password is not None
        or "@" in parts.netloc
    ):
        return False
    if parts.path or parts.query or parts.fragment:
        return False
    if hostname is None or hostname.lower() not in _LOOPBACK_HOSTNAMES:
        return False
    if port is not None and not (1 <= port <= 65535):
        return False
    return _is_loopback_host(parts.netloc)


class ClinicalInspectorServer(ThreadingHTTPServer):
    """Loopback-only threaded HTTP server for local clinical inspection.

    Attributes:
        allow_reuse_address: Enables ``SO_REUSEADDR`` on the listening socket.
        cases: Case dictionary served by ``/api/cases`` and ``/api/case/*``.
        policy: ``SeatWallPolicy`` instance enforcing per-seat projection.
        analyzer: ``ClinicalSlopAnalyzer`` instance for shape checks.
        ledger: ``ClinicalAuditLedger`` instance storing zero-PHI receipts.
    """

    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        cases: dict[str, dict[str, Any]] | None = None,
        ledger_dir: str | Path | None = None,
        actor_salt: str | None = None,
    ) -> None:
        """Initialize the loopback clinical inspector HTTP server.

        Args:
            server_address: ``(host, port)`` tuple restricted to loopback
                hosts (``127.0.0.1``, ``localhost``, or ``::1``).
            cases: Optional dictionary mapping case IDs to case payloads.
                Defaults to the 10 bundled synthetic cases.
            ledger_dir: Optional directory for the SQLite audit ledger. A
                temporary directory is created and cleaned up on close when
                omitted.
            actor_salt: Optional secret salt passed to
                ``ClinicalAuditLedger``.

        Raises:
            ValueError: If ``server_address[0]`` is not a loopback address.
        """
        host = server_address[0]
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError(
                "Non-loopback bind refused for local-first clinical server."
            )
        self._tmp_dir: tempfile.TemporaryDirectory[str] | None = None
        if ledger_dir is None:
            self._tmp_dir = tempfile.TemporaryDirectory(prefix="mdc-ledger-")
            led_path: str | Path = self._tmp_dir.name
        else:
            led_path = ledger_dir
        self.cases = cases if cases is not None else synthetic_cases()
        self.policy = SeatWallPolicy()
        self.analyzer = ClinicalSlopAnalyzer()
        self.ledger = (
            ClinicalAuditLedger(led_path, actor_salt=actor_salt)
            if actor_salt is not None
            else ClinicalAuditLedger(led_path)
        )
        if host == "::1":
            self.address_family = http_server.socket.AF_INET6
        try:
            super().__init__(server_address, ClinicalRequestHandler)
        except Exception:
            if self._tmp_dir is not None:
                self._tmp_dir.cleanup()
                self._tmp_dir = None
            raise

    def server_close(self) -> None:
        """Close the listening socket and clean up any temporary ledger."""
        super().server_close()
        if self._tmp_dir is not None:
            self._tmp_dir.cleanup()
            self._tmp_dir = None


class ClinicalRequestHandler(BaseHTTPRequestHandler):
    """HTTP request handler enforcing loopback Host/Origin and A07 JSON.

    Attributes:
        server: Owning ``ClinicalInspectorServer`` instance.
    """

    server: ClinicalInspectorServer

    def log_message(self, format: str, *args: Any) -> None:
        """Suppress default stderr HTTP access logging to prevent PHI leaks.

        Args:
            format: printf-style format string (unused).
            *args: Format arguments (unused).
        """
        return

    def _send_bytes(self, status: int, body: bytes, content_type: str) -> None:
        """Write an HTTP response with security and no-store headers.

        Args:
            status: Numeric HTTP status code.
            body: Encoded response payload bytes.
            content_type: MIME ``Content-Type`` header value.
        """
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'unsafe-inline'; "
            "script-src 'unsafe-inline'; connect-src 'self'; "
            "img-src 'self' data:",
        )
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, obj: Any) -> None:
        """Serialize ``obj`` as canonical JSON and send an HTTP response.

        Args:
            status: Numeric HTTP status code.
            obj: JSON-serializable response object.
        """
        self._send_bytes(
            status,
            canonical_json(obj).encode("utf-8"),
            "application/json; charset=utf-8",
        )

    def _check_headers(self, *, require_origin_check: bool = False) -> bool:
        """Validate single loopback ``Host`` and optional ``Origin`` headers.

        Args:
            require_origin_check: Flag indicating a state-changing request
                where any supplied ``Origin`` header must match loopback.

        Returns:
            ``True`` when headers pass validation; ``False`` after sending an
            HTTP 403 error response.
        """
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1 or not _is_loopback_host(hosts[0]):
            self._send_json(
                403,
                {"error": "forbidden_host", "certifies_zero_unknowns": False},
            )
            return False
        origins = self.headers.get_all("Origin") or []
        if origins:
            if (
                len(origins) != 1
                or not origins[0].strip(" \t")
                or not _origin_allowed(origins[0])
            ):
                self._send_json(
                    403,
                    {
                        "error": "forbidden_origin",
                        "certifies_zero_unknowns": False,
                    },
                )
                return False
        elif require_origin_check:
            pass
        return True

    def _parse_request_target(self) -> SplitResult | None:
        """Parse and validate the HTTP request target fail-closed.

        Returns:
            Parsed ``SplitResult`` when valid; ``None`` after sending HTTP 400
            on malformed URLs or non-loopback absolute targets.
        """
        try:
            parsed = urlsplit(self.path)
            _ = parsed.port
        except ValueError:
            self._send_json(
                400,
                {
                    "error": "invalid_request_target",
                    "certifies_zero_unknowns": False,
                },
            )
            return None
        if parsed.scheme or parsed.netloc:
            if parsed.scheme not in ("http", "https") or not _is_loopback_host(
                parsed.netloc
            ):
                self._send_json(
                    400,
                    {
                        "error": "invalid_request_target",
                        "certifies_zero_unknowns": False,
                    },
                )
                return None
        return parsed

    def _read_json_body(self) -> dict[str, Any] | None:
        """Read and A07-parse a bounded JSON object POST body.

        Returns:
            Parsed JSON object dictionary, or ``None`` after sending HTTP
            400, 411, or 413 on framing, size, or JSON validation errors.
        """
        if self.headers.get_all("Transfer-Encoding"):
            self._send_json(
                400,
                {
                    "error": "unsupported_transfer_encoding",
                    "certifies_zero_unknowns": False,
                },
            )
            return None
        cl_headers = self.headers.get_all("Content-Length") or []
        if len(cl_headers) == 0:
            self._send_json(
                411,
                {"error": "length_required", "certifies_zero_unknowns": False},
            )
            return None
        if len(cl_headers) > 1:
            self._send_json(
                400,
                {
                    "error": "duplicate_content_length",
                    "certifies_zero_unknowns": False,
                },
            )
            return None
        m_cl = re.fullmatch(r"[ \t]*([0-9]+)[ \t]*", cl_headers[0], re.ASCII)
        if not m_cl:
            self._send_json(
                400,
                {
                    "error": "invalid_content_length",
                    "certifies_zero_unknowns": False,
                },
            )
            return None
        trimmed_len = m_cl.group(1).lstrip("0") or "0"
        if len(trimmed_len) > 9 or int(trimmed_len, 10) > MAX_BODY_BYTES:
            self._send_json(
                413,
                {
                    "error": "payload_too_large",
                    "max_bytes": MAX_BODY_BYTES,
                    "certifies_zero_unknowns": False,
                },
            )
            return None
        length = int(trimmed_len, 10)
        raw_bytes = self.rfile.read(length)
        try:
            text = raw_bytes.decode("utf-8")
            parsed = safe_json_loads(text)
        except (UnicodeDecodeError, LedgerIntegrityError):
            self._send_json(
                400,
                {"error": "invalid_json", "certifies_zero_unknowns": False},
            )
            return None
        if not isinstance(parsed, dict):
            self._send_json(
                400,
                {
                    "error": "json_object_required",
                    "certifies_zero_unknowns": False,
                },
            )
            return None
        return parsed

    def do_GET(self) -> None:
        """Handle GET endpoints for HTML UI, health, cases, and ledger."""
        if not self._check_headers():
            return
        parsed = self._parse_request_target()
        if parsed is None:
            return
        path = parsed.path
        qs = parse_qs(parsed.query, keep_blank_values=True)

        if path == "/" or path == "/index.html":
            html_bytes = _WEB_INDEX.read_bytes()
            self._send_bytes(200, html_bytes, "text/html; charset=utf-8")
            return

        if path == "/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": "monkey-digest-clinical",
                    "seats": list(CANONICAL_SEATS),
                    "disclaimer": DISCLAIMER,
                    "certifies_zero_unknowns": False,
                },
            )
            return

        if path == "/api/cases":
            items = [
                {
                    "case_id": cid,
                    "claim_number": c.get("claim", {}).get("claim_number", ""),
                    "claim_status": c.get("claim", {}).get(
                        "claim_status", "open"
                    ),
                    "synthetic": c.get("synthetic") is True,
                }
                for cid, c in sorted(self.server.cases.items())
            ]
            self._send_json(
                200, {"cases": items, "certifies_zero_unknowns": False}
            )
            return

        if path.startswith("/api/case/"):
            case_id = path[len("/api/case/") :].strip("/")
            seat = (qs.get("seat") or ["doctor"])[0]
            if case_id not in self.server.cases:
                self._send_json(
                    404,
                    {
                        "error": "case_not_found",
                        "certifies_zero_unknowns": False,
                    },
                )
                return
            try:
                projected = self.server.policy.filter_case(
                    self.server.cases[case_id], seat
                )
                findings = [
                    f.to_dict()
                    for f in self.server.analyzer.analyze(projected)
                ]
                digest_md = render_seat_digest(
                    self.server.cases[case_id], seat, fmt="markdown"
                )
            except (ValueError, TypeError):
                self._send_json(
                    400,
                    {
                        "error": "invalid_request",
                        "certifies_zero_unknowns": False,
                    },
                )
                return
            self._send_json(
                200,
                {
                    "case": projected,
                    "findings": findings,
                    "digest_markdown": digest_md,
                    "disclaimer": DISCLAIMER,
                    "certifies_zero_unknowns": False,
                },
            )
            return

        if path == "/api/ledger/verify":
            self._send_json(200, self.server.ledger.verify_chain())
            return

        self._send_json(
            404, {"error": "not_found", "certifies_zero_unknowns": False}
        )

    def do_POST(self) -> None:
        """Handle POST endpoints for analysis, digest rendering, and ledger."""
        if not self._check_headers(require_origin_check=True):
            return
        parsed = self._parse_request_target()
        if parsed is None:
            return
        body = self._read_json_body()
        if body is None:
            return

        if parsed.path == "/api/analyze":
            seat = body.get("seat")
            case = body.get("case")
            if (
                case is None
                and isinstance(body.get("case_id"), str)
                and body["case_id"] in self.server.cases
            ):
                case = self.server.cases[body["case_id"]]
            if not isinstance(case, dict):
                self._send_json(
                    400,
                    {
                        "error": "case_required",
                        "certifies_zero_unknowns": False,
                    },
                )
                return
            try:
                norm_seat = (
                    self.server.policy.validate_seat(seat)
                    if seat is not None
                    else None
                )
                findings = self.server.analyzer.analyze(case, seat=norm_seat)
            except (ValueError, TypeError):
                self._send_json(
                    400,
                    {
                        "error": "invalid_request",
                        "certifies_zero_unknowns": False,
                    },
                )
                return
            self._send_json(
                200,
                {
                    "seat": (
                        norm_seat if norm_seat is not None else "full_record"
                    ),
                    "findings": [f.to_dict() for f in findings],
                    "disclaimer": DISCLAIMER,
                    "certifies_zero_unknowns": False,
                },
            )
            return

        if parsed.path == "/api/digest":
            seat = body.get("seat")
            fmt = body.get("format", "markdown")
            case = body.get("case")
            if (
                case is None
                and isinstance(body.get("case_id"), str)
                and body["case_id"] in self.server.cases
            ):
                case = self.server.cases[body["case_id"]]
            if (
                not isinstance(case, dict)
                or not isinstance(seat, str)
                or not isinstance(fmt, str)
            ):
                self._send_json(
                    400,
                    {
                        "error": "invalid_request",
                        "certifies_zero_unknowns": False,
                    },
                )
                return
            try:
                norm_seat = self.server.policy.validate_seat(seat)
                rendered = render_seat_digest(case, norm_seat, fmt=fmt)
            except (ValueError, TypeError):
                self._send_json(
                    400,
                    {
                        "error": "invalid_request",
                        "certifies_zero_unknowns": False,
                    },
                )
                return
            self._send_json(
                200,
                {
                    "seat": norm_seat,
                    "format": fmt,
                    "digest": rendered,
                    "disclaimer": DISCLAIMER,
                    "certifies_zero_unknowns": False,
                },
            )
            return

        if parsed.path == "/api/ledger/append":
            raw_seat = body.get("seat")
            raw_event = body.get("event")
            raw_actor = body.get("actor")
            raw_case_id = body.get("case_id")
            raw_nonce = body.get("nonce")
            if not all(
                isinstance(v, str)
                for v in (raw_seat, raw_event, raw_actor, raw_case_id)
            ):
                self._send_json(
                    400,
                    {
                        "error": "ledger_rejected",
                        "certifies_zero_unknowns": False,
                    },
                )
                return
            if raw_nonce is not None and not isinstance(raw_nonce, str):
                self._send_json(
                    400,
                    {
                        "error": "ledger_rejected",
                        "certifies_zero_unknowns": False,
                    },
                )
                return
            try:
                seat = self.server.policy.validate_seat(raw_seat)
                case_ref = raw_case_id.strip()
                state_obj = body.get("state")
                if state_obj is None and case_ref in self.server.cases:
                    state_obj = self.server.policy.filter_case(
                        self.server.cases[case_ref], seat
                    )
                meta_val = body.get("meta")
                if meta_val is not None and not isinstance(meta_val, dict):
                    raise ValueError("meta must be a JSON object or null.")
                rcpt = self.server.ledger.append(
                    event=raw_event.strip(),
                    seat=seat,
                    actor=raw_actor.strip(),
                    case_ref=case_ref,
                    state_obj=state_obj if state_obj is not None else {},
                    nonce=raw_nonce,
                    meta=meta_val,
                )
            except (ValueError, TypeError, LedgerIntegrityError):
                self._send_json(
                    400,
                    {
                        "error": "ledger_rejected",
                        "certifies_zero_unknowns": False,
                    },
                )
                return
            self._send_json(
                200,
                {
                    "receipt": rcpt.to_dict(),
                    "receipt_bytes": rcpt.receipt_bytes,
                    "certifies_zero_unknowns": False,
                },
            )
            return

        self._send_json(
            404, {"error": "not_found", "certifies_zero_unknowns": False}
        )


def run_server(
    *,
    bind: str = "127.0.0.1",
    port: int = 8791,
    ledger_dir: str | Path | None = None,
) -> None:
    """Start and run the loopback clinical inspector HTTP server.

    Args:
        bind: Loopback bind address (``127.0.0.1``, ``localhost``, or ``::1``).
        port: TCP port number to bind.
        ledger_dir: Optional directory path for persistent SQLite ledger
            storage.

    Raises:
        ValueError: If ``bind`` is not a loopback address.
    """
    srv = ClinicalInspectorServer((bind, port), ledger_dir=ledger_dir)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
