"""``fiduciary meter ui``: a local screen for an analyst, on loopback only (0.5.0).

The browser page drives the same functions the command line uses: presets, the header match,
``load``, the statement, the dispute summary and the packet. It adds no rule of its own.

The HTTP boundary follows ``fiduciary.control``'s console:

- it listens on ``127.0.0.1`` only, and answers only requests whose ``Host`` names it, so a
  page on another site cannot reach it through DNS rebinding;
- every path starts with a random token made for this run, so another local page cannot guess
  the address;
- a request another site sent (``Sec-Fetch-Site`` cross-site) is refused, and a write must
  come from the page's own origin and carry the ``X-Fidmeter-UI`` header, which a cross-origin
  page cannot send without a CORS preflight that is never granted;
- every body has a size limit, and an upload over it gets ``413`` before a byte is read;
- the page is served with ``Content-Security-Policy: default-src 'self'``: no inline script,
  nothing from anywhere else;
- uploaded files, the signing key it makes and every output live in one temporary folder,
  deleted when the server stops.

Nothing is sent anywhere. No model is called.
"""

from __future__ import annotations

import hmac
import http.server
import json
import secrets
import signal
import tempfile
import urllib.parse
from collections.abc import Mapping
from datetime import UTC, datetime
from importlib.resources import files
from pathlib import Path
from typing import Any, Final

from agentgov.receipts.signing import Signer

from fiduciary import signed
from fiduciary.meter import disputes, explain, packet, presets, statement
from fiduciary.meter.records import (
    COLUMNS,
    FILES,
    JSON_FILES,
    InputError,
    load,
    optional_columns,
    read_contract,
    read_invoice_total,
    read_mapping,
)
from fiduciary.meter.tables import ColumnMap, match_headers, parse_amount, price_formats

HOST: Final = "127.0.0.1"
HEADER: Final = "X-Fidmeter-UI"
MAX_JSON: Final = 1024 * 1024
MAX_UPLOAD: Final = 50 * 1024 * 1024
MAX_LINES: Final = 500
"""Disputed lines the page shows; the packet and ``disputes.csv`` hold all of them."""
CSP: Final = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
STATIC: Final = {
    "": ("index.html", "text/html; charset=utf-8"),
    "ui.js": ("ui.js", "text/javascript; charset=utf-8"),
    "ui.css": ("ui.css", "text/css; charset=utf-8"),
}
ALLOWED: Final = frozenset(FILES) | frozenset(JSON_FILES)
"""The only file names the page may write into the folder."""
TABLES: Final = frozenset(COLUMNS)


class UIError(Exception):
    """A request the server refuses, with its HTTP status."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class Session:
    """One analyst's folder, key and last statement, all inside one temporary folder."""

    def __init__(self, key: Signer | None) -> None:
        self._scratch = tempfile.TemporaryDirectory(prefix="fiduciary-meter-ui-")
        self.root = Path(self._scratch.name)
        self.folder = self.root / "inputs"
        self.folder.mkdir()
        self.own_key = key is None
        self.key = key or signed.generate_key()
        self.signer = signed.key_spec(self.key)
        self.statement: dict[str, Any] | None = None

    def close(self) -> None:
        self._scratch.cleanup()

    # -- what the page sees ----------------------------------------------------------

    def _read_json(self, name: str) -> Any:
        path = self.folder / name
        if not path.is_file():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            return None

    def mapping(self) -> ColumnMap:
        try:
            return (
                read_mapping(self.folder / "mapping.json")
                if (self.folder / "mapping.json").is_file()
                else ColumnMap()
            )
        except InputError:
            return ColumnMap()

    def _object(self, name: str) -> dict[str, Any] | None:
        found = self._read_json(name)
        return found if isinstance(found, dict) else None

    def _contract(self) -> tuple[dict[str, Any] | None, str | None]:
        """The contract the form edits, only when it reads; otherwise why it does not."""
        path = self.folder / "contract.json"
        if not path.is_file():
            return None, None
        try:
            read_contract(path)
        except InputError as exc:
            return None, str(exc)
        return self._object("contract.json"), None

    def state(self) -> dict[str, Any]:
        contract, contract_problem = self._contract()
        mapping = self.mapping()
        tables: dict[str, Any] = {}
        for table, columns in COLUMNS.items():
            optional = optional_columns(table, mapping)
            found = match_headers(self.folder, table, columns, optional, mapping)
            tables[table] = {
                "file": found.file,
                "header": list(found.header),
                "problem": found.problem,
                "missing": list(found.missing),
                "line_ids": mapping.line_ids if table == "invoice" else None,
                "columns": [
                    {
                        "name": name,
                        "optional": name in optional,
                        "source": found.sources.get(name),
                        "candidates": list(mapping.candidates(table, name)),
                    }
                    for name in columns
                ],
            }
        try:
            inputs = load(self.folder)
            check = {"ok": True, "lines": explain.report_lines(inputs), "problems": []}
        except InputError as exc:
            check = {
                "ok": False,
                "lines": explain.header_lines(self.folder),
                "problems": explain.problem_lines(exc),
            }
        return {
            "files": [
                {"name": p.name, "size": p.stat().st_size}
                for p in sorted(self.folder.iterdir())
                if p.name in ALLOWED
            ],
            "tables": tables,
            "mapping": self._object("mapping.json"),
            "contract": contract,
            "contract_problem": contract_problem,
            "invoice_total": self._object("invoice_total.json"),
            "check": check,
            "signer": self.signer,
            "own_key": self.own_key,
            "presets": list(presets.PRESETS),
            "result": self.result() if self.statement else None,
        }

    def result(self) -> dict[str, Any]:
        assert self.statement is not None
        found = disputes.summary(self.statement)
        return {
            "digest": found["statement"]["digest"],
            "signer": found["statement"]["signer"],
            "issued_at": found["statement"]["issued_at"],
            "contract": found["contract"],
            "totals": found["totals"],
            "groups": found["groups"],
            "flags": found["flags"],
            "not_checked": found["not_checked"],
            "invoice_total": found["invoice_total"],
            "skipped_zero_amount": found["skipped_zero_amount"],
            "lines": found["lines"][:MAX_LINES],
            "lines_shown": min(len(found["lines"]), MAX_LINES),
        }

    # -- what the page changes -------------------------------------------------------

    def put_file(self, name: str, data: bytes) -> None:
        if name not in ALLOWED:
            raise UIError(400, f"{name!r} is not an input file name the meter reads")
        stem, _, suffix = name.rpartition(".")
        if stem in TABLES:
            other = f"{stem}.{'json' if suffix == 'csv' else 'csv'}"
            (self.folder / other).unlink(missing_ok=True)
        (self.folder / name).write_bytes(data)
        self.statement = None

    def remove(self, name: str) -> None:
        if name not in ALLOWED:
            raise UIError(400, f"{name!r} is not an input file name the meter reads")
        (self.folder / name).unlink(missing_ok=True)
        self.statement = None

    def preset(self, payload: Mapping[str, Any]) -> None:
        name = str(payload.get("name", ""))
        month = str(payload.get("month") or presets.previous_month())
        currency = str(payload.get("currency") or "USD").strip().upper()
        try:
            price = parse_amount(
                str(payload.get("price") or "1.50"), "price", "price", price_formats(currency)
            )
        except InputError as exc:
            raise UIError(400, str(exc)) from exc
        with tempfile.TemporaryDirectory(dir=self.root) as trial:
            try:
                written = presets.write(
                    name, Path(trial), month=month, price_cents=price, currency=currency
                )
            except (ValueError, FileExistsError) as exc:
                raise UIError(400, str(exc)) from exc
            # Only a preset that wrote cleanly replaces what the folder held.
            for path in written:
                path.replace(self.folder / path.name)
        self.statement = None

    def _replace_json(self, name: str, document: Any, check: Any) -> None:
        if not isinstance(document, dict):
            raise UIError(400, f"{name} must be a JSON object")
        path = self.folder / name
        before = path.read_bytes() if path.is_file() else None
        path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        try:
            check(path)
        except InputError as exc:
            if before is None:
                path.unlink()
            else:
                path.write_bytes(before)
            raise UIError(400, str(exc)) from exc
        self.statement = None

    def set_mapping(self, document: Any) -> None:
        self._replace_json("mapping.json", document, read_mapping)

    def set_contract(self, document: Any) -> None:
        self._replace_json("contract.json", document, read_contract)

    def set_total(self, payload: Mapping[str, Any]) -> None:
        if payload.get("clear"):
            self.remove("invoice_total.json")
            return
        document = {
            "total": str(payload.get("total", "")).strip(),
            "currency": str(payload.get("currency", "")).strip(),
        }
        if payload.get("source"):
            document["source"] = str(payload["source"])
        self._replace_json("invoice_total.json", document, self._check_total)

    def _check_total(self, path: Path) -> None:
        contract_path = self.folder / "contract.json"
        if not contract_path.is_file():
            raise InputError("invoice_total.json: add or write a contract first")
        read_invoice_total(path, read_contract(contract_path), self.mapping().formats)

    def run(self) -> dict[str, Any]:
        try:
            inputs = load(self.folder)
        except InputError as exc:
            raise UIError(400, "\n".join(explain.problem_lines(exc))) from exc
        self.statement = statement.build(inputs, self.key, datetime.now(UTC))
        statement.write(self.root / "statement.json", self.statement)
        return self.result()

    def checked_statement(self) -> dict[str, Any]:
        if self.statement is None:
            raise UIError(409, "run the meter first")
        found = statement.check(self.statement, self.folder, self.signer)
        if not found.passed:
            raise UIError(409, "the files changed since the run; run the meter again")
        return self.statement

    def packet_zip(self) -> bytes:
        document = self.checked_statement()
        inputs = load(self.folder, _recorded(document))
        return packet.to_zip(packet.contents(document, inputs))


def _unexpected(exc: BaseException) -> str:
    """What the page says when something fails that the meter does not expect."""
    detail = str(exc).splitlines()[0][:300] if str(exc) else ""
    return (
        f"The meter could not finish this ({type(exc).__name__}{': ' + detail if detail else ''}). "
        "Your files are unchanged; check them in step 2 and try again."
    )


def _recorded(document: Mapping[str, Any]) -> int | None:
    total = document.get("invoice_total")
    if isinstance(total, dict) and total.get("source") == "run option":
        cents = total.get("stated_cents")
        return cents if isinstance(cents, int) else None
    return None


class MeterUI(http.server.ThreadingHTTPServer):
    """The meter's page on loopback, with one session."""

    daemon_threads = True
    request_queue_size = 16

    def __init__(
        self,
        port: int = 0,
        key: Signer | None = None,
        max_upload: int = MAX_UPLOAD,
    ) -> None:
        self.session = Session(key)
        self.max_upload = max_upload
        self.token = secrets.token_urlsafe(24)
        try:
            super().__init__((HOST, port), _Handler)
        except OSError:
            self.session.close()
            raise
        bound = self.server_address[1]
        self.hosts = frozenset({f"127.0.0.1:{bound}", f"localhost:{bound}"})
        self.origins = frozenset(f"http://{h}" for h in self.hosts)
        self.url = f"http://127.0.0.1:{bound}/{self.token}/"

    def server_close(self) -> None:
        try:
            super().server_close()
        finally:
            self.session.close()


class _Handler(http.server.BaseHTTPRequestHandler):
    server: MeterUI
    protocol_version = "HTTP/1.1"
    server_version = "fiduciary-meter-ui"
    sys_version = ""

    def log_message(self, fmt: str, *args: object) -> None:
        return

    # -- responses -------------------------------------------------------------------

    def _send(self, status: int, body: bytes, ctype: str, *, download: str | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", CSP)
        if download:
            self.send_header("Content-Disposition", f'attachment; filename="{download}"')
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, body: Any) -> None:
        data = (json.dumps(body, sort_keys=True) + "\n").encode("utf-8")
        self._send(status, data, "application/json; charset=utf-8")

    def _error(self, status: int, message: str) -> None:
        self.close_connection = True
        self._json(status, {"error": message})

    # -- the boundary ----------------------------------------------------------------

    def _guard(self, writes: bool) -> str | None:
        """Why this request is refused, or ``None``."""
        if self.headers.get("Host", "") not in self.server.hosts:
            return "this page answers only on its own loopback address"
        site = self.headers.get("Sec-Fetch-Site")
        navigating = not writes and self.headers.get("Sec-Fetch-Mode") == "navigate"
        api = "/api/" in urllib.parse.urlsplit(self.path).path
        if site is not None and site not in ("same-origin", "none") and (api or not navigating):
            # Opening the page from a link is a navigation, and harmless; what another
            # site's page may not do is call the API or embed the page's files.
            return "cross-site requests are refused"
        if writes:
            origin = self.headers.get("Origin")
            if origin is not None and origin not in self.server.origins:
                return "cross-origin writes are refused"
            if self.headers.get(HEADER) != "1":
                return f"a write carries the {HEADER} header"
        return None

    def _route(self) -> tuple[str, dict[str, list[str]]] | None:
        """The path after the token, and the query; ``None`` when the token is wrong."""
        parts = urllib.parse.urlsplit(self.path)
        segments = parts.path.split("/", 2)
        if len(segments) < 3 or not hmac.compare_digest(segments[1], self.server.token):
            return None
        return segments[2], urllib.parse.parse_qs(parts.query)

    def _body(self, limit: int) -> bytes:
        if self.headers.get("Transfer-Encoding"):
            raise UIError(411, "send a Content-Length, not a chunked body")
        raw = self.headers.get("Content-Length")
        if raw is None:
            raise UIError(411, "a write carries a Content-Length")
        try:
            length = int(raw)
        except ValueError as exc:
            raise UIError(400, "Content-Length is a number") from exc
        if length < 0 or length > limit:
            raise UIError(413, f"a body here is at most {limit:,} bytes")
        return self.rfile.read(length)

    def _payload(self) -> Mapping[str, Any]:
        ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            raise UIError(415, "send application/json")
        body = self._body(MAX_JSON)
        try:
            payload = json.loads(body.decode("utf-8")) if body else {}
        except (UnicodeDecodeError, ValueError) as exc:
            raise UIError(400, f"the body is not JSON: {exc}") from exc
        if not isinstance(payload, dict):
            raise UIError(400, "the body is a JSON object")
        return payload

    # -- routes ----------------------------------------------------------------------

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_OPTIONS(self) -> None:
        self._error(405, "no cross-origin access is granted")

    def do_PUT(self) -> None:
        self._error(405, "not allowed")

    def do_DELETE(self) -> None:
        self._error(405, "not allowed")

    def do_GET(self) -> None:
        refused = self._guard(writes=False)
        if refused:
            self._error(403, refused)
            return
        route = self._route()
        if route is None:
            self._error(404, "not found")
            return
        path, _query = route
        session = self.server.session
        try:
            if path in STATIC:
                name, ctype = STATIC[path]
                body = (files("fiduciary.meter.ui") / name).read_bytes()
                self._send(200, body, ctype)
            elif path == "api/state":
                self._json(200, session.state())
            elif path == "api/packet.zip":
                self._send(
                    200, session.packet_zip(), "application/zip", download="dispute-packet.zip"
                )
            elif path == "api/statement.json":
                document = session.checked_statement()
                self._send(
                    200,
                    signed.canonical(document) + b"\n",
                    "application/json",
                    download="statement.json",
                )
            else:
                self._error(404, "not found")
        except UIError as exc:
            self._error(exc.status, str(exc))
        except Exception as exc:  # anything else: a plain message, never a traceback
            self._error(500, _unexpected(exc))

    def do_POST(self) -> None:
        refused = self._guard(writes=True)
        if refused:
            self._error(403, refused)
            return
        route = self._route()
        if route is None:
            self._error(404, "not found")
            return
        path, query = route
        session = self.server.session
        try:
            if path == "api/file":
                name = (query.get("name") or [""])[0]
                if name not in ALLOWED:
                    raise UIError(400, f"{name!r} is not an input file name the meter reads")
                session.put_file(name, self._body(self.server.max_upload))
            elif path == "api/remove":
                session.remove(str(self._payload().get("name", "")))
            elif path == "api/preset":
                session.preset(self._payload())
            elif path == "api/mapping":
                session.set_mapping(self._payload().get("mapping"))
            elif path == "api/contract":
                session.set_contract(self._payload().get("contract"))
            elif path == "api/total":
                session.set_total(self._payload())
            elif path == "api/run":
                self._payload()
                session.run()
            else:
                raise UIError(404, "not found")
            self._json(200, session.state())
        except UIError as exc:
            self._error(exc.status, str(exc))
        except Exception as exc:  # anything else: a plain message, never a traceback
            self._error(500, _unexpected(exc))


def serve(
    port: int = 0,
    key: Signer | None = None,
    max_upload: int = MAX_UPLOAD,
    opened: Any = None,
) -> None:
    """Run the page until interrupted, then delete everything it held.

    Ctrl+C, ``kill`` (SIGTERM) and a closed terminal (SIGHUP) all stop it the same way, so its
    temporary folder is deleted whichever way it ends.
    """
    server = MeterUI(port, key, max_upload)

    def stop(_signum: int, _frame: object) -> None:
        raise KeyboardInterrupt

    for name in ("SIGTERM", "SIGHUP"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), stop)
    print(f"fiduciary meter ui is running on loopback only. Open: {server.url}", flush=True)
    print(
        "Nothing leaves this machine. Press Ctrl+C to stop; its files are deleted then.", flush=True
    )
    if opened is not None:
        opened(server.url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        print("Stopped. The temporary folder and everything in it are gone.")


__all__ = ["MeterUI", "Session", "serve"]
