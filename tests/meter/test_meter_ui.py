"""``fiduciary meter ui``: the loopback boundary, the workflow end to end, and cleanup (0.5.0)."""

from __future__ import annotations

import http.client
import io
import json
import os
import re
import signal
import subprocess
import sys
import threading
import urllib.error
import urllib.request
import zipfile
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from fiduciary import signed
from fiduciary.meter import cli, explain, statement, synth
from fiduciary.meter.records import load
from fiduciary.meter.ui import server as ui

ROOT = Path(__file__).resolve().parent.parent.parent
UI_DIR = ROOT / "src" / "fiduciary" / "meter" / "ui"
CONTROL = ROOT / "src" / "fiduciary" / "control.py"
TABLE_FILES = ("invoice.csv", "conversations.csv", "events.csv")


@pytest.fixture
def page() -> Iterator[ui.MeterUI]:
    server = ui.MeterUI(max_upload=256 * 1024)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


def port(server: ui.MeterUI) -> int:
    return int(server.server_address[1])


def raw(
    server: ui.MeterUI,
    method: str,
    path: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """A request with exactly the headers given (http.client, so Host can be anything)."""
    connection = http.client.HTTPConnection("127.0.0.1", port(server), timeout=10)
    sent = {"Host": f"127.0.0.1:{port(server)}", **(headers or {})}
    connection.request(method, path, body=body, headers=sent)
    response = connection.getresponse()
    data = response.read()
    connection.close()
    return response.status, {k.lower(): v for k, v in response.getheaders()}, data


def call(server: ui.MeterUI, path: str, payload: Any = None, data: bytes | None = None) -> Any:
    """The page's own requests, through urllib."""
    url = server.url + path
    if payload is None and data is None:
        request = urllib.request.Request(url)
    elif data is not None:
        request = urllib.request.Request(
            url,
            data=data,
            method="POST",
            headers={"X-Fidmeter-UI": "1", "Content-Type": "application/octet-stream"},
        )
    else:
        request = urllib.request.Request(
            url,
            data=json.dumps(payload).encode(),
            method="POST",
            headers={"X-Fidmeter-UI": "1", "Content-Type": "application/json"},
        )
    with urllib.request.urlopen(request, timeout=30) as response:
        body = response.read()
        download = response.headers.get("Content-Disposition")
        kind = response.headers.get("Content-Type", "")
    return json.loads(body) if kind.startswith("application/json") and not download else body


def zendesk(tmp_path: Path) -> Path:
    folder = tmp_path / "inputs"
    folder.mkdir()
    files, _ = synth.generate_zendesk()
    for name, text in files.items():
        (folder / name).write_text(text, encoding="utf-8")
    return folder


def upload_folder(server: ui.MeterUI, folder: Path) -> Any:
    state = None
    for path in sorted(folder.iterdir()):
        state = call(server, f"api/file?name={path.name}", data=path.read_bytes())
    return state


# -- the boundary ----------------------------------------------------------------------


def test_the_page_is_served_with_its_guards(page: ui.MeterUI) -> None:
    assert page.server_address[0] == "127.0.0.1"
    path = "/" + page.url.split("/", 3)[3]
    status, headers, body = raw(page, "GET", path)
    assert status == 200 and b"<title>Outcome Meter</title>" in body
    assert headers["content-security-policy"].startswith("default-src 'self'")
    assert headers["x-frame-options"] == "DENY" and headers["cache-control"] == "no-store"
    assert raw(page, "GET", path + "ui.js")[0] == 200
    assert raw(page, "GET", path + "ui.css")[0] == 200


def test_a_wrong_host_is_refused(page: ui.MeterUI) -> None:
    path = "/" + page.url.split("/", 3)[3] + "api/state"
    for host in ("evil.example", f"evil.example:{port(page)}", "127.0.0.1:1"):
        status, _, body = raw(page, "GET", path, headers={"Host": host})
        assert status == 403 and b"own loopback address" in body
    assert raw(page, "GET", path, headers={"Host": f"localhost:{port(page)}"})[0] == 200


def test_a_wrong_token_finds_nothing(page: ui.MeterUI) -> None:
    for path in ("/", "/api/state", "/not-the-token/api/state", f"/{page.token}x/api/state"):
        assert raw(page, "GET", path)[0] == 404
    other = ui.MeterUI()
    try:
        assert other.token != page.token and len(page.token) >= 32
    finally:
        other.server_close()


def test_cross_site_requests_are_refused(page: ui.MeterUI) -> None:
    base = "/" + page.url.split("/", 3)[3]
    status, _, _ = raw(page, "GET", base + "api/state", headers={"Sec-Fetch-Site": "cross-site"})
    assert status == 403
    navigate = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate"}
    assert raw(page, "GET", base + "api/packet.zip", headers=navigate)[0] == 403
    assert raw(page, "GET", base, headers=navigate)[0] == 200  # opening the page from a link
    body = b"{}"
    json_headers = {"Content-Type": "application/json", "X-Fidmeter-UI": "1"}
    evil = {**json_headers, "Origin": "http://evil.example"}
    status, _, text = raw(page, "POST", base + "api/run", body, evil)
    assert status == 403 and b"cross-origin writes" in text
    status, _, text = raw(
        page, "POST", base + "api/run", body, {"Content-Type": "application/json"}
    )
    assert status == 403 and b"X-Fidmeter-UI" in text
    same = {**json_headers, "Origin": f"http://127.0.0.1:{port(page)}"}
    status, _, text = raw(page, "POST", base + "api/run", body, same)
    assert status == 400  # let through the boundary; the folder is simply empty
    assert raw(page, "OPTIONS", base + "api/run")[0] == 405


def declared_only(
    server: ui.MeterUI, path: str, length: int, headers: dict[str, str]
) -> tuple[int, bytes]:
    """A POST that declares a body of ``length`` bytes and sends none of it.

    The server refuses an oversize body from its Content-Length alone and closes without
    reading it. Sending the body as well races that close: on macOS a socket closed with
    unread data resets, and the client's send fails before it can read the reply."""
    connection = http.client.HTTPConnection("127.0.0.1", port(server), timeout=10)
    connection.putrequest("POST", path, skip_host=True, skip_accept_encoding=True)
    for name, value in {
        "Host": f"127.0.0.1:{port(server)}",
        **headers,
        "Content-Length": str(length),
    }.items():
        connection.putheader(name, value)
    connection.endheaders()
    response = connection.getresponse()
    data = response.read()
    connection.close()
    return response.status, data


def test_an_oversize_upload_gets_413(page: ui.MeterUI) -> None:
    """The 413 comes from the declared length, before a byte of the body is read."""
    base = "/" + page.url.split("/", 3)[3]
    headers = {"X-Fidmeter-UI": "1", "Content-Type": "application/octet-stream"}
    status, text = declared_only(page, base + "api/file?name=invoice.csv", 256 * 1024 + 1, headers)
    assert status == 413 and b"at most" in text
    assert not (page.session.folder / "invoice.csv").exists()
    status, _, _ = raw(page, "POST", base + "api/file?name=../escape.csv", b"a", headers)
    assert status == 400
    status, _, _ = raw(page, "POST", base + "api/file?name=notes.txt", b"a", headers)
    assert status == 400


def test_the_scratch_folder_is_gone_after_shutdown() -> None:
    server = ui.MeterUI()
    root = server.session.root
    (server.session.folder / "invoice.csv").write_text("x", encoding="utf-8")
    assert root.is_dir()
    server.server_close()
    assert not root.exists()


# -- the workflow ----------------------------------------------------------------------


def test_the_workflow_matches_the_command_line(
    page: ui.MeterUI, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = zendesk(tmp_path)
    state = upload_folder(page, folder)
    assert sorted(f["name"] for f in state["files"]) == sorted(p.name for p in folder.iterdir())
    assert state["check"]["ok"] and state["check"]["problems"] == []
    assert cli.main(["check", str(folder)]) == 0
    assert state["check"]["lines"] == capsys.readouterr().out.rstrip("\n").split("\n")
    assert state["check"]["lines"] == explain.report_lines(load(folder))

    state = call(page, "api/run", {})
    result = state["result"]
    reference = statement.build(load(folder), signed.generate_key(), datetime.now(UTC))
    assert result["totals"]["disputed_cents"] == reference["totals"]["disputed_cents"]
    assert result["totals"]["billed_cents"] == reference["totals"]["billed_cents"] == 16250
    assert result["invoice_total"]["matches"] is True
    assert result["signer"] == page.session.signer

    body = call(page, "api/statement.json")
    statement_path = tmp_path / "statement.json"
    statement_path.write_bytes(body)
    assert statement.check(statement.read(statement_path), folder, page.session.signer).passed
    zipped = call(page, "api/packet.zip")
    assert (
        cli.main(
            [
                "packet",
                str(statement_path),
                "--inputs",
                str(folder),
                "--out",
                str(tmp_path / "cli.zip"),
            ]
        )
        == 0
    )
    assert zipped == (tmp_path / "cli.zip").read_bytes()
    names = zipfile.ZipFile(io.BytesIO(zipped)).namelist()
    assert "dispute-packet/zendesk-tickets.txt" in names


def test_a_check_that_fails_shows_the_header_match(page: ui.MeterUI, tmp_path: Path) -> None:
    folder = zendesk(tmp_path)
    text = (folder / "invoice.csv").read_text(encoding="utf-8")
    (folder / "invoice.csv").write_text(text.replace(",Cost\n", ",Charge\n", 1), encoding="utf-8")
    state = upload_folder(page, folder)
    assert not state["check"]["ok"]
    assert state["check"]["lines"] == explain.header_lines(folder)
    assert any("none of the columns 'Cost'" in p for p in state["check"]["problems"])
    invoice = state["tables"]["invoice"]
    assert invoice["missing"] == ["amount_cents"] and "Charge" in invoice["header"]
    with pytest.raises(urllib.error.HTTPError) as caught:
        call(page, "api/run", {})
    assert caught.value.code == 400

    mapping = state["mapping"]
    mapping["columns"]["invoice"]["amount_cents"] = "Charge"
    state = call(page, "api/mapping", {"mapping": mapping})
    assert state["check"]["ok"]


def test_preset_contract_and_total_forms(page: ui.MeterUI, tmp_path: Path) -> None:
    state = call(
        page,
        "api/preset",
        {"name": "zendesk", "month": "2026-10", "price": "1.50", "currency": "USD"},
    )
    assert (
        state["contract"]["vendor"] == "zendesk"
        and state["mapping"]["invoice"]["line_ids"] == "per_conversation"
    )
    with pytest.raises(urllib.error.HTTPError) as caught:
        call(page, "api/preset", {"name": "acme"})
    assert caught.value.code == 400

    bad = {**state["contract"], "billable": ["unknown_type"]}
    with pytest.raises(urllib.error.HTTPError) as caught:
        call(page, "api/contract", {"contract": bad})
    assert caught.value.code == 400 and b"billable must list types" in caught.value.read()
    assert call(page, "api/state")["contract"] == state["contract"]  # unchanged

    good = {**state["contract"], "reopen_window_hours": 48}
    assert call(page, "api/contract", {"contract": good})["contract"]["reopen_window_hours"] == 48

    with pytest.raises(urllib.error.HTTPError) as caught:
        call(page, "api/mapping", {"mapping": {"columns": {"invoice": {"amount_cents": []}}}})
    assert caught.value.code == 400

    state = call(page, "api/total", {"total": "162.50", "currency": "USD", "source": "October"})
    assert state["invoice_total"] == {"total": "162.50", "currency": "USD", "source": "October"}
    with pytest.raises(urllib.error.HTTPError) as caught:
        call(page, "api/total", {"total": "1,62.50", "currency": "USD"})
    assert caught.value.code == 400
    assert call(page, "api/total", {"clear": True})["invoice_total"] is None


def test_the_packet_needs_a_fresh_run(page: ui.MeterUI, tmp_path: Path) -> None:
    folder = zendesk(tmp_path)
    upload_folder(page, folder)
    with pytest.raises(urllib.error.HTTPError) as caught:
        call(page, "api/packet.zip")
    assert caught.value.code == 409
    call(page, "api/run", {})
    assert call(page, "api/packet.zip")[:2] == b"PK"
    # a file changed behind the page's back: the statement no longer matches it
    (page.session.folder / "events.csv").write_text("Event ID,Ticket ID,Requester ID,Type,Time\n")
    with pytest.raises(urllib.error.HTTPError) as caught:
        call(page, "api/packet.zip")
    assert caught.value.code == 409 and b"run the meter again" in caught.value.read()


def test_replacing_a_table_drops_its_other_form(page: ui.MeterUI, tmp_path: Path) -> None:
    call(page, "api/file?name=invoice.csv", data=b"line_id\n")
    state = call(page, "api/file?name=invoice.json", data=b"[]")
    names = {f["name"] for f in state["files"]}
    assert "invoice.json" in names and "invoice.csv" not in names
    state = call(page, "api/remove", {"name": "invoice.json"})
    assert state["files"] == []


# -- the page itself -----------------------------------------------------------------


def test_the_page_loads_nothing_from_elsewhere_and_fits_a_phone() -> None:
    html = (UI_DIR / "index.html").read_text(encoding="utf-8")
    script = (UI_DIR / "ui.js").read_text(encoding="utf-8")
    css = (UI_DIR / "ui.css").read_text(encoding="utf-8")
    assert '<meta name="viewport" content="width=device-width, initial-scale=1">' in html
    assert not re.search(r"https?://", html + script + css)
    assert "innerHTML" not in script and "<script>" not in html and " style=" not in html
    assert "@media (max-width: 640px)" in css and "overflow-x: auto" in css
    widths = [int(w) for w in re.findall(r"(?<![-\w])width:\s*(\d+)px", css)]
    assert all(w <= 390 for w in widths), widths


def test_the_headers_match_fiduciarys_console() -> None:
    """The meter's page sends every header fiduciary's console sends, beside it in the package."""
    source = CONTROL.read_text(encoding="utf-8")
    send = source[source.index("    def _send(") : source.index("    def _json(")]
    theirs = set(re.findall(r'send_header\("([^"]+)"', send))
    ours_source = (UI_DIR / "server.py").read_text(encoding="utf-8")
    ours = set(re.findall(r'send_header\("([^"]+)"', ours_source))
    assert theirs <= ours, theirs - ours
    for rule in (
        "own loopback address",
        "cross-site requests are refused",
        "cross-origin writes are refused",
    ):
        assert rule.split()[-1] in source and rule.split()[-1] in ours_source


@pytest.mark.parametrize("stop", [signal.SIGINT, signal.SIGTERM])
def test_the_command_deletes_its_folder_however_it_is_stopped(tmp_path: Path, stop: int) -> None:
    env = {**os.environ, "TMPDIR": str(tmp_path), "PYTHONUNBUFFERED": "1"}
    process = subprocess.Popen(
        [sys.executable, "-m", "fiduciary.meter.cli", "ui"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=env,
        text=True,
    )
    assert process.stdout is not None
    first = process.stdout.readline()
    assert "running on loopback only. Open: http://127.0.0.1:" in first
    url = first.rsplit(" ", 1)[1].strip()
    assert [p.name.startswith("fiduciary-meter-ui-") for p in tmp_path.iterdir()] == [True]
    with urllib.request.urlopen(url + "api/state", timeout=10) as response:
        assert response.status == 200
    process.send_signal(stop)
    process.wait(timeout=10)
    assert list(tmp_path.iterdir()) == []


def test_the_ui_command_refuses_a_silly_upload_limit() -> None:
    with pytest.raises(SystemExit):
        cli.main(["ui", "--max-upload-mb", "0"])


# -- polish: error surfacing (0.5.0) -------------------------------------------------------


def test_an_unreadable_contract_is_explained_not_handed_to_the_page(page: ui.MeterUI) -> None:
    for data in (b"[]", b"{not json", b'{"name": "<b>x</b>"}', b"\xff\xfe"):
        state = call(page, "api/file?name=contract.json", data=data)
        assert state["contract"] is None
        assert state["contract_problem"].startswith("contract.json:")
        assert not state["check"]["ok"]
    state = call(page, "api/preset", {"name": "zendesk", "month": "2026-10", "currency": "usd"})
    assert state["contract"]["currency"] == "USD" and state["contract_problem"] is None


def test_a_preset_with_a_bad_currency_or_price_changes_nothing(page: ui.MeterUI) -> None:
    before = call(page, "api/preset", {"name": "zendesk", "month": "2026-10"})["contract"]
    for payload, message in (
        ({"currency": "usdollars"}, b"is not three capital letters"),
        ({"price": "abc"}, b"is not a decimal amount"),
        ({"price": "USD 1.50"}, b"currency sign or code"),
    ):
        with pytest.raises(urllib.error.HTTPError) as caught:
            call(page, "api/preset", {"name": "zendesk", "month": "2026-10", **payload})
        assert caught.value.code == 400 and message in caught.value.read()
    assert call(page, "api/state")["contract"] == before


def test_an_unexpected_failure_is_a_plain_message(
    page: ui.MeterUI, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken() -> None:
        raise RuntimeError("disk full\nwith a second line")

    monkeypatch.setattr(page.session, "run", broken)
    with pytest.raises(urllib.error.HTTPError) as caught:
        call(page, "api/run", {})
    body = json.loads(caught.value.read())
    assert caught.value.code == 500
    assert body["error"].startswith("The meter could not finish this (RuntimeError: disk full).")
    assert "Traceback" not in body["error"] and "second line" not in body["error"]
    assert call(page, "api/state")["files"] == []  # the server still answers


def test_errors_are_json_the_browser_will_not_run(page: ui.MeterUI) -> None:
    base = "/" + page.url.split("/", 3)[3]
    headers = {"X-Fidmeter-UI": "1", "Content-Type": "application/octet-stream"}
    status, sent, body = raw(page, "POST", base + "api/file?name=<script>.csv", b"a", headers)
    assert status == 400
    assert sent["content-type"].startswith("application/json")
    assert sent["x-content-type-options"] == "nosniff"
    assert json.loads(body)["error"].startswith("'<script>.csv' is not an input file name")


def test_the_page_fetches_downloads_before_saving_them() -> None:
    script = (UI_DIR / "ui.js").read_text(encoding="utf-8")
    assert 'download("api/packet.zip", "dispute-packet.zip")' in script
    assert "contract_problem" in script
