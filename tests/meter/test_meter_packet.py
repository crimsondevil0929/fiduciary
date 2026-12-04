"""The dispute packet: deterministic, faithful to the statement, and free of customer text
(0.4.0)."""

from __future__ import annotations

import csv
import hashlib
import io
import re
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import pytest

from fiduciary import signed
from fiduciary.meter import cli, cosign, packet, statement, synth
from fiduciary.meter.records import load
from tests.meter.conftest import Folder, conversation, line
from tests.meter.test_meter_prose import BANNED, EM, EN

ISSUED = "2026-11-19T12:00:00Z"
SENTINELS = ("SENTINEL-SUBJECT-7731", "Jane Sentinel", "SENTINEL-BODY-4410")


def zendesk_inputs(tmp_path: Path) -> Path:
    folder = tmp_path / "inputs"
    folder.mkdir()
    files, _ = synth.generate_zendesk()
    for name, text in files.items():
        (folder / name).write_text(text, encoding="utf-8")
    # what a real ticket export also carries: subjects, bodies and names the meter never reads
    rows = (folder / "conversations.csv").read_text(encoding="utf-8").splitlines()
    rows[0] += ",Subject,Description,Requester name"
    rows[1:] = [f"{row},{SENTINELS[0]},{SENTINELS[2]},{SENTINELS[1]}" for row in rows[1:]]
    (folder / "conversations.csv").write_text("\n".join(rows) + "\n", encoding="utf-8")
    return folder


def built(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Inputs, a signed statement and an auditor's countersignature, made with the CLI."""
    inputs = zendesk_inputs(tmp_path)
    keys = tmp_path / "keys"
    keys.mkdir()
    for name in ("buyer", "auditor"):
        signed.new_key(keys / f"{name}.key")
    out = tmp_path / "out"
    run = ["run", str(inputs), "--key", str(keys / "buyer.key"), "--out", str(out)]
    assert cli.main([*run, "--issued-at", ISSUED]) == 0
    sign = ["countersign", str(out / "statement.json"), "--key", str(keys / "auditor.key")]
    assert cli.main([*sign, "--role", "auditor", "--signed-at", "2026-11-19T13:00:00Z"]) == 0
    return inputs, out / "statement.json", keys / "auditor.key"


def make_packet(statement_path: Path, inputs: Path, out: Path, *extra: str) -> int:
    return cli.main(
        ["packet", str(statement_path), "--inputs", str(inputs), "--out", str(out), *extra]
    )


def unpacked(path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as archive:
        return {
            info.filename.removeprefix(f"{packet.FOLDER}/"): archive.read(info)
            for info in archive.infolist()
        }


def test_the_packet_is_the_same_bytes_every_time(tmp_path: Path) -> None:
    inputs, path, _ = built(tmp_path)
    assert make_packet(path, inputs, tmp_path / "one.zip") == 0
    assert make_packet(path, inputs, tmp_path / "two.zip") == 0
    assert (tmp_path / "one.zip").read_bytes() == (tmp_path / "two.zip").read_bytes()
    with zipfile.ZipFile(tmp_path / "one.zip") as archive:
        infos = archive.infolist()
    names = [info.filename for info in infos]
    assert names == sorted(names) and all(n.startswith("dispute-packet/") for n in names)
    assert {info.date_time for info in infos} == {packet.STAMP}
    assert {info.compress_type for info in infos} == {zipfile.ZIP_STORED}
    assert set(unpacked(tmp_path / "one.zip")) == {
        "SHA256SUMS",
        "cover.html",
        "cover.md",
        "disputes.csv",
        "statement.cosign.json",
        "statement.json",
        "terms.md",
        "verify.txt",
        "zendesk-tickets.txt",
    }


def test_the_packet_agrees_with_the_statement(tmp_path: Path) -> None:
    inputs, path, _ = built(tmp_path)
    assert make_packet(path, inputs, tmp_path / "p.zip") == 0
    files = unpacked(tmp_path / "p.zip")
    document = statement.read(path)
    assert files["statement.json"] == path.read_bytes()
    rows = list(csv.DictReader(io.StringIO(files["disputes.csv"].decode())))
    disputed = sum(int(r["disputed"].replace(".", "")) for r in rows)
    assert disputed == document["totals"]["disputed_cents"]
    assert len(rows) == len({r["line_id"] for r in rows})
    cover = files["cover.md"].decode()
    assert "USD 162.50" in cover and f"Disputed | {len(rows)} |" in cover
    assert "the line-level export adds up to the same" in cover
    tickets = files["zendesk-tickets.txt"].decode()
    assert all(r["conversation_id"] in tickets for r in rows)
    for line_text in files["SHA256SUMS"].decode().splitlines():
        digest, name = line_text.split("  ")
        assert hashlib.sha256(files[name]).hexdigest() == digest


def test_an_unpacked_copy_verifies_against_the_inputs(tmp_path: Path) -> None:
    inputs, path, auditor = built(tmp_path)
    assert make_packet(path, inputs, tmp_path / "p.zip") == 0
    copy = tmp_path / "copy"
    copy.mkdir()
    for name, data in unpacked(tmp_path / "p.zip").items():
        (copy / name).write_bytes(data)
    key = signed.key_spec(signed.read_key(auditor))
    args = ["verify", str(copy / "statement.json"), "--inputs", str(inputs)]
    assert cli.main([*args, "--cosigner", f"auditor={key}"]) == 0
    verify_text = (copy / "verify.txt").read_text(encoding="utf-8")
    assert "fiduciary meter verify statement.json --inputs" in verify_text
    assert hashlib.sha256((copy / "statement.json").read_bytes()).hexdigest() in verify_text


def test_no_customer_text_or_names_reach_the_packet(tmp_path: Path) -> None:
    inputs, path, _ = built(tmp_path)
    assert make_packet(path, inputs, tmp_path / "p.zip") == 0
    raw = (tmp_path / "p.zip").read_bytes()
    for sentinel in SENTINELS:
        assert sentinel.encode() not in raw
    for name, data in unpacked(tmp_path / "p.zip").items():
        assert b"SYN-R-" not in data, f"{name} holds a customer id"


def test_the_packet_reads_plainly(tmp_path: Path) -> None:
    inputs, path, _ = built(tmp_path)
    assert make_packet(path, inputs, tmp_path / "p.zip") == 0
    files = unpacked(tmp_path / "p.zip")
    for name in ("cover.md", "cover.html", "terms.md", "verify.txt", "zendesk-tickets.txt"):
        text = files[name].decode()
        assert EM not in text and EN not in text, name
        assert not re.search(r"\w\(s\)", text), name
        assert not [w for w in BANNED if w in text.lower()], name
        assert "your export" not in text.lower(), name
    for name in ("cover.md", "cover.html"):
        assert "not legal advice" in files[name].decode()
    html = files["cover.html"].decode()
    assert html.startswith("<!doctype html>") and "http" not in html


def test_no_packet_when_the_statement_does_not_check_out(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    inputs, path, _ = built(tmp_path)
    assert make_packet(path, inputs, tmp_path / "p.zip") == 0
    assert make_packet(path, inputs, tmp_path / "p.zip") == 2  # never overwritten
    capsys.readouterr()
    (inputs / "events.csv").write_text(
        (inputs / "events.csv").read_text(encoding="utf-8").splitlines()[0] + "\n",
        encoding="utf-8",
    )
    assert make_packet(path, inputs, tmp_path / "q.zip") == 1
    assert "Not verified, so no packet" in capsys.readouterr().err
    assert not (tmp_path / "q.zip").exists()


def test_a_bad_countersignature_stops_the_packet(tmp_path: Path) -> None:
    inputs, path, _ = built(tmp_path)
    sidecar = cosign.read(cosign.sidecar_path(path))
    sidecar["countersignatures"][0]["role"] = "buyer"
    cosign.write(cosign.sidecar_path(path), sidecar)
    assert make_packet(path, inputs, tmp_path / "p.zip") == 1
    assert not (tmp_path / "p.zip").exists()


def test_a_plain_contract_gets_no_zendesk_list(folder: Folder, tmp_path: Path) -> None:
    inputs = folder([conversation("C1")], [line("L1", "C1"), line("L2", "C9")], events=[])
    document = statement.build(
        load(inputs), signed.generate_key(), datetime(2026, 11, 3, tzinfo=UTC)
    )
    files = packet.contents(document, load(inputs))
    assert "zendesk-tickets.txt" not in files and "statement.cosign.json" not in files
    cover = files["cover.md"].decode()
    assert "We ask the vendor to review the 1 line in disputes.csv" in cover
    assert "Not in the buyer's export" in files["disputes.csv"].decode()


def test_a_total_from_the_command_line_rebuilds_in_the_packet(tmp_path: Path) -> None:
    inputs = zendesk_inputs(tmp_path)
    (inputs / "invoice_total.json").unlink()
    key = tmp_path / "k.key"
    signed.new_key(key)
    out = tmp_path / "out"
    args = ["run", str(inputs), "--key", str(key), "--out", str(out), "--billed-total", "170.00"]
    assert cli.main(args) == 0
    assert make_packet(out / "statement.json", inputs, tmp_path / "p.zip") == 0
    cover = unpacked(tmp_path / "p.zip")["cover.md"].decode()
    assert "The invoice states USD 170.00, but the line-level export adds up to" in cover
