"""Damage a real export suffers, applied to a Zendesk-shaped closed month (0.5.2).

Each case starts from the synthetic Zendesk folder, damages it the way a spreadsheet, a copy
and paste or a second download does, and requires one of two things: the statement comes out
as it did before the damage, or the meter refuses with a message that names the problem. A
damaged export must never quietly change what is disputed.
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Callable
from pathlib import Path

import pytest

from fiduciary.meter import synth
from fiduciary.meter.records import InputError, load
from fiduciary.meter.rules import reconcile
from fiduciary.meter.statement import totals

Damage = Callable[[Path], None]


def _folder(tmp_path: Path) -> Path:
    folder = tmp_path / "zendesk"
    folder.mkdir()
    files, _ = synth.generate_zendesk(2026)
    for file, text in files.items():
        (folder / file).write_text(text, encoding="utf-8")
    return folder


def _summary(folder: Path) -> tuple[int, int, int, dict[str, int]]:
    found = totals(reconcile(load(folder)))
    verdicts = {name: row["lines"] for name, row in found["by_verdict"].items()}
    return found["lines"], found["disputed_cents"], found["overcharge_cents"], verdicts


def _rows(path: Path) -> list[list[str]]:
    return list(csv.reader(io.StringIO(path.read_text(encoding="utf-8"))))


def _write_rows(path: Path, rows: list[list[str]]) -> None:
    out = io.StringIO()
    csv.writer(out, lineterminator="\n").writerows(rows)
    path.write_text(out.getvalue(), encoding="utf-8")


def _edit_ids(path: Path, change: Callable[[str], str]) -> None:
    rows = _rows(path)
    column = rows[0].index("Ticket ID")
    for row in rows[1:]:
        row[column] = change(row[column])
    _write_rows(path, rows)


def _shown_with_three_places(folder: Path) -> None:
    mapping = json.loads((folder / "mapping.json").read_text(encoding="utf-8"))
    mapping["amounts"]["decimals"] = 3
    (folder / "mapping.json").write_text(json.dumps(mapping), encoding="utf-8")
    rows = _rows(folder / "invoice.csv")
    column = rows[0].index("Cost")
    for row in rows[1:]:
        row[column] += "0"
    _write_rows(folder / "invoice.csv", rows)


def _bytes(name: str, change: Callable[[bytes], bytes]) -> Damage:
    def damage(folder: Path) -> None:
        path = folder / name
        path.write_bytes(change(path.read_bytes()))

    return damage


UNCHANGED: dict[str, Damage] = {
    "cost shown with three places": _shown_with_three_places,
    "a byte order mark": _bytes("invoice.csv", lambda data: b"\xef\xbb\xbf" + data),
    "Windows line endings": _bytes("invoice.csv", lambda data: data.replace(b"\n", b"\r\n")),
    "spaces around ids": lambda folder: _edit_ids(folder / "invoice.csv", lambda i: f" {i} "),
    "empty rows at the end": _bytes("invoice.csv", lambda data: data + b",,,,,\n\n"),
}


@pytest.mark.parametrize("name", sorted(UNCHANGED))
def test_damage_that_must_not_change_the_statement(tmp_path: Path, name: str) -> None:
    folder = _folder(tmp_path)
    before = _summary(folder)
    UNCHANGED[name](folder)
    assert _summary(folder) == before


def _dot_zero(folder: Path) -> None:
    for file in ("invoice.csv", "conversations.csv", "events.csv"):
        _edit_ids(folder / file, lambda i: i.removeprefix("SYN-"))
    _edit_ids(folder / "invoice.csv", lambda i: f"{i}.0")


def test_ids_a_spreadsheet_rewrote_are_unmatched_but_each_points_at_its_ticket(
    tmp_path: Path,
) -> None:
    folder = _folder(tmp_path)
    _dot_zero(folder)
    results = reconcile(load(folder))
    rewritten = [result for result in results if result.line.conversation.endswith(".0")]
    pointed = [
        result
        for result in rewritten
        if result.verdict == "unmatched" and result.findings[0].evidence
    ]
    assert rewritten and all(result.verdict in ("unmatched", "not_billable") for result in results)
    for result in pointed:
        assert result.findings[0].evidence == (result.line.conversation.removesuffix(".0"),)
    assert len(pointed) >= len(rewritten) * 9 // 10


def _duplicate_last_row(folder: Path) -> None:
    rows = _rows(folder / "invoice.csv")
    _write_rows(folder / "invoice.csv", [*rows, rows[1]])


def test_a_row_downloaded_twice_is_a_duplicate_and_breaks_the_invoice_total(
    tmp_path: Path,
) -> None:
    folder = _folder(tmp_path)
    lines, disputed, _, verdicts = _summary(folder)
    _duplicate_last_row(folder)
    inputs = load(folder)
    after = totals(reconcile(inputs))
    assert after["lines"] == lines + 1
    assert after["by_verdict"]["not_billable"]["lines"] == verdicts["not_billable"] + 1
    assert after["disputed_cents"] > disputed
    assert inputs.invoice_total is not None
    assert inputs.invoice_total.cents != sum(line.amount_cents for line in inputs.lines)


def _paste_header(folder: Path) -> None:
    rows = _rows(folder / "invoice.csv")
    _write_rows(folder / "invoice.csv", [*rows[:20], rows[0], *rows[20:]])


def _cut_off(folder: Path) -> None:
    path = folder / "invoice.csv"
    path.write_bytes(path.read_bytes()[:-25])


def _conversation_twice(folder: Path) -> None:
    rows = _rows(folder / "conversations.csv")
    _write_rows(folder / "conversations.csv", [*rows, rows[1]])


def _event_twice(folder: Path) -> None:
    rows = _rows(folder / "events.csv")
    _write_rows(folder / "events.csv", [*rows, rows[1]])


def _total_in_euros(folder: Path) -> None:
    path = folder / "invoice_total.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    document["currency"] = "EUR"
    path.write_text(json.dumps(document), encoding="utf-8")


def _not_utf8(folder: Path) -> None:
    path = folder / "conversations.csv"
    path.write_bytes(path.read_bytes() + "SYN-99999,Caf\xe9\n".encode("latin-1"))


def _names_not_ids(folder: Path) -> None:
    path = folder / "conversations.csv"
    path.write_text(path.read_text(encoding="utf-8").replace("Requester ID", "Requester", 1))


REFUSED: dict[str, tuple[Damage, str]] = {
    "requester names but no requester ids": (_names_not_ids, r"none of the columns 'Requester ID'"),
    "two exports pasted": (_paste_header, r"repeats the header row, as two exports"),
    "a file cut off mid-row": (_cut_off, r"fields where the header has"),
    "a ticket exported twice": (_conversation_twice, r"appears twice"),
    "an event exported twice": (_event_twice, r"appears twice"),
    "a total in another currency": (_total_in_euros, r"is not the contract's USD"),
    "a file that is not UTF-8": (_not_utf8, r"UTF-8"),
}


@pytest.mark.parametrize("name", sorted(REFUSED))
def test_damage_that_must_be_refused_by_name(tmp_path: Path, name: str) -> None:
    folder = _folder(tmp_path)
    damage, message = REFUSED[name]
    damage(folder)
    with pytest.raises(InputError, match=message):
        load(folder)
