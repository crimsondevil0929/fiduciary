"""Real exports (0.2.0): JSON or CSV, the buyer's own columns, local dates and decimal amounts,
and a clear message for each way a file can be wrong."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest

from fiduciary import signed
from fiduciary.meter import cli, statement
from fiduciary.meter.records import InputError, load
from fiduciary.meter.rules import money, reconcile
from fiduciary.meter.tables import (
    MINOR_UNITS,
    Formats,
    minor_units,
    parse_amount,
    parse_instant,
    parse_zone,
)
from tests.meter.conftest import Folder, conversation, line

ISSUED = datetime(2026, 11, 3, tzinfo=UTC)


def mapping(path: Path, **sections: object) -> None:
    (path / "mapping.json").write_text(json.dumps(sections), encoding="utf-8")


def problems(path: Path) -> tuple[str, ...]:
    with pytest.raises(InputError) as caught:
        load(path)
    return caught.value.problems


# -- a vendor-style JSON invoice and a helpdesk CSV in local time --------------------------


def test_a_json_invoice_with_decimal_amounts_and_local_dates_is_read(folder: Folder) -> None:
    path = folder([conversation("C1")], [line("L1", "C1")])
    (path / "invoice.csv").unlink()
    (path / "invoice.json").write_text(
        json.dumps(
            {
                "data": [
                    {
                        "Invoice Line": "L1",
                        "Ticket": "C1",
                        "Outcome": "Resolved",
                        "Billed": "05.10.2026 13:00",
                        "Amount": 0.99,
                        "Extra": {"ignored": True},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    mapping(
        path,
        columns={
            "invoice": {
                "line_id": "Invoice Line",
                "conversation_id": "Ticket",
                "outcome": "Outcome",
                "billed_at": "Billed",
                "amount_cents": "Amount",
            }
        },
        values={"outcome": {"Resolved": "resolution"}},
        dates={"format": "%d.%m.%Y %H:%M", "timezone": "Europe/Berlin"},
        amounts={"unit": "decimal"},
    )
    (path / "conversations.csv").write_text(
        "conversation_id,customer_id,opened_at,outcome,outcome_at,confirmed,human_requested\n"
        "C1,U1,05.10.2026 12:00,resolution,05.10.2026 12:05,yes,no\n",
        encoding="utf-8",
    )
    inputs = load(path)
    (only,) = inputs.lines
    assert only.amount_cents == 99
    assert only.billed_at == datetime(2026, 10, 5, 11, 0, tzinfo=UTC)  # CEST is UTC+2
    assert inputs.files == {"conversations": "conversations.csv", "invoice": "invoice.json"}
    assert inputs.digests["invoice.json"] == signed.file_digest(path / "invoice.json")
    assert inputs.digests["invoice.csv"] is None
    assert [r.verdict for r in reconcile(inputs)] == ["confirmed"]
    # the statement records the JSON file, and checks out against the folder
    key = signed.generate_key()
    document = statement.build(inputs, key, ISSUED)
    assert statement.check(document, path, signed.key_spec(key)).passed
    (path / "invoice.json").write_text(
        (path / "invoice.json").read_text(encoding="utf-8").replace("0.99", "1.99"),
        encoding="utf-8",
    )
    assert not statement.check(document, path, None).passed


def test_a_table_given_twice_is_refused(folder: Folder) -> None:
    path = folder([conversation("C1")], [line("L1", "C1")])
    (path / "invoice.json").write_text("[]", encoding="utf-8")
    assert "holds both invoice.csv and invoice.json" in str(problems(path))


# -- dates ----------------------------------------------------------------------------------


def test_local_times_the_clocks_skipped_or_repeated_are_refused() -> None:
    berlin = Formats(zone=parse_zone("Europe/Berlin", "test"), zone_name="Europe/Berlin")
    with pytest.raises(InputError, match="clocks skipped that hour"):
        parse_instant("2026-03-29T02:30:00", "x", "at", berlin)
    with pytest.raises(InputError, match="happened twice"):
        parse_instant("2026-10-25T02:30:00", "x", "at", berlin)
    assert parse_instant("2026-10-25T03:30:00", "x", "at", berlin) == datetime(
        2026, 10, 25, 2, 30, tzinfo=UTC
    )
    fixed = Formats(zone=parse_zone("-05:00", "test"), zone_name="-05:00")
    assert parse_instant("2026-10-05T10:00:00", "x", "at", fixed).hour == 15


def test_a_date_in_the_wrong_format_or_year_is_named() -> None:
    with pytest.raises(InputError, match=r"is not an ISO 8601 time.*dates.format"):
        parse_instant("10/05/2026", "invoice.csv line 2", "billed_at")
    with pytest.raises(InputError, match="does not match the date format '%d/%m/%Y'"):
        parse_instant("2026-10-05", "x", "at", Formats(date_format="%d/%m/%Y", zone=UTC))
    with pytest.raises(InputError, match="in the year 1970"):
        parse_instant("1970-01-01T00:00:00Z", "x", "at")
    with pytest.raises(InputError, match=r"has no time zone.*dates.timezone"):
        parse_instant("2026-10-05T10:00:00", "x", "at")
    with pytest.raises(InputError, match="at is empty"):
        parse_instant("  ", "x", "at")


def test_an_outcome_before_its_conversation_opened_is_refused(folder: Folder) -> None:
    path = folder(
        [conversation("C1", opened="2026-10-05T10:00:00Z", outcome_at="2026-10-05T09:00:00Z")],
        [line("L1", "C1")],
    )
    assert "comes before opened_at" in problems(path)[0]


# -- amounts --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("$12.50", "currency sign"),
        ("USD 12", "currency sign"),
        ("-5", "negative"),
        ("(5)", "negative"),
        ("1,250", "separator"),
        ("12.50", 'Set amounts.unit to "decimal"'),
        ("12x", "not a whole number of cents"),
        ("", "is empty"),
    ],
)
def test_an_amount_in_cents_says_what_is_wrong(text: str, message: str) -> None:
    with pytest.raises(InputError, match=message.replace("(", r"\(").replace(".", r"\.")):
        parse_amount(text, "invoice.csv line 2", "amount")


def test_decimal_amounts_become_exact_cents() -> None:
    decimal = Formats(amount_unit="decimal")
    assert parse_amount("12.5", "x", "amount", decimal) == 1250
    assert parse_amount("0.99", "x", "amount", decimal) == 99
    assert parse_amount("1200", "x", "amount", decimal) == 120000
    with pytest.raises(InputError, match="more than 2 decimal places"):
        parse_amount("0.995", "x", "amount", decimal)
    yen = Formats(amount_unit="decimal", decimals=0, minor=0)
    assert parse_amount("990", "x", "amount", yen) == 990
    with pytest.raises(InputError, match=r"has decimal places, and amounts.decimals is 0"):
        parse_amount("990.5", "x", "amount", yen)
    with pytest.raises(InputError, match="not a decimal amount"):
        parse_amount("9.9.0", "x", "amount", decimal)


def test_decimal_places_shown_are_not_the_currencys_smallest_unit() -> None:
    """An export that writes 1.500 for USD 1.50 is read as 150 cents, not 1,500 (0.5.1)."""
    shown = Formats(amount_unit="decimal", decimals=3)
    assert parse_amount("1.500", "x", "amount", shown) == 150
    assert parse_amount("1.5", "x", "amount", shown) == 150
    with pytest.raises(InputError, match="smaller than the currency's smallest unit"):
        parse_amount("1.505", "x", "amount", shown)
    dinar = Formats(amount_unit="decimal", decimals=3, minor=minor_units("KWD"))
    assert parse_amount("0.450", "x", "amount", dinar) == 450
    yen = Formats(amount_unit="decimal", decimals=2, minor=minor_units("JPY"))
    assert parse_amount("990.00", "x", "amount", yen) == 990
    with pytest.raises(InputError, match="smaller than the currency's smallest unit"):
        parse_amount("990.50", "x", "amount", yen)
    assert minor_units("USD") == 2
    assert minor_units("EUR") == 2


def test_the_page_and_the_meter_agree_on_each_currencys_smallest_unit() -> None:
    ui = Path(__file__).resolve().parent.parent.parent / "src/fiduciary/meter/ui/ui.js"
    script = ui.read_text(encoding="utf-8")
    block = re.search(r"var MINOR = \{(.*?)\};", script, re.S)
    assert block is not None
    found = {code: int(n) for code, n in re.findall(r"([A-Z]{3}): (\d)", block.group(1))}
    assert found == dict(MINOR_UNITS)


# -- the files' structure ------------------------------------------------------------------


def test_a_missing_column_suggests_the_close_one(folder: Folder) -> None:
    path = folder([conversation("C1")], [line("L1", "C1")])
    text = (path / "invoice.csv").read_text(encoding="utf-8")
    (path / "invoice.csv").write_text(text.replace("billed_at", "billed_on"), encoding="utf-8")
    (message,) = problems(path)
    assert "no column 'billed_at'" in message and "Did you mean 'billed_on'?" in message
    assert "columns.invoice in mapping.json" in message


def test_header_and_row_shape_problems_are_named(folder: Folder) -> None:
    path = folder([conversation("C1")], [line("L1", "C1")])
    invoice = path / "invoice.csv"
    invoice.write_text("line_id,line_id\nL1,L2\n", encoding="utf-8")
    assert "has line_id more than once" in problems(path)[0]
    invoice.write_text("line_id;conversation_id;outcome;billed_at;amount_cents\n", encoding="utf-8")
    assert "set csv.invoice.delimiter" in problems(path)[0]
    invoice.write_text(
        "line_id,conversation_id,outcome,billed_at,amount_cents\n"
        "L1,C1,resolution,2026-10-05T11:00:00Z,12,50\n",
        encoding="utf-8",
    )
    assert "has 6 fields where the header has 5" in problems(path)[0]
    invoice.write_bytes(
        b"line_id,conversation_id,outcome,billed_at,amount_cents\nL1,C\xe9,resolution,x,1\n"
    )
    assert "is not UTF-8" in problems(path)[0]


def test_a_semicolon_export_reads_with_its_delimiter(folder: Folder) -> None:
    path = folder([conversation("C1")], [line("L1", "C1")])
    (path / "invoice.csv").write_text(
        "line_id;conversation_id;outcome;billed_at;amount_cents\n"
        "L1;C1;resolution;2026-10-05T11:00:00Z;99\n",
        encoding="utf-8",
    )
    mapping(path, csv={"invoice": {"delimiter": ";"}})
    assert [line.amount_cents for line in load(path).lines] == [99]
    mapping(path, csv={"invoice": {"delimiter": "x"}})
    assert "csv.invoice.delimiter" in problems(path)[0]


def test_every_bad_row_is_listed_at_once(folder: Folder) -> None:
    rows = [line(f"L{i}", "C1", cents="1,00") for i in range(30)]
    path = folder([conversation("C1")], rows)
    with pytest.raises(InputError) as caught:
        load(path)
    assert len(caught.value.problems) == 30
    assert "... and 5 more" in str(caught.value)


def test_json_shape_problems_are_named(folder: Folder) -> None:
    path = folder([conversation("C1")], [line("L1", "C1")])
    (path / "invoice.csv").unlink()
    invoice = path / "invoice.json"
    invoice.write_text('{"a": [], "b": []}', encoding="utf-8")
    assert "an array of records" in problems(path)[0]
    invoice.write_text('[{"line_id": "L1", "line_id": "L2"}]', encoding="utf-8")
    assert "has line_id more than once" in problems(path)[0]
    good = line("L1", "C1")
    invoice.write_text(json.dumps([good, {**good, "line_id": ["L2"]}, 7]), encoding="utf-8")
    found = problems(path)
    assert "record 2: field 'line_id' holds a list" in found[0]
    assert "record 3: is not an object" in found[1]
    invoice.write_text(json.dumps([good, {k: v for k, v in good.items() if k != "outcome"}]))
    assert "record 2: has no field 'outcome'" in problems(path)[0]


# -- mapping.json ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sections", "message"),
    [
        ({"dates": {"format": "%H:%M"}}, "has no day"),
        ({"dates": {"timezone": "Mars/Olympus"}}, "is not UTC, an offset"),
        ({"amounts": {"unit": "dollars"}}, 'must be "cents" or "decimal"'),
        ({"amounts": {"decimals": 3}}, "only applies when unit is"),
        ({"csv": {"delimiter": "x"}}, "comma, semicolon, tab or bar"),
        (
            {"columns": {"invoice": {"billed_at": "When", "amount_cents": "When"}}},
            "reads 'When' as both",
        ),
        ({"columns": {"invoices": {}}}, "unknown field invoices"),
        ({"rows": 1}, "unknown field rows"),
    ],
)
def test_a_bad_mapping_is_refused(
    folder: Folder, sections: dict[str, object], message: str
) -> None:
    path = folder([conversation("C1")], [line("L1", "C1")])
    mapping(path, **sections)
    assert message in problems(path)[0]


# -- fiduciary meter check ------------------------------------------------------------------------


def test_check_reports_how_each_file_was_read(
    folder: Folder, capsys: pytest.CaptureFixture[str]
) -> None:
    path = folder([conversation("C1")], [line("L1", "C1", cents="12.50")])
    mapping(path, amounts={"unit": "decimal"})
    assert cli.main(["check", str(path)]) == 0
    out = capsys.readouterr().out
    assert "invoice: invoice.csv, 1 row" in out and "Billed in all: USD 12.50." in out
    assert "decimal amounts with up to 2 places" in out
    assert "human_requested  from the column of that name" in out

    mapping(path)
    assert cli.main(["check", str(path)]) == 1
    err = capsys.readouterr().err
    assert "1 problem in the inputs" in err and 'Set amounts.unit to "decimal"' in err
    assert cli.main(["run", str(path), "--key", str(path / "nokey"), "--out", "x"]) == 2


def test_an_export_showing_three_places_is_not_read_as_an_overcharge(folder: Folder) -> None:
    """USD written 0.990 must still be 99 cents against a 99-cent price (0.5.1)."""
    path = folder([conversation("C1")], [line("L1", "C1", cents="0.990")])
    (path / "mapping.json").write_text(
        json.dumps({"amounts": {"unit": "decimal", "decimals": 3}}), encoding="utf-8"
    )
    (path / "invoice_total.json").write_text(
        json.dumps({"total": "0.990", "currency": "USD"}), encoding="utf-8"
    )
    inputs = load(path)
    assert [one.amount_cents for one in inputs.lines] == [99]
    assert inputs.invoice_total is not None and inputs.invoice_total.cents == 99
    [result] = reconcile(inputs)
    assert (result.verdict, result.overcharge_cents) == ("confirmed", 0)


def test_a_yen_contract_counts_and_writes_whole_yen(folder: Folder) -> None:
    path = folder(
        [conversation("C1")],
        [line("L1", "C1", cents="1500")],
        currency="JPY",
        price_cents={"resolution": 1200, "procedure_handoff": 1200, "qualification": 1200},
    )
    (path / "invoice_total.json").write_text(
        json.dumps({"total": "1500", "currency": "JPY"}), encoding="utf-8"
    )
    inputs = load(path)
    assert inputs.invoice_total is not None and inputs.invoice_total.cents == 1500
    [result] = reconcile(inputs)
    assert result.overcharge_cents == 300
    [price] = [one for one in result.findings if one.rule == "price"]
    assert price.detail == "Billed JPY 1,500, but the contract price for resolution is JPY 1,200."
    assert money(-123456, "KWD") == "KWD -123.456"
    assert money(123456, "USD") == "USD 1,234.56"
