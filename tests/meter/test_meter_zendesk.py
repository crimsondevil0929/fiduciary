"""The Zendesk preset and synthetic Zendesk-shaped exports, end to end (0.4.0)."""

from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import pytest

from fiduciary import signed
from fiduciary.meter import cli, disputes, presets, statement, synth
from fiduciary.meter.records import InputError, load
from fiduciary.meter.rules import reconcile

ISSUED = datetime(2026, 11, 19, 12, tzinfo=UTC)


def zendesk_folder(tmp_path: Path, seed: int = 2026, name: str = "zendesk") -> Path:
    folder = tmp_path / name
    folder.mkdir()
    files, _ = synth.generate_zendesk(seed)
    for file, text in files.items():
        (folder / file).write_text(text, encoding="utf-8")
    return folder


def set_total(folder: Path, total: str) -> None:
    document = json.loads((folder / "invoice_total.json").read_text(encoding="utf-8"))
    document["total"] = total
    (folder / "invoice_total.json").write_text(json.dumps(document), encoding="utf-8")


# -- the preset ----------------------------------------------------------------------------


def test_the_preset_writes_a_folder_that_reads_zendesk_exports(tmp_path: Path) -> None:
    folder = tmp_path / "account"
    paths = presets.write("zendesk", folder, month="2026-10", price_cents=150, currency="USD")
    assert [p.name for p in paths] == ["mapping.json", "contract.json", "ZENDESK.md"]
    contract = json.loads((folder / "contract.json").read_text(encoding="utf-8"))
    assert contract["period"] == {"start": "2026-10-01T00:00:00Z", "end": "2026-11-01T00:00:00Z"}
    assert contract["vendor"] == "zendesk" and contract["billable"] == ["verified_resolution"]
    files, expected = synth.generate_zendesk()
    for name in ("invoice.csv", "conversations.csv", "events.csv", "invoice_total.json"):
        (folder / name).write_text(files[name], encoding="utf-8")
    got = {r.line.id: r.verdict for r in reconcile(load(folder))}
    assert got == expected
    with pytest.raises(FileExistsError, match="nothing was written"):
        presets.write("zendesk", folder, month="2026-10", price_cents=150, currency="USD")


def test_the_preset_refuses_a_bad_month_and_rolls_the_year() -> None:
    with pytest.raises(ValueError, match="YYYY-MM"):
        presets.write("zendesk", Path("unused"), month="October", price_cents=1, currency="USD")
    december = presets.zendesk_contract("2026-12", 150)
    assert december["period"]["end"] == "2027-01-01T00:00:00Z"
    assert presets.previous_month(datetime(2027, 1, 15, tzinfo=UTC)) == "2026-12"


def test_the_preset_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    folder = tmp_path / "account"
    args = ["preset", "zendesk", "--out", str(folder), "--month", "2026-10", "--price", "1.25"]
    assert cli.main(args) == 0
    out = capsys.readouterr().out
    assert "USD 1.25, a placeholder" in out and "ZENDESK.md" in out
    contract = json.loads((folder / "contract.json").read_text(encoding="utf-8"))
    assert contract["price_cents"] == {"verified_resolution": 125}
    assert cli.main(args) == 2  # nothing is overwritten


# -- the synthetic exports -----------------------------------------------------------------


def test_every_planted_case_gets_its_verdict(tmp_path: Path) -> None:
    for seed in (2026, 7, 11):
        folder = zendesk_folder(tmp_path, seed, f"seed-{seed}")
        _, expected = synth.generate_zendesk(seed)
        results = reconcile(load(folder))
        assert {r.line.id: r.verdict for r in results} == expected
        rules = Counter(f.rule for r in results for f in r.findings)
        for rule in (
            "reopened",
            "repeat-contact",
            "excluded-type",
            "duplicate",
            "type-mismatch",
            "no-outcome",
            "outside-period",
            "unmatched",
        ):
            assert rules[rule], (seed, rule)


def test_charged_contained_rows_and_deleted_tickets(tmp_path: Path) -> None:
    results = {r.line.id: r for r in reconcile(load(zendesk_folder(tmp_path)))}
    charged = [r for r in results.values() if r.line.outcome == "contained_resolution"]
    assert len(charged) == 3
    assert all(
        r.verdict == "not_billable" and any(f.rule == "excluded-type" for f in r.findings)
        for r in charged
    )
    assert results["SYN-D000"].verdict == results["SYN-D001"].verdict == "unmatched"
    seconds = [r for lid, r in results.items() if lid.endswith("#2")]
    assert len(seconds) == 3 and all(r.verdict == "not_billable" for r in seconds)


def test_rows_that_bill_nothing_are_left_out_and_counted(tmp_path: Path) -> None:
    folder = zendesk_folder(tmp_path)
    inputs = load(folder)
    rows = (folder / "invoice.csv").read_text(encoding="utf-8").splitlines()[1:]
    zero = sum(1 for row in rows if row.endswith(",0.00"))
    assert inputs.skipped_zero_amount == zero > 0
    assert len(inputs.lines) == len(rows) - zero
    document = statement.build(inputs, signed.generate_key(), ISSUED)
    assert document["coverage"]["skipped"] == {"invoice_zero_amount": zero}


# -- the invoice total ---------------------------------------------------------------------


def test_the_export_reconciles_to_the_invoice_to_the_cent(tmp_path: Path) -> None:
    folder = zendesk_folder(tmp_path)
    document = statement.build(load(folder), signed.generate_key(), ISSUED)
    total = document["invoice_total"]
    assert total["matches"] and total["difference_cents"] == 0
    assert total["stated_cents"] == total["export_cents"] == document["totals"]["billed_cents"]
    assert total["source"] == "invoice_total.json"
    assert statement.check(document, folder).passed


def test_a_mismatched_invoice_total_is_caught_and_signed(tmp_path: Path) -> None:
    folder = zendesk_folder(tmp_path)
    exact = load(folder).invoice_total
    assert exact is not None
    set_total(folder, f"{(exact.cents + 1350) // 100}.{(exact.cents + 1350) % 100:02d}")
    document = statement.build(load(folder), signed.generate_key(), ISSUED)
    total = document["invoice_total"]
    assert not total["matches"] and total["difference_cents"] == 1350
    assert statement.check(document, folder).passed
    page = disputes.to_markdown(disputes.summary(document))
    assert "the invoice bills USD 13.50 more than its own lines" in page
    # changing the stated total after signing is caught by its digest and by the rebuild
    set_total(folder, "1.00")
    problems = statement.check(document, folder).problems
    assert any("invoice_total.json" in p for p in problems)
    assert any("invoice_total section differs" in p for p in problems)


def test_a_total_given_on_the_command_line_is_recorded_and_replays(tmp_path: Path) -> None:
    folder = zendesk_folder(tmp_path)
    (folder / "invoice_total.json").unlink()
    inputs = load(folder, "170.00")
    document = statement.build(inputs, signed.generate_key(), ISSUED)
    total = document["invoice_total"]
    assert total["source"] == "run option" and total["stated_cents"] == 17000
    assert statement.check(document, folder).passed
    edited = {**document, "invoice_total": {**total, "stated_cents": 16250}}
    assert not statement.check(edited, folder).passed


def test_bad_totals_are_refused(tmp_path: Path) -> None:
    folder = zendesk_folder(tmp_path)
    with pytest.raises(InputError, match="give it once"):
        load(folder, "1.00")
    document = json.loads((folder / "invoice_total.json").read_text(encoding="utf-8"))
    for change, message in (
        ({"currency": "EUR"}, "is not the contract's USD"),
        ({"total": 162.5}, "floats are not allowed"),
        ({"total": 16250}, "total must be text"),
        ({"total": "1,234.50"}, "separator"),
        ({"extra": 1}, "unknown field extra"),
    ):
        (folder / "invoice_total.json").write_text(json.dumps({**document, **change}))
        with pytest.raises(InputError, match=message):
            load(folder)


# -- the check command on Zendesk exports --------------------------------------------------


def test_check_reports_which_zendesk_headers_matched(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = zendesk_folder(tmp_path)
    assert cli.main(["check", str(folder)]) == 0
    out = capsys.readouterr().out
    assert "conversation_id  from your column 'Ticket ID'" in out
    assert "line_id          made from conversation_id; a second charge gets #2" in out
    assert "billed nothing and were left out (invoice.skip_zero_amount)" in out
    assert "the export adds up to the same" in out
    assert "human_requested  not in the file (looked for 'Human requested'" in out

    text = (folder / "invoice.csv").read_text(encoding="utf-8")
    (folder / "invoice.csv").write_text(text.replace(",Cost\n", ",Charge\n", 1), encoding="utf-8")
    assert cli.main(["check", str(folder)]) == 1
    captured = capsys.readouterr()
    assert "invoice: invoice.csv, missing amount_cents" in captured.out
    assert "amount_cents     MISSING (looked for 'Cost', 'cost', 'Amount')" in captured.out
    assert "conversations: conversations.csv, every column it needs is there" in captured.out
    assert "none of the columns 'Cost', 'cost', 'Amount'" in captured.err


def test_the_zendesk_demo_runs_and_verifies(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["demo", "--zendesk", "--out", str(tmp_path / "demo")]) == 0
    out = capsys.readouterr().out
    assert "Zendesk AI agents" in out and "the export matches" in out
    assert (tmp_path / "demo" / "disputes.md").is_file()


def test_the_preset_refuses_a_currency_it_cannot_write() -> None:
    for currency in ("usd", "US", "USDX", "€UR"):
        with pytest.raises(ValueError, match="three capital letters"):
            presets.write(
                "zendesk", Path("unused"), month="2026-10", price_cents=1, currency=currency
            )
