"""Each reconciliation rule on the fewest rows that show it, and the decoys it must ignore."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from fiduciary import signed
from fiduciary.meter import cli, explain, synth
from fiduciary.meter.records import Contract, InputError, load, read_contract
from fiduciary.meter.rules import Result, reconcile, sampled
from tests.meter.conftest import Folder, conversation, event, line


def judged(path: Path) -> dict[str, Result]:
    return {result.line.id: result for result in reconcile(load(path))}


def rules_of(result: Result) -> set[str]:
    return {finding.rule for finding in result.findings}


def test_a_confirmed_outcome_with_nothing_after_it_is_confirmed(folder: Folder) -> None:
    result = judged(folder([conversation("C1")], [line("L1", "C1")]))["L1"]
    assert result.verdict == "confirmed"
    assert result.findings == ()
    assert result.supported_cents == 99


def test_an_unconfirmed_resolution_is_assumed_or_not_billable_by_contract(folder: Folder) -> None:
    rows = [conversation("C1", confirmed="no")]
    assumed = judged(folder(rows, [line("L1", "C1")]))["L1"]
    assert assumed.verdict == "assumed"
    assert assumed.supported_cents == 99
    strict = judged(folder(rows, [line("L1", "C1")], assumed_billable=False))["L1"]
    assert strict.verdict == "not_billable"
    assert strict.supported_cents == 0


def test_only_resolutions_can_be_assumed(folder: Folder) -> None:
    rows = [conversation("C1", outcome="procedure_handoff", confirmed="no")]
    result = judged(folder(rows, [line("L1", "C1", outcome="procedure_handoff")]))["L1"]
    assert result.verdict == "confirmed"


@pytest.mark.parametrize(
    ("hours_after", "counts"),
    [
        ("2026-10-06T10:05:00Z", True),
        ("2026-10-12T10:05:00Z", True),
        ("2026-10-12T10:06:00Z", False),
    ],
)
def test_a_reopen_counts_only_inside_the_window(
    folder: Folder, hours_after: str, counts: bool
) -> None:
    events = [event("E1", "C1", "U-C1", "reopened", hours_after)]
    result = judged(folder([conversation("C1")], [line("L1", "C1")], events))["L1"]
    assert ("reopened" in rules_of(result)) is counts
    assert result.verdict == ("contradicted" if counts else "confirmed")


def test_events_before_the_outcome_never_count(folder: Folder) -> None:
    events = [
        event("E1", "C1", "U-C1", "refund", "2026-10-05T10:04:00Z"),
        event("E2", "C1", "U-C1", "reopened", "2026-10-05T10:05:00Z"),
    ]
    result = judged(folder([conversation("C1")], [line("L1", "C1")], events))["L1"]
    assert result.verdict == "confirmed"


def test_a_customer_who_comes_back_contradicts_the_outcome(folder: Folder) -> None:
    rows = [
        conversation("C1", customer="U1"),
        conversation(
            "C2", customer="U1", opened="2026-10-07T09:00:00Z", outcome_at="2026-10-07T09:05:00Z"
        ),
        conversation(
            "C3", customer="U1", opened="2026-10-20T09:00:00Z", outcome_at="2026-10-20T09:05:00Z"
        ),
    ]
    invoice = [line("L1", "C1"), line("L2", "C2", billed="2026-10-07T10:00:00Z")]
    results = judged(folder(rows, invoice))
    assert results["L1"].verdict == "contradicted"
    assert "repeat-contact" in rules_of(results["L1"])
    assert results["L1"].findings[0].evidence == ("C2",)
    assert results["L2"].verdict == "confirmed", "a return 13 days later is outside 72 hours"


def test_a_new_contact_on_another_channel_counts_as_coming_back(folder: Folder) -> None:
    events = [event("E1", "", "U-C1", "new_contact", "2026-10-06T08:00:00Z")]
    result = judged(folder([conversation("C1")], [line("L1", "C1")], events))["L1"]
    assert result.verdict == "contradicted"
    assert "repeat-contact" in rules_of(result)


@pytest.mark.parametrize("kind", ["refund", "escalation", "chargeback"])
def test_refunds_escalations_and_chargebacks_after_the_outcome_contradict_it(
    folder: Folder, kind: str
) -> None:
    events = [event("E1", "C1", "U-C1", kind, "2026-10-08T10:00:00Z")]
    result = judged(folder([conversation("C1")], [line("L1", "C1")], events))["L1"]
    assert result.verdict == "contradicted"
    assert f"{kind}-after" in rules_of(result)


def test_a_customer_level_refund_counts_for_that_customer_only(folder: Folder) -> None:
    rows = [conversation("C1", customer="U1"), conversation("C2", customer="U2")]
    events = [event("E1", "", "U1", "refund", "2026-10-06T10:00:00Z")]
    results = judged(folder(rows, [line("L1", "C1"), line("L2", "C2")], events))
    assert results["L1"].verdict == "contradicted"
    assert results["L2"].verdict == "confirmed"


def test_event_types_the_contract_leaves_out_do_not_count(folder: Folder) -> None:
    events = [event("E1", "C1", "U-C1", "chargeback", "2026-10-06T10:00:00Z")]
    path = folder([conversation("C1")], [line("L1", "C1")], events, contradicting_events=["refund"])
    assert judged(path)["L1"].verdict == "confirmed"


def test_charges_the_contract_does_not_bill(folder: Folder) -> None:
    rows = [
        conversation("C1", outcome="disqualification"),
        conversation("C2", human="yes"),
        conversation("C3", outcome="none", outcome_at=""),
    ]
    invoice = [
        line("L1", "C1", outcome="disqualification"),
        line("L2", "C2"),
        line("L3", "C3"),
        line("L4", "C2", billed="2026-10-05T12:00:00Z"),
        line("L5", "C2", billed="2026-11-01T00:00:00Z"),
    ]
    results = judged(folder(rows, invoice))
    assert "excluded-type" in rules_of(results["L1"])
    assert "human-requested" in rules_of(results["L2"])
    assert "no-outcome" in rules_of(results["L3"])
    assert "duplicate" in rules_of(results["L4"])
    assert results["L4"].findings[0].evidence == ("L2",)
    assert "outside-period" in rules_of(results["L5"]), "the period's end is not included"
    assert all(result.verdict == "not_billable" for result in results.values())
    assert all(result.supported_cents == 0 for result in results.values())


def test_the_earliest_charge_is_the_one_that_counts(folder: Folder) -> None:
    invoice = [line("L1", "C1", billed="2026-10-05T12:00:00Z"), line("L2", "C1")]
    results = judged(folder([conversation("C1")], invoice))
    assert results["L2"].verdict == "confirmed"
    assert results["L1"].verdict == "not_billable"


def test_second_charges_are_allowed_when_the_contract_allows_them(folder: Folder) -> None:
    invoice = [line("L1", "C1"), line("L2", "C1", billed="2026-10-05T12:00:00Z")]
    results = judged(folder([conversation("C1")], invoice, one_per_conversation=False))
    assert {result.verdict for result in results.values()} == {"confirmed"}


def test_a_conversation_missing_from_the_export_is_unmatched(folder: Folder) -> None:
    result = judged(folder([conversation("C1")], [line("L1", "C9")]))["L1"]
    assert result.verdict == "unmatched"
    assert result.supported_cents == 0


def test_a_price_above_the_contract_is_disputed_but_keeps_the_verdict(folder: Folder) -> None:
    result = judged(folder([conversation("C1")], [line("L1", "C1", cents="149")]))["L1"]
    assert result.verdict == "confirmed"
    assert result.supported_cents == 99
    assert result.overcharge_cents == 50
    assert "price" in rules_of(result)


def test_a_billed_type_that_differs_from_the_export_is_noted(folder: Folder) -> None:
    rows = [conversation("C1", outcome="procedure_handoff")]
    result = judged(folder(rows, [line("L1", "C1", outcome="resolution")]))["L1"]
    assert "type-mismatch" in rules_of(result)
    assert result.verdict == "confirmed"


def test_the_most_serious_finding_sets_the_verdict(folder: Folder) -> None:
    rows = [conversation("C1", confirmed="no", human="yes")]
    events = [event("E1", "C1", "U-C1", "reopened", "2026-10-06T10:00:00Z")]
    result = judged(folder(rows, [line("L1", "C1")], events))["L1"]
    assert rules_of(result) == {"assumed", "reopened", "human-requested"}
    assert result.verdict == "not_billable"


def test_a_reviewer_overrules_the_meter_only_where_judgment_applies(folder: Folder) -> None:
    rows = [conversation("C1"), conversation("C2", outcome="disqualification")]
    events = [event("E1", "C1", "U-C1", "reopened", "2026-10-06T10:00:00Z")]
    reviews = [
        {"line_id": "L1", "verdict": "confirmed", "reviewer": "R", "note": "unrelated reopen"},
        {"line_id": "L2", "verdict": "confirmed", "reviewer": "R", "note": ""},
    ]
    invoice = [line("L1", "C1"), line("L2", "C2", outcome="disqualification")]
    results = judged(folder(rows, invoice, events, reviews))
    assert results["L1"].meter_verdict == "contradicted"
    assert results["L1"].verdict == "confirmed"
    assert results["L1"].supported_cents == 99
    assert results["L2"].verdict == "not_billable", "a contract term is not a judgment call"


def test_the_sample_depends_only_on_the_seed_and_the_line() -> None:
    contract = load_contract()
    picks = [sampled(contract, f"L{number}") for number in range(2000)]
    assert picks == [sampled(contract, f"L{number}") for number in range(2000)]
    assert 120 < sum(picks) < 280, "about one line in ten"


def load_contract() -> Contract:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "contract.json"
        path.write_text(json.dumps(synth.CONTRACT), encoding="utf-8")
        return read_contract(path)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"price_cents": {"resolution": 9.9}}, "floats are not allowed"),
        ({"billable": ["resolution", "gift"]}, "billable must list"),
        ({"reopen_window_hours": 0}, "whole number of hours"),
        ({"surprise": True}, "unknown field"),
    ],
)
def test_a_contract_with_a_bad_term_is_refused(
    folder: Folder, change: dict[str, object], message: str
) -> None:
    with pytest.raises(InputError, match=message):
        load(folder([conversation("C1")], [line("L1", "C1")], **change))


def test_a_bad_row_names_its_file_and_line(folder: Folder) -> None:
    path = folder([conversation("C1", opened="yesterday")], [line("L1", "C1")])
    with pytest.raises(InputError, match=r"conversations\.csv line 2"):
        load(path)


def test_a_naive_time_is_refused(folder: Folder) -> None:
    path = folder([conversation("C1")], [line("L1", "C1", billed="2026-10-05T11:00:00")])
    with pytest.raises(InputError, match="no time zone"):
        load(path)


def test_a_mapping_reads_the_buyers_own_column_names(folder: Folder) -> None:
    path = folder([conversation("C1")], [line("L1", "C1")])
    text = (path / "invoice.csv").read_text(encoding="utf-8")
    (path / "invoice.csv").write_text(
        text.replace("line_id", "Invoice line").replace(",resolution,", ",Resolved,"),
        encoding="utf-8",
    )
    (path / "mapping.json").write_text(
        '{"columns": {"invoice": {"line_id": "Invoice line"}},'
        ' "values": {"outcome": {"Resolved": "resolution"}}}',
        encoding="utf-8",
    )
    assert judged(path)["L1"].verdict == "confirmed"


def test_the_synthetic_records_get_exactly_the_verdicts_planted_in_them(tmp_path: Path) -> None:
    for seed in (2026, 7, 11):
        files, expected = synth.generate(seed)
        path = tmp_path / f"seed-{seed}"
        path.mkdir()
        for name, text in files.items():
            (path / name).write_text(text, encoding="utf-8")
        got = {line_id: result.verdict for line_id, result in judged(path).items()}
        assert got == expected
        assert set(expected.values()) == {
            "confirmed",
            "assumed",
            "contradicted",
            "not_billable",
            "unmatched",
        }


@pytest.mark.parametrize(
    ("billed", "exported"),
    [("10001.0", "10001"), ("10001", "0010001"), ("1.0001E+4", "10001"), ("abc-7", "ABC-7")],
)
def test_an_id_a_spreadsheet_rewrote_points_at_its_conversation_but_stays_unmatched(
    folder: Folder, billed: str, exported: str
) -> None:
    path = folder([conversation(exported)], [line("L1", billed)])
    [result] = reconcile(load(path))
    assert result.verdict == "unmatched"
    [found] = result.findings
    assert found.evidence == (exported,)
    assert f"Your export has {exported}, which may be the same id written differently" in (
        found.detail
    )


def test_an_ambiguous_or_distant_id_gets_no_pointer(folder: Folder) -> None:
    path = folder(
        [conversation("007"), conversation("0007"), conversation("12")],
        [line("L1", "7"), line("L2", "120")],
    )
    for result in reconcile(load(path)):
        assert result.verdict == "unmatched"
        assert result.findings[0].evidence == ()
        assert "may be the same id" not in result.findings[0].detail


def test_run_warns_before_ids_written_differently_are_raised(
    folder: Folder, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = folder([conversation("10001"), conversation("10002")], [line("L1", "10001.0")])
    key = tmp_path / "k.key"
    signed.new_key(key)
    assert cli.main(["run", str(path), "--key", str(key), "--out", str(tmp_path / "out")]) == 0
    assert "check first: 1 line not in your export may name a conversation" in (
        capsys.readouterr().out
    )


def _two_outcomes_one_refund(folder: Folder, refund_at: str, **contract: object) -> list[Result]:
    path = folder(
        [
            conversation("C1", "U1", "2026-10-05T10:00:00Z", outcome_at="2026-10-05T10:05:00Z"),
            conversation("C2", "U1", "2026-10-07T10:00:00Z", outcome_at="2026-10-07T10:05:00Z"),
        ],
        [line("L1", "C1"), line("L2", "C2", billed="2026-10-07T11:00:00Z")],
        [event("E1", "", "U1", "refund", refund_at)],
        repeat_contact_window_hours=1,
        **contract,
    )
    return reconcile(load(path))


def test_a_refund_with_no_conversation_disputes_one_line_not_every_line(folder: Folder) -> None:
    """v1 counted it against both outcomes inside the window (outcome-rules/v2)."""
    first, second = _two_outcomes_one_refund(folder, "2026-10-07T12:00:00Z")
    assert (first.verdict, [found.rule for found in first.findings]) == ("confirmed", [])
    assert second.verdict == "contradicted"
    assert [(found.rule, found.evidence) for found in second.findings] == [
        ("refund-after", ("E1",))
    ]


def test_a_customer_refund_between_two_outcomes_counts_against_the_earlier_one(
    folder: Folder,
) -> None:
    first, second = _two_outcomes_one_refund(folder, "2026-10-06T10:00:00Z")
    assert first.verdict == "contradicted"
    assert second.verdict == "confirmed"


def test_a_customer_refund_before_every_outcome_or_past_the_window_counts_against_none(
    folder: Folder,
) -> None:
    early = _two_outcomes_one_refund(folder, "2026-10-04T10:00:00Z")
    late = _two_outcomes_one_refund(folder, "2026-10-20T10:00:00Z", contradiction_window_hours=24)
    assert [result.verdict for result in early + late] == ["confirmed"] * 4


def test_lines_billed_whole_hours_before_their_outcomes_point_at_the_time_zone(
    folder: Folder, capsys: pytest.CaptureFixture[str]
) -> None:
    ids = [f"C{n}" for n in range(4)]
    shifted = folder(
        [conversation(cid) for cid in ids],
        [line(f"L{cid}", cid, billed="2026-10-05T06:05:30Z") for cid in ids],
    )
    warning = explain.zone_warning(load(shifted))
    assert warning is not None and "4 lines are billed exactly 4 hours before" in warning
    assert cli.main(["check", str(shifted)]) == 0
    assert "may count time in different zones" in capsys.readouterr().out

    later = folder([conversation(cid) for cid in ids], [line(f"L{cid}", cid) for cid in ids])
    few = folder(
        [conversation(cid) for cid in ids],
        [line("L0", "C0", billed="2026-10-05T06:05:00Z")]
        + [line(f"L{cid}", cid) for cid in ids[1:]],
    )
    assert explain.zone_warning(load(later)) is None
    assert explain.zone_warning(load(few)) is None
