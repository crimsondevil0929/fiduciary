"""Contract-declared outcome types and the mapping options that real exports need (0.4.0)."""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from fiduciary import signed
from fiduciary.meter import statement
from fiduciary.meter.records import OUTCOMES, InputError, load
from fiduciary.meter.rules import Result, reconcile
from tests.meter.conftest import Folder, conversation, line

TIERS = ["verified_resolution", "contained_resolution", "assisted_escalation"]
ISSUED = datetime(2026, 11, 1, tzinfo=UTC)


def zendesk_terms(**more: Any) -> dict[str, Any]:
    terms: dict[str, Any] = {
        "outcomes": TIERS,
        "billable": ["verified_resolution"],
        "price_cents": {"verified_resolution": 150},
        "assumable": [],
    }
    terms.update(more)
    return terms


def judged(path: Path) -> dict[str, Result]:
    return {result.line.id: result for result in reconcile(load(path))}


def rules_of(result: Result) -> set[str]:
    return {finding.rule for finding in result.findings}


def problems(path: Path) -> tuple[str, ...]:
    with pytest.raises(InputError) as caught:
        load(path)
    return caught.value.problems


def mapping(path: Path, **sections: object) -> None:
    (path / "mapping.json").write_text(json.dumps(sections), encoding="utf-8")


def rewrite(path: Path, drop: str | None = None, rename: dict[str, str] | None = None) -> None:
    rows = list(csv.DictReader(io.StringIO(path.read_text(encoding="utf-8"))))
    header = [c for c in rows[0] if c != drop]
    buffer = io.StringIO()
    names = {c: (rename or {}).get(c, c) for c in header}
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow([names[c] for c in header])
    for row in rows:
        writer.writerow([row[c] for c in header])
    path.write_text(buffer.getvalue(), encoding="utf-8")


# -- the vocabulary ------------------------------------------------------------------------


def test_a_contract_without_outcomes_keeps_the_four_types(folder: Folder) -> None:
    contract = load(folder([conversation("C1")], [line("L1", "C1")])).contract
    assert contract.outcomes == OUTCOMES
    assert contract.assumable == frozenset({"resolution"}) and contract.vendor is None


def test_a_charged_tier_the_contract_does_not_bill_is_excluded(folder: Folder) -> None:
    path = folder(
        [
            conversation("C1", outcome="contained_resolution"),
            conversation("C2", outcome="verified_resolution"),
        ],
        [
            line("L1", "C1", outcome="contained_resolution", cents="150"),
            line("L2", "C2", outcome="verified_resolution", cents="150"),
        ],
        **zendesk_terms(),
    )
    results = judged(path)
    assert results["L1"].verdict == "not_billable" and "excluded-type" in rules_of(results["L1"])
    assert results["L2"].verdict == "confirmed"


def test_a_billed_tier_the_records_do_not_bill_is_a_mismatch_that_counts(folder: Folder) -> None:
    path = folder(
        [conversation("C1", outcome="contained_resolution")],
        [line("L1", "C1", outcome="verified_resolution", cents="150")],
        **zendesk_terms(),
    )
    result = judged(path)["L1"]
    assert result.verdict == "not_billable"
    finding = next(f for f in result.findings if f.rule == "type-mismatch")
    assert finding.effect == "not_billable" and "which the contract does not bill" in finding.detail


def test_an_outcome_the_contract_does_not_name_is_refused(folder: Folder) -> None:
    path = folder([conversation("C1")], [line("L1", "C1", outcome="mystery")])
    (message,) = problems(path)
    assert "outcome 'mystery' is not one of resolution" in message
    assert "Name it in the contract's outcomes" in message


@pytest.mark.parametrize(
    ("terms", "message"),
    [
        ({"outcomes": ["Verified"]}, "distinct outcome names in lower case"),
        ({"outcomes": ["a", "a"]}, "distinct outcome names"),
        ({"outcomes": []}, "distinct outcome names"),
        (zendesk_terms(billable=["resolution"]), "billable must list types from verified"),
        (zendesk_terms(price_cents={"resolution": 99}), "unknown outcome type 'resolution'"),
        (zendesk_terms(assumable=["resolution"]), "assumable must list types from verified"),
        ({"vendor": "Zendesk Inc"}, "vendor must be a short name"),
    ],
)
def test_a_bad_vocabulary_is_refused(folder: Folder, terms: dict[str, Any], message: str) -> None:
    path = folder([conversation("C1")], [line("L1", "C1")], **terms)
    assert message in problems(path)[0]


def test_declared_outcomes_without_a_resolution_assume_nothing(folder: Folder) -> None:
    terms = zendesk_terms()
    del terms["assumable"]
    contract = load(
        folder(
            [conversation("C1", outcome="verified_resolution")],
            [line("L1", "C1", outcome="verified_resolution", cents="150")],
            **terms,
        )
    ).contract
    assert contract.assumable == frozenset()


# -- confirmed: unknown is not no ----------------------------------------------------------


def test_a_missing_confirmed_column_is_unknown_and_said(folder: Folder) -> None:
    path = folder([conversation("C1", confirmed="no")], [line("L1", "C1")], events=[])
    rewrite(path / "conversations.csv", drop="confirmed")
    inputs = load(path)
    assert inputs.conversations["C1"].confirmed is None
    result = reconcile(inputs)[0]
    assert "assumed" not in rules_of(result) and result.verdict == "confirmed"
    document = statement.build(inputs, signed.generate_key(), ISSUED)
    gaps = {gap["check"] for gap in document["coverage"]["not_checked"]}
    assert "assumed" in gaps
    # a contract that assumes nothing needs no such column
    other = folder(
        [conversation("C2", outcome="verified_resolution")],
        [line("L2", "C2", outcome="verified_resolution", cents="150")],
        events=[],
        **zendesk_terms(),
    )
    rewrite(other / "conversations.csv", drop="confirmed")
    gaps = {
        g["check"]
        for g in statement.build(load(other), signed.generate_key(), ISSUED)["coverage"][
            "not_checked"
        ]
    }
    assert "assumed" not in gaps


def test_confirmed_values_can_be_mapped(folder: Folder) -> None:
    path = folder(
        [conversation("C1", confirmed="good"), conversation("C2", confirmed="bad")],
        [line("L1", "C1"), line("L2", "C2")],
    )
    assert "confirmed 'good' is not yes or no" in problems(path)[0]
    mapping(path, values={"confirmed": {"good": "yes", "bad": "no"}})
    results = judged(path)
    assert results["L1"].verdict == "confirmed" and results["L2"].verdict == "assumed"


# -- column candidates, line ids and unbilled rows ----------------------------------------


def test_the_first_candidate_the_file_has_is_used(folder: Folder) -> None:
    path = folder([conversation("C1")], [line("L1", "C1")])
    rewrite(path / "invoice.csv", rename={"amount_cents": "Charge"})
    mapping(path, columns={"invoice": {"amount_cents": ["Cost", "Charge", "Amount"]}})
    inputs = load(path)
    assert inputs.sources["invoice"]["amount_cents"] == "Charge"
    assert inputs.lines[0].amount_cents == 99


def test_a_missing_column_lists_every_name_tried(folder: Folder) -> None:
    path = folder([conversation("C1")], [line("L1", "C1")])
    rewrite(path / "invoice.csv", rename={"amount_cents": "Charges"})
    mapping(path, columns={"invoice": {"amount_cents": ["Cost", "Charge"]}})
    (message,) = problems(path)
    assert (
        "none of the columns 'Cost', 'Charge'" in message and "Did you mean 'Charges'?" in message
    )


def test_line_ids_can_come_from_the_conversation(folder: Folder) -> None:
    path = folder(
        [conversation("C1"), conversation("C2")],
        [line("L1", "C1"), line("L2", "C2"), line("L3", "C1", billed="2026-10-05T12:00:00Z")],
    )
    rewrite(path / "invoice.csv", drop="line_id")
    mapping(path, invoice={"line_ids": "per_conversation"})
    results = judged(path)
    assert list(results) == ["C1", "C2", "C1#2"]
    assert results["C1#2"].verdict == "not_billable" and "duplicate" in rules_of(results["C1#2"])
    assert results["C1"].verdict == "confirmed"


def test_one_column_can_feed_the_line_and_the_conversation(folder: Folder) -> None:
    path = folder([conversation("C1")], [line("L1", "C1")])
    mapping(
        path,
        columns={"invoice": {"line_id": "conversation_id", "conversation_id": "conversation_id"}},
    )
    assert [x.id for x in load(path).lines] == ["C1"]


def test_rows_that_bill_nothing_can_be_left_out_and_counted(folder: Folder) -> None:
    path = folder(
        [conversation("C1"), conversation("C2", outcome="disqualification")],
        [line("L1", "C1"), line("L2", "C2", outcome="disqualification", cents="0")],
    )
    assert [x.id for x in load(path).lines] == ["L1", "L2"]
    mapping(path, invoice={"skip_zero_amount": True})
    inputs = load(path)
    assert [x.id for x in inputs.lines] == ["L1"] and inputs.skipped_zero_amount == 1
    document = statement.build(inputs, signed.generate_key(), ISSUED)
    assert document["coverage"]["skipped"] == {"invoice_zero_amount": 1}


@pytest.mark.parametrize(
    ("sections", "message"),
    [
        ({"invoice": {"line_ids": "row_number"}}, 'must be "column" or "per_conversation"'),
        ({"invoice": {"skip_zero_amount": "yes"}}, "skip_zero_amount: must be true or false"),
        ({"invoice": {"skip": True}}, "unknown field skip"),
        ({"columns": {"invoice": {"amount_cents": []}}}, "a list of up to 20 names"),
        ({"columns": {"invoice": {"amount_cents": ["x"] * 21}}}, "a list of up to 20 names"),
        ({"values": {"tier": {}}}, "unknown field tier"),
    ],
)
def test_bad_new_mapping_options_are_refused(
    folder: Folder, sections: dict[str, object], message: str
) -> None:
    path = folder([conversation("C1")], [line("L1", "C1")])
    mapping(path, **sections)
    assert message in problems(path)[0]
