"""The dispute summary and explicit coverage (0.3.0)."""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from fiduciary import signed
from fiduciary.meter import cli, disputes, statement, synth
from fiduciary.meter.records import load
from tests.meter.conftest import Folder, conversation, event, line

ISSUED = datetime(2026, 11, 3, tzinfo=UTC)


def made(path: Path) -> dict[str, Any]:
    return statement.build(load(path), signed.generate_key(), ISSUED)


def by_line(found: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {row["line"]: row for row in found["lines"]}


# -- the summary ---------------------------------------------------------------------------


def test_the_groups_add_up_to_the_statement_and_count_each_line_once(tmp_path: Path) -> None:
    for seed in (2026, 7, 11):
        folder = tmp_path / f"seed-{seed}"
        folder.mkdir()
        files, _ = synth.generate(seed)
        for name, text in files.items():
            (folder / name).write_text(text, encoding="utf-8")
        document = made(folder)
        found = disputes.summary(document)
        totals = document["totals"]
        assert found["totals"]["disputed_cents"] == totals["disputed_cents"]
        assert sum(g["disputed_cents"] for g in found["groups"]) == totals["disputed_cents"]
        ids = [i for g in found["groups"] for r in g["reasons"] for i in r["line_ids"]]
        assert len(ids) == len(set(ids)) == found["totals"]["disputed_lines"]
        rows = list(csv.DictReader(io.StringIO(disputes.to_csv(found))))
        assert [r["line_id"] for r in rows] == [r["line"] for r in found["lines"]]
        assert sum(int(r["disputed_cents"]) for r in rows) == totals["disputed_cents"]
        assert json.loads(disputes.to_json(found)) == found
        assert found["statement"]["digest"] == signed.digest(document)


def test_a_line_is_filed_under_the_reason_that_decided_it(folder: Folder) -> None:
    path = folder(
        [conversation("C1"), conversation("C2"), conversation("C3")],
        [
            line("L1", "C1"),
            line("L2", "C2", cents="149"),
            line("L3", "C3", outcome="disqualification"),
        ],
        events=[
            event("E1", "C1", "U-C1", "refund", "2026-10-05T12:00:00Z"),
            event("E2", "C1", "U-C1", "reopened", "2026-10-06T10:00:00Z"),
        ],
    )
    found = disputes.summary(made(path))
    rows = by_line(found)
    assert rows["L1"]["reason"] == "reopened" and rows["L1"]["also"] == ["refund-after"]
    assert rows["L1"]["evidence"] == ["E2"] and rows["L1"]["category"] == "outcome-did-not-hold"
    assert rows["L2"]["reason"] == "price" and rows["L2"]["disputed_cents"] == 50
    assert rows["L2"]["verdict"] == "confirmed"
    assert rows["L3"]["reason"] == "excluded-type" and rows["L3"]["category"] == "not-billable"
    page = disputes.to_markdown(found)
    assert "| **Charged above the contract price** | **1** | **USD 0.50** |" in page
    assert "| Charged above the contract price | 1 |" not in page  # no repeated reason row


def test_a_reviewer_can_file_a_line_or_clear_it(folder: Folder) -> None:
    path = folder(
        [conversation("C1"), conversation("C2")],
        [line("L1", "C1"), line("L2", "C2")],
        events=[event("E1", "C2", "U-C2", "reopened", "2026-10-06T10:00:00Z")],
        reviews=[
            {"line_id": "L1", "verdict": "contradicted", "reviewer": "pat", "note": "wrong answer"},
            {"line_id": "L2", "verdict": "confirmed", "reviewer": "pat", "note": "other issue"},
        ],
    )
    rows = by_line(disputes.summary(made(path)))
    assert rows["L1"]["reason"] == "reviewer"
    assert rows["L1"]["detail"] == "Judged contradicted by pat. wrong answer"
    assert "L2" not in rows


def test_nothing_to_dispute_says_so(folder: Folder) -> None:
    found = disputes.summary(made(folder([conversation("C1")], [line("L1", "C1")], events=[])))
    assert found["totals"]["disputed_lines"] == 0
    page = disputes.to_markdown(found)
    assert "Nothing to dispute" in page and "## Line by line" not in page
    assert "Every check had the records it needs." in page


# -- coverage: an optional input left out is said, never read as nothing --------------------


def test_no_events_table_is_said_in_the_statement(folder: Folder) -> None:
    path = folder([conversation("C1")], [line("L1", "C1")])
    document = made(path)
    cover = document["coverage"]
    assert cover["tables"]["events"] is None and cover["rows"]["events"] == 0
    checks = {gap["check"]: gap["extent"] for gap in cover["not_checked"]}
    assert checks == {
        "reopened": "none",
        "refund-after": "none",
        "escalation-after": "none",
        "chargeback-after": "none",
        "repeat-contact": "partial",
    }
    assert statement.check(document, path, None).passed  # coverage replays like the rest
    page = disputes.to_markdown(disputes.summary(document))
    assert "**Not checked: Reopened after the outcome.** There is no events table" in page
    assert "never read as nothing happened" in page


def test_an_empty_events_table_counts_as_given(folder: Folder) -> None:
    path = folder([conversation("C1")], [line("L1", "C1")], events=[])
    cover = made(path)["coverage"]
    assert cover["tables"]["events"] == "events.csv" and cover["not_checked"] == []


def test_missing_optional_columns_are_said(folder: Folder) -> None:
    path = folder(
        [conversation("C1")],
        [line("L1", "C1")],
        events=[event("E1", "C1", "U-C1", "refund", "2026-10-30T10:00:00Z")],
    )
    for name, column in (
        ("events.csv", "conversation_id"),
        ("conversations.csv", "human_requested"),
    ):
        rows = list(csv.DictReader(io.StringIO((path / name).read_text(encoding="utf-8"))))
        header = [c for c in rows[0] if c != column]
        buffer = io.StringIO()
        writer = csv.DictWriter(
            buffer, fieldnames=header, extrasaction="ignore", lineterminator="\n"
        )
        writer.writeheader()
        writer.writerows(rows)
        (path / name).write_text(buffer.getvalue(), encoding="utf-8")
    gaps = {(g["check"], g["extent"]) for g in made(path)["coverage"]["not_checked"]}
    assert ("reopened", "none") in gaps and ("refund-after", "partial") in gaps
    assert ("human-requested", "none") in gaps
    # a contract that bills those lines anyway needs no human_requested column
    other = folder([conversation("C2")], [line("L2", "C2")], human_request_billable=True)
    text = (other / "conversations.csv").read_text(encoding="utf-8")
    (other / "conversations.csv").write_text(
        text.replace(",human_requested", "").replace(",no\n", "\n"), encoding="utf-8"
    )
    names = {g["check"] for g in made(other)["coverage"]["not_checked"]}
    assert "human-requested" not in names


# -- the command line ----------------------------------------------------------------------


def test_disputes_command_checks_the_statement_first(
    folder: Folder, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = folder(
        [conversation("C1"), conversation("C2")],
        [line("L1", "C1"), line("L2", "C3")],
    )
    document = made(path)
    source = tmp_path / "statement.json"
    statement.write(source, document)
    out = tmp_path / "summary"
    assert cli.main(["disputes", str(source), "--out", str(out), "--inputs", str(path)]) == 0
    printed = capsys.readouterr().out
    assert "1 disputed lines, USD 0.99" in printed or "1 disputed line" in printed
    assert {p.name for p in out.iterdir()} == {"disputes.md", "disputes.csv", "disputes.json"}

    forged = {**document, "totals": {**document["totals"], "disputed_cents": 0}}
    statement.write(tmp_path / "forged.json", forged)
    assert cli.main(["disputes", str(tmp_path / "forged.json"), "--out", str(tmp_path / "x")]) == 1
    assert "signature" in capsys.readouterr().err and not (tmp_path / "x").exists()

    (path / "invoice.csv").write_text(
        (path / "invoice.csv").read_text(encoding="utf-8").replace("C3", "C2"), encoding="utf-8"
    )
    args = ["disputes", str(source), "--out", str(tmp_path / "y"), "--inputs", str(path)]
    assert cli.main(args) == 1


def test_check_says_what_will_not_be_checked(
    folder: Folder, capsys: pytest.CaptureFixture[str]
) -> None:
    path = folder([conversation("C1")], [line("L1", "C1")])
    assert cli.main(["check", str(path)]) == 0
    out = capsys.readouterr().out
    assert "events: not given" in out
    assert "reopened (not checked): There is no events table" in out
    (path / "events.csv").write_text("event_id,conversation_id,customer_id,type,at\n")
    assert cli.main(["check", str(path)]) == 0
    out = capsys.readouterr().out
    assert "no rows: the statement will say there were no events" in out
    assert "Every check has the records it needs." in out
