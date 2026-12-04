"""The signed statement: it verifies, it replays, and changes to it or to its inputs are caught."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from fiduciary import signed
from fiduciary.meter import report, statement, synth
from fiduciary.meter.records import load

ISSUED = datetime(2026, 11, 2, tzinfo=UTC)


@pytest.fixture
def demo(tmp_path: Path) -> tuple[Path, dict[str, Any], str]:
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    files, _ = synth.generate(2026)
    for name, text in files.items():
        (inputs / name).write_text(text, encoding="utf-8")
    key = signed.generate_key()
    document = statement.build(load(inputs), key, ISSUED)
    return inputs, document, signed.key_spec(key)


def test_a_fresh_statement_verifies(demo: tuple[Path, dict[str, Any], str]) -> None:
    inputs, document, key = demo
    result = statement.check(document, inputs, key)
    assert result.passed, result.problems
    assert result.key == key


def test_the_totals_add_up(demo: tuple[Path, dict[str, Any], str]) -> None:
    _, document, _ = demo
    totals = document["totals"]
    lines = document["lines"]
    assert totals["lines"] == len(lines)
    assert totals["billed_cents"] == sum(line["amount_cents"] for line in lines)
    assert totals["supported_cents"] == sum(line["supported_cents"] for line in lines)
    assert totals["billed_cents"] == totals["supported_cents"] + totals["disputed_cents"]
    assert sum(row["lines"] for row in totals["by_verdict"].values()) == len(lines)
    assert totals["sampled_lines"] == sum(1 for line in lines if line["sampled"])


def test_the_statement_is_the_same_whoever_builds_it(
    demo: tuple[Path, dict[str, Any], str],
) -> None:
    inputs, document, _ = demo
    again = statement.build(load(inputs), signed.generate_key(), ISSUED)
    strip = statement.SIGNED_ONLY
    assert {k: v for k, v in again.items() if k not in strip} == {
        k: v for k, v in document.items() if k not in strip
    }


def test_an_edited_verdict_is_caught(demo: tuple[Path, dict[str, Any], str]) -> None:
    inputs, document, key = demo
    lines = [dict(line) for line in document["lines"]]
    target = next(index for index, line in enumerate(lines) if line["verdict"] == "contradicted")
    lines[target]["verdict"] = "confirmed"
    edited = {**document, "lines": lines}
    result = statement.check(edited, inputs, key)
    assert not result.passed
    assert any(problem.startswith("signature:") for problem in result.problems)
    assert any("says confirmed; a rebuild says contradicted" in p for p in result.problems)


def test_a_resigned_but_wrong_statement_still_fails_replay(
    demo: tuple[Path, dict[str, Any], str],
) -> None:
    inputs, document, _ = demo
    key = signed.generate_key()
    lines = [dict(line) for line in document["lines"]]
    lines[0]["verdict"] = "unmatched"
    forged = signed.sign({**document, "lines": lines}, statement.TYPE, key)
    result = statement.check(forged, inputs)
    assert [p for p in result.problems if p.startswith("signature")] == []
    assert any(p.startswith("replay:") for p in result.problems)


def test_a_changed_input_file_is_caught(demo: tuple[Path, dict[str, Any], str]) -> None:
    inputs, document, key = demo
    events = inputs / "events.csv"
    events.write_text(events.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    result = statement.check(document, inputs, key)
    assert any("events.csv" in problem for problem in result.problems)


def test_a_statement_round_trips_through_its_file(
    tmp_path: Path, demo: tuple[Path, dict[str, Any], str]
) -> None:
    inputs, document, key = demo
    path = tmp_path / "statement.json"
    statement.write(path, document)
    assert statement.check(statement.read(path), inputs, key).passed


def test_the_report_shows_only_what_the_statement_holds(
    demo: tuple[Path, dict[str, Any], str],
) -> None:
    _, document, _ = demo
    page = report.markdown(document)
    assert document["contract"]["name"] in page
    assert document["issuer"]["key"] in page
    assert "USD 325.23" in page
    rows = report.lines_csv(document).splitlines()
    assert len(rows) == len(document["lines"]) + 1
    sample = report.sample_csv(document).splitlines()
    assert len(sample) == document["totals"]["sampled_lines"] + 1
    assert sample[0].endswith("verdict,reviewer,note"), "the sample returns as reviews.csv"
