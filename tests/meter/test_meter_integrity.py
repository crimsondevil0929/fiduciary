"""Messy exports, files a spreadsheet opens, ties in time, and the same bytes every run (0.5.2)."""

from __future__ import annotations

import csv
import io
import os
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from fiduciary import signed
from fiduciary.meter import disputes, packet, report, statement
from fiduciary.meter.records import InputError, load
from fiduciary.meter.rules import loose_id, reconcile
from fiduciary.meter.tables import cell, unmarked
from tests.meter.conftest import Folder, conversation, event, line

ISSUED = datetime(2026, 11, 25, 12, tzinfo=UTC)
FORMULA = '=HYPERLINK("http://example.invalid","1")'


# -- files a person opens in a spreadsheet --------------------------------------------------


def test_a_cell_that_would_run_as_a_formula_is_shown_as_text() -> None:
    for text in (FORMULA, "+1+1", "-2+3", "@SUM(A1)", "\tx", "\rx"):
        assert cell(text) == "'" + text
        assert unmarked(str(cell(text))) == text
    for value in ("-150", "-1.50", "12", "C-1", "a=b", 150, -150, None):
        assert cell(value) == value
    assert unmarked("'quoted") == "'quoted"


def test_an_invoice_id_written_as_a_formula_never_reaches_a_csv_as_one(folder: Folder) -> None:
    path = folder(
        [conversation(FORMULA), conversation("@cmd")],
        [line(FORMULA, FORMULA, outcome="disqualification"), line("@cmd", "@cmd")],
        sample={"per_10000": 10_000, "seed": "all"},
    )
    document = statement.build(load(path), signed.generate_key(), ISSUED)
    assert document["lines"][0]["line"] == FORMULA  # the signed record keeps it exactly
    found = disputes.summary(document)
    files = {
        "lines.csv": (report.lines_csv(document), {"'" + FORMULA, "'@cmd"}),
        "sample.csv": (report.sample_csv(document), {"'@cmd"}),
        "disputes.csv": (disputes.to_csv(found), {"'" + FORMULA}),
        "packet disputes.csv": (packet.disputes_csv(found), {"'" + FORMULA}),
    }
    for name, (text, marked) in files.items():
        cells = {value for row in csv.reader(io.StringIO(text)) for value in row}
        assert marked <= cells, name
        assert not any(value.startswith(("=", "+", "@")) for value in cells), name


def test_a_review_returned_with_the_mark_still_finds_its_line(folder: Folder) -> None:
    path = folder(
        [conversation(FORMULA)],
        [line(FORMULA, FORMULA)],
        reviews=[
            {"line_id": "'" + FORMULA, "verdict": "contradicted", "reviewer": "R", "note": ""}
        ],
    )
    [result] = reconcile(load(path))
    assert (result.meter_verdict, result.verdict) == ("confirmed", "contradicted")


# -- exports pasted, cut, or copied with invisible characters -------------------------------


def test_two_exports_pasted_into_one_file_are_named_as_such(folder: Folder) -> None:
    path = folder([conversation("C1"), conversation("C2")], [line("L1", "C1"), line("L2", "C2")])
    rows = (path / "invoice.csv").read_text(encoding="utf-8").splitlines()
    (path / "invoice.csv").write_text("\n".join([*rows[:2], rows[0], rows[2]]) + "\n")
    with pytest.raises(InputError, match=r"line 3: repeats the header row, as two exports"):
        load(path)


@pytest.mark.parametrize(
    ("billed", "exported"),
    [
        ("SYN-10001\u200b", "SYN-10001"),
        ("\ufeff10001", "10001"),
        ("\uff11\uff10\uff10\uff10\uff11", "10001"),
        ("SYN\u00a010001", "SYN 10001"),
    ],
)
def test_invisible_and_look_alike_characters_still_point_at_the_conversation(
    folder: Folder, billed: str, exported: str
) -> None:
    assert loose_id(billed) == loose_id(exported)
    path = folder([conversation(exported)], [line("L1", billed)])
    [result] = reconcile(load(path))
    assert result.verdict == "unmatched"
    assert result.findings[0].evidence == (exported,)


# -- ties in time ---------------------------------------------------------------------------

OUTCOME = "2026-10-05T10:05:00Z"


def test_a_reopen_at_the_outcomes_own_minute_is_named_but_not_counted(folder: Folder) -> None:
    path = folder(
        [conversation("C1")],
        [line("L1", "C1")],
        [event("E1", "C1", "U-C1", "reopened", OUTCOME)],
    )
    [result] = reconcile(load(path))
    assert result.verdict == "confirmed"
    [tie] = result.findings
    assert (tie.rule, tie.effect, tie.evidence) == ("same-time", "note", ("E1",))
    assert tie.detail.startswith("A reopen has the same time as the outcome")
    assert "It is not counted against the outcome" in tie.detail


def test_ties_of_several_kinds_are_named_together(folder: Folder) -> None:
    path = folder(
        [conversation("C1", "U1"), conversation("C2", "U1", opened=OUTCOME)],
        [line("L1", "C1")],
        [
            event("E1", "C1", "U1", "refund", OUTCOME),
            event("E2", "", "U1", "chargeback", OUTCOME),
        ],
    )
    first = reconcile(load(path))[0]
    assert first.verdict == "confirmed"
    [tie] = first.findings
    assert tie.evidence == ("E1", "E2", "C2")
    assert tie.detail.startswith(
        "A chargeback and a refund and a new conversation have the same time"
    )


def test_the_windows_last_moment_counts_and_the_next_does_not(folder: Folder) -> None:
    edge = folder(
        [conversation("C1")],
        [line("L1", "C1")],
        [event("E1", "C1", "U-C1", "reopened", "2026-10-08T10:05:00Z")],
        reopen_window_hours=72,
    )
    past = folder(
        [conversation("C1")],
        [line("L1", "C1")],
        [event("E1", "C1", "U-C1", "reopened", "2026-10-08T10:05:00.000001Z")],
        reopen_window_hours=72,
    )
    assert reconcile(load(edge))[0].verdict == "contradicted"
    assert reconcile(load(past))[0].verdict == "confirmed"


# -- the same bytes on every run ------------------------------------------------------------

MAIN = (
    sys.executable,
    "-c",
    "import sys; from fiduciary.meter.cli import main; sys.exit(main(sys.argv[1:]))",
)


def test_a_statement_is_the_same_bytes_whatever_the_hash_seed(tmp_path: Path) -> None:
    """Python orders sets of strings by a per-process seed; nothing signed may depend on it."""
    demo = tmp_path / "demo"
    subprocess.run(  # noqa: S603 - this interpreter and the package's own command line
        [*MAIN, "demo", "--zendesk", "--out", str(demo)],
        check=True,
        capture_output=True,
    )
    built = []
    for seed in ("0", "1", "4242"):
        out = tmp_path / f"run-{seed}"
        subprocess.run(  # noqa: S603 - this interpreter and the package's own command line
            [
                *(*MAIN, "run", str(demo / "inputs")),
                *("--key", str(demo / "demo.key"), "--out", str(out)),
                *("--issued-at", "2026-11-25T12:00:00Z"),
            ],
            check=True,
            capture_output=True,
            env={**os.environ, "PYTHONHASHSEED": seed},
        )
        built.append(tuple((out / name).read_bytes() for name in ("statement.json", "lines.csv")))
    assert built[0] == built[1] == built[2]
