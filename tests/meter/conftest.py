"""Small hand-made meter folders, so each rule can be tested on the fewest rows that show it."""

from __future__ import annotations

import copy
import csv
import json
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest

from fiduciary.meter import synth
from fiduciary.meter.records import COLUMNS

Row = Mapping[str, str]
Folder = Callable[..., Path]


def conversation(
    cid: str,
    customer: str | None = None,
    opened: str = "2026-10-05T10:00:00Z",
    outcome: str = "resolution",
    outcome_at: str = "2026-10-05T10:05:00Z",
    confirmed: str = "yes",
    human: str = "no",
) -> dict[str, str]:
    return {
        "conversation_id": cid,
        "customer_id": customer or f"U-{cid}",
        "opened_at": opened,
        "outcome": outcome,
        "outcome_at": outcome_at,
        "confirmed": confirmed,
        "human_requested": human,
    }


def line(
    lid: str,
    cid: str,
    outcome: str = "resolution",
    billed: str = "2026-10-05T11:00:00Z",
    cents: str = "99",
) -> dict[str, str]:
    return {
        "line_id": lid,
        "conversation_id": cid,
        "outcome": outcome,
        "billed_at": billed,
        "amount_cents": cents,
    }


def event(eid: str, cid: str, customer: str, kind: str, at: str) -> dict[str, str]:
    return {
        "event_id": eid,
        "conversation_id": cid,
        "customer_id": customer,
        "type": kind,
        "at": at,
    }


def _write(path: Path, header: Sequence[str], rows: Sequence[Row]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(header), lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


@pytest.fixture
def folder(tmp_path: Path) -> Folder:
    """Write a meter folder from rows and contract changes, and return its path."""
    count = 0

    def make(
        conversations: Sequence[Row],
        invoice: Sequence[Row],
        events: Sequence[Row] | None = None,
        reviews: Sequence[Row] | None = None,
        **contract: Any,
    ) -> Path:
        nonlocal count
        count += 1
        path = tmp_path / f"inputs-{count}"
        path.mkdir()
        terms = copy.deepcopy(synth.CONTRACT)
        terms.update(contract)
        (path / "contract.json").write_text(json.dumps(terms), encoding="utf-8")
        _write(path / "conversations.csv", COLUMNS["conversations"], conversations)
        _write(path / "invoice.csv", COLUMNS["invoice"], invoice)
        if events is not None:
            _write(path / "events.csv", COLUMNS["events"], events)
        if reviews is not None:
            _write(path / "reviews.csv", COLUMNS["reviews"], reviews)
        return path

    return make
