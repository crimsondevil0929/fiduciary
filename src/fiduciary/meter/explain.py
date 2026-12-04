"""The ``check`` report in words: how each file met the mapping, how each column was read,
and what the statement will say it could not check (0.5.0).

``fiduciary meter check`` prints these lines and ``fiduciary meter ui`` shows them, so both say
exactly the same thing about the same folder.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path

from fiduciary.meter.records import COLUMNS, InputError, Inputs, optional_columns, read_mapping
from fiduciary.meter.rules import coverage, day, money
from fiduciary.meter.tables import MAX_PROBLEMS, ColumnMap, match_headers, minor_units

ZONE_SLACK_SECONDS = 120
"""How far from a whole hour a gap may be and still look like a time zone difference."""


def problem_lines(exc: InputError) -> list[str]:
    """Every problem an ``InputError`` holds, up to :data:`MAX_PROBLEMS`, then a count."""
    shown = list(exc.problems[:MAX_PROBLEMS])
    if len(exc.problems) > MAX_PROBLEMS:
        shown.append(f"... and {len(exc.problems) - MAX_PROBLEMS} more")
    return shown


def _span(times: Sequence[datetime]) -> str:
    return f", {day(min(times))} to {day(max(times))}" if times else ""


def column_line(
    table: str, name: str, source: str | None, mapping: ColumnMap, optional: frozenset[str]
) -> str:
    if table == "invoice" and name == "line_id" and mapping.line_ids == "per_conversation":
        return f"    {name:<16} made from conversation_id; a second charge gets #2"
    if source is None:
        wanted = ", ".join(repr(c) for c in mapping.candidates(table, name))
        state = "not in the file" if name in optional else "MISSING"
        tail = "; unknown, never read as no" if name in ("confirmed", "human_requested") else ""
        return f"    {name:<16} {state} (looked for {wanted}){tail}"
    if source == name:
        return f"    {name:<16} from the column of that name"
    return f"    {name:<16} from your column {source!r}"


def header_lines(folder: Path) -> list[str]:
    """Which mapped column names each file has, read from the headers alone."""
    try:
        mapping = (
            read_mapping(folder / "mapping.json")
            if (folder / "mapping.json").is_file()
            else ColumnMap()
        )
    except InputError:
        return []
    lines = ["How each file's header meets the mapping:"]
    for table, columns in COLUMNS.items():
        optional = optional_columns(table, mapping)
        found = match_headers(folder, table, columns, optional, mapping)
        if found.file is None:
            lines.append(f"{table}: not given")
            continue
        if found.problem:
            lines.append(f"{table}: {found.file}: {found.problem}")
            continue
        verdict = (
            "every column it needs is there"
            if not found.missing
            else f"missing {', '.join(found.missing)}"
        )
        lines.append(f"{table}: {found.file}, {verdict}")
        lines += [
            column_line(table, name, found.sources.get(name), mapping, optional) for name in columns
        ]
    return lines


def report_lines(inputs: Inputs) -> list[str]:
    contract, mapping = inputs.contract, inputs.mapping
    formats = mapping.formats
    dates = "ISO 8601" if formats.date_format is None else f"the format {formats.date_format}"
    zone = (
        f"; a time without a zone is read in {formats.zone_name}"
        if formats.zone_name
        else "; every time must carry its zone"
    )
    minor = minor_units(contract.currency)
    unit = "cents" if minor == 2 else f"{contract.currency} minor units ({minor} decimal places)"
    amounts = (
        f"whole {unit}"
        if formats.amount_unit == "cents"
        else f"decimal amounts with up to {formats.decimals} places, read as {unit}"
    )
    lines = [
        f"Contract: {contract.name} ({contract.currency}, {day(contract.start)} to "
        f"{day(contract.end)})",
        f"Outcome types: {', '.join(contract.outcomes)}; billable: "
        f"{', '.join(sorted(contract.billable)) or 'none'}.",
        f"Dates: {dates}{zone}.",
        f"Amounts: {amounts}.",
    ]
    counts = {
        "conversations": (
            len(inputs.conversations),
            [c.opened_at for c in inputs.conversations.values()],
        ),
        "events": (len(inputs.events), [e.at for e in inputs.events]),
        "invoice": (len(inputs.lines), [line.billed_at for line in inputs.lines]),
        "reviews": (len(inputs.reviews), []),
    }
    for table, (count, times) in counts.items():
        file = inputs.files.get(table)
        if file is None:
            lines.append(f"{table}: not given")
            continue
        noun = "row" if count == 1 else "rows"
        lines.append(f"{table}: {file}, {count} {noun}{_span(times)}")
        if table == "invoice" and inputs.skipped_zero_amount:
            skipped = inputs.skipped_zero_amount
            rows_word, verb = ("row", "was") if skipped == 1 else ("rows", "were")
            lines.append(
                f"    {skipped:,} more {rows_word} billed nothing and {verb} left out "
                "(invoice.skip_zero_amount)"
            )
        if count == 0 and table in ("events", "reviews"):
            lines.append(
                f"    no rows: the statement will say there were no {table}. If your team "
                "keeps none, leave the file out, so the statement says it could not check."
            )
        sources = inputs.sources.get(table, {})
        optional = optional_columns(table, mapping)
        lines += [
            column_line(table, name, sources.get(name), mapping, optional)
            for name in COLUMNS[table]
        ]
    billed = sum(line.amount_cents for line in inputs.lines)
    lines.append(f"Billed in all: {money(billed, contract.currency)}.")
    if inputs.invoice_total is not None:
        stated = inputs.invoice_total.cents
        if stated == billed:
            lines.append(
                f"Invoice total: {money(stated, contract.currency)}, from "
                f"{inputs.invoice_total.source}; the export adds up to the same."
            )
        else:
            lines.append(
                f"Invoice total: {money(stated, contract.currency)}, from "
                f"{inputs.invoice_total.source}; the export adds up to "
                f"{money(billed, contract.currency)}, a difference of "
                f"{money(abs(stated - billed), contract.currency)}."
            )
    gaps = coverage(inputs)["not_checked"]
    if gaps:
        lines.append("What the statement will say it could not check:")
        for gap in gaps:
            extent = "not checked" if gap["extent"] == "none" else "checked in part"
            lines.append(f"    {gap['check']} ({extent}): {gap['why']}")
    else:
        lines.append("Every check has the records it needs.")
    shifted = zone_warning(inputs)
    if shifted:
        lines.append(shifted)
    lines.append(
        "Every row reads. Nothing is judged yet: fiduciary meter run builds the statement."
    )
    return lines


def zone_warning(inputs: Inputs) -> str | None:
    """A warning when many lines are billed a whole number of hours before the outcome the
    export records: the sign of an invoice and an export counting time in different zones.

    It changes no verdict and is not signed. It says where to look before raising lines
    "outside the contract period" near a month's edge."""
    gaps: Counter[int] = Counter()
    for line in inputs.lines:
        conversation = inputs.conversations.get(line.conversation)
        if conversation is None or conversation.outcome_at is None:
            continue
        seconds = (conversation.outcome_at - line.billed_at).total_seconds()
        hours = round(seconds / 3600)
        if seconds > 0 and hours and abs(seconds - hours * 3600) <= ZONE_SLACK_SECONDS:
            gaps[hours] += 1
    if not gaps:
        return None
    hours, count = max(gaps.items(), key=lambda item: (item[1], -item[0]))
    if count < max(3, len(inputs.lines) // 5):
        return None
    span = "1 hour" if hours == 1 else f"{hours} hours"
    return (
        f"Check first: {count:,} lines are billed exactly {span} before the outcome your "
        "export records. The invoice and your export may count time in different zones: set "
        "dates.timezone in mapping.json, or write each time with its offset."
    )
