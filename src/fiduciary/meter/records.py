"""Reading the buyer's records.

A meter folder holds:

- ``contract.json``: what the contract bills, at what price, and the windows it allows;
- ``conversations.csv``: the helpdesk export, one row per conversation;
- ``events.csv`` (optional): what happened afterwards: reopens, new contacts, refunds,
  escalations, chargebacks;
- ``invoice.csv``: the vendor's billed outcomes, one row per line;
- ``reviews.csv`` (optional): a reviewer's verdicts on sampled lines;
- ``mapping.json`` (optional): how the buyer's own column names, values, dates and amounts
  map to ours;
- ``invoice_total.json`` (optional): the total the vendor's invoice states, which the
  statement holds the line-level export to (0.4.0).

Any table can be ``.json`` instead of ``.csv`` (:mod:`fiduciary.meter.tables`). Every row is
checked as it is read, and a run that finds bad rows stops and lists them all, with the
file, the line and what is wrong, because a statement built on a misread row would be worse
than none.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import Any, Final

from fiduciary import signed
from fiduciary.meter.tables import (
    PLAIN,
    ColumnMap,
    Formats,
    InputError,
    Table,
    _object,
    minor_units,
    parse_amount,
    parse_instant,
    read_table,
    unmarked,
)
from fiduciary.meter.tables import read_mapping as _read_mapping

__all__ = [
    "COLUMNS",
    "ColumnMap",
    "Contract",
    "Conversation",
    "Event",
    "InputError",
    "Inputs",
    "InvoiceTotal",
    "Line",
    "Review",
    "load",
    "read_contract",
    "read_mapping",
]

OUTCOMES: Final = ("resolution", "procedure_handoff", "qualification", "disqualification")
"""The outcome types a contract bills when it names none of its own: Intercom's four. A
contract can declare its own with ``outcomes`` (0.4.0), such as Zendesk's tiers."""
OUTCOME_NAME: Final = re.compile(r"[a-z][a-z0-9_]{0,63}")
EVENT_TYPES: Final = ("reopened", "new_contact", "refund", "escalation", "chargeback")
CONTRADICTING: Final = ("refund", "escalation", "chargeback")
REVIEW_VERDICTS: Final = ("confirmed", "contradicted")

FILES: Final = (
    "contract.json",
    "conversations.csv",
    "events.csv",
    "invoice.csv",
    "reviews.csv",
    "mapping.json",
    "invoice_total.json",
)
REQUIRED: Final = frozenset({"contract.json", "conversations.csv", "invoice.csv"})
JSON_FILES: Final = ("conversations.json", "events.json", "invoice.json", "reviews.json")
"""A table's JSON form, read when it is there instead of its CSV (0.2.0)."""

COLUMNS: Final[Mapping[str, tuple[str, ...]]] = {
    "conversations": (
        "conversation_id",
        "customer_id",
        "opened_at",
        "outcome",
        "outcome_at",
        "confirmed",
        "human_requested",
    ),
    "events": ("event_id", "conversation_id", "customer_id", "type", "at"),
    "invoice": ("line_id", "conversation_id", "outcome", "billed_at", "amount_cents"),
    "reviews": ("line_id", "verdict", "reviewer", "note"),
}
OPTIONAL_COLUMNS: Final[Mapping[str, frozenset[str]]] = {
    "conversations": frozenset({"confirmed", "human_requested"}),
    "events": frozenset({"conversation_id"}),
    "invoice": frozenset(),
    "reviews": frozenset({"note"}),
}

IDENTIFIER: Final = re.compile(r"[^\x00-\x1f\x7f]{1,200}")
NOTE: Final = re.compile(r"[^\x00-\x08\x0b-\x1f\x7f]{0,2000}")
CURRENCY: Final = re.compile(r"[A-Z]{3}")
TRUE: Final = frozenset({"yes", "y", "true", "1"})
FALSE: Final = frozenset({"no", "n", "false", "0", ""})
MAX_HOURS: Final = 24 * 366


@dataclass(frozen=True)
class Contract:
    """The terms the meter holds the invoice to."""

    name: str
    start: datetime
    end: datetime
    currency: str
    prices: Mapping[str, int]
    billable: frozenset[str]
    assumed_billable: bool
    one_per_conversation: bool
    reopen_hours: int
    repeat_contact_hours: int
    contradicting: frozenset[str]
    contradiction_hours: int
    human_request_billable: bool
    sample_per_10000: int
    sample_seed: str
    document: Mapping[str, Any]
    """The contract exactly as read, for its digest."""
    outcomes: tuple[str, ...] = OUTCOMES
    """Every outcome type this contract names, billable or not (0.4.0)."""
    assumable: frozenset[str] = frozenset({"resolution"})
    """Outcome types that count as assumed when the customer never confirmed them."""
    vendor: str | None = None
    """Whose bill this is, such as ``zendesk``: it shapes the dispute packet, not the rules."""


@dataclass(frozen=True)
class Conversation:
    id: str
    customer: str
    opened_at: datetime
    outcome: str | None
    outcome_at: datetime | None
    confirmed: bool | None
    """``None`` when the export has no such column: unknown, never read as no (0.4.0)."""
    human_requested: bool | None


@dataclass(frozen=True)
class Event:
    id: str
    conversation: str | None
    customer: str
    type: str
    at: datetime


@dataclass(frozen=True)
class Line:
    id: str
    conversation: str
    outcome: str
    billed_at: datetime
    amount_cents: int
    position: int
    """Where the line sits in the invoice, from 0."""


@dataclass(frozen=True)
class Review:
    line: str
    verdict: str
    reviewer: str
    note: str


@dataclass(frozen=True)
class InvoiceTotal:
    """What the vendor's invoice says the period cost, to hold the line-level export to."""

    cents: int
    source: str
    """``invoice_total.json``, or ``run option`` when given to ``fiduciary meter run``."""
    note: str = ""


@dataclass(frozen=True)
class Inputs:
    """Everything one statement is built from."""

    contract: Contract
    conversations: Mapping[str, Conversation]
    events: tuple[Event, ...]
    lines: tuple[Line, ...]
    reviews: Mapping[str, Review]
    digests: Mapping[str, str | None]
    """Each input file's SHA-256, or ``None`` for an optional file that is absent. A JSON
    table is listed under its own name, beside its CSV name's ``None``."""
    files: Mapping[str, str] = field(default_factory=dict)
    """Each table, and the file it was read from (0.2.0)."""
    headers: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    """Each table's columns, as the file names them."""
    mapping: ColumnMap = field(default_factory=ColumnMap)
    sources: Mapping[str, Mapping[str, str | None]] = field(default_factory=dict)
    """For each table read, each meter column and the file's column it came from (0.4.0)."""
    skipped_zero_amount: int = 0
    """Invoice rows that billed nothing and were left out (``invoice.skip_zero_amount``)."""
    invoice_total: InvoiceTotal | None = None


# -- small readers -------------------------------------------------------------------------


def _identifier(text: str, where: str, what: str) -> str:
    if not IDENTIFIER.fullmatch(text):
        raise InputError(f"{where}: {what} is empty, too long or holds a control character")
    return text


def _instant(text: str, where: str, what: str, formats: Formats = PLAIN) -> datetime:
    return parse_instant(text, where, what, formats)


def _boolean(text: str, where: str, what: str, mapping: ColumnMap | None = None) -> bool:
    if mapping is not None:
        text = mapping.value(what, text)
    lowered = text.lower()
    if lowered in TRUE:
        return True
    if lowered in FALSE:
        return False
    raise InputError(f"{where}: {what} {text!r} is not yes or no")


def _outcome(
    text: str, where: str, mapping: ColumnMap, allow_none: bool, outcomes: tuple[str, ...]
) -> str | None:
    value = mapping.value("outcome", text)
    if value in outcomes:
        return value
    if allow_none and value in ("", "none"):
        return None
    allowed = ", ".join(outcomes) + (" or none" if allow_none else "")
    hint = "" if text == value else f" (mapped to {value!r})"
    raise InputError(
        f"{where}: outcome {text!r}{hint} is not one of {allowed}. Name it in the contract's "
        "outcomes, or map it under values.outcome in mapping.json."
    )


# -- the files -----------------------------------------------------------------------------


def _hours(value: Any, where: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 0 < value <= MAX_HOURS:
        raise InputError(f"{where}: must be a whole number of hours from 1 to {MAX_HOURS}")
    return value


def _flag(value: Any, where: str) -> bool:
    if not isinstance(value, bool):
        raise InputError(f"{where}: must be true or false")
    return value


def read_contract(path: Path) -> Contract:
    """The contract in ``path``.

    :raises InputError: if a field is missing, unknown or out of range.
    """
    try:
        document = signed.parse(path.read_bytes())
    except signed.FormatError as exc:
        raise InputError(f"contract.json: {exc}") from exc
    names = {
        "name",
        "period",
        "currency",
        "price_cents",
        "billable",
        "assumed_billable",
        "one_per_conversation",
        "reopen_window_hours",
        "repeat_contact_window_hours",
        "contradicting_events",
        "contradiction_window_hours",
        "human_request_billable",
        "sample",
    }
    data = _object(document, "contract.json", names, {"note", "outcomes", "assumable", "vendor"})
    outcomes = data.get("outcomes", list(OUTCOMES))
    if (
        not isinstance(outcomes, list)
        or not outcomes
        or not all(isinstance(k, str) and OUTCOME_NAME.fullmatch(k) for k in outcomes)
        or len(set(outcomes)) != len(outcomes)
    ):
        raise InputError(
            "contract.json: outcomes must list distinct outcome names in lower case, such as "
            "verified_resolution"
        )
    named = tuple(outcomes)
    name = data["name"]
    if not isinstance(name, str) or not IDENTIFIER.fullmatch(name):
        raise InputError("contract.json: name must be a short line of text")
    period = _object(data["period"], "contract.json period", {"start", "end"})
    start = _instant(str(period["start"]), "contract.json", "period.start")
    end = _instant(str(period["end"]), "contract.json", "period.end")
    if end <= start:
        raise InputError("contract.json: period.end must come after period.start")
    currency = data["currency"]
    if not isinstance(currency, str) or not CURRENCY.fullmatch(currency):
        raise InputError("contract.json: currency must be three capital letters, such as USD")
    prices = data["price_cents"]
    if not isinstance(prices, dict) or not prices:
        raise InputError("contract.json: price_cents must map outcome types to cents")
    for kind, cents in prices.items():
        if kind not in named:
            raise InputError(f"contract.json: price_cents has unknown outcome type {kind!r}")
        if not isinstance(cents, int) or isinstance(cents, bool) or cents < 0:
            raise InputError(f"contract.json: price_cents.{kind} must be whole cents")
    billable = data["billable"]
    if not isinstance(billable, list) or not all(kind in named for kind in billable):
        raise InputError(f"contract.json: billable must list types from {', '.join(named)}")
    assumable = data.get("assumable", ["resolution"] if "resolution" in named else [])
    if not isinstance(assumable, list) or not all(kind in named for kind in assumable):
        raise InputError(f"contract.json: assumable must list types from {', '.join(named)}")
    vendor = data.get("vendor")
    if vendor is not None and (not isinstance(vendor, str) or not OUTCOME_NAME.fullmatch(vendor)):
        raise InputError(
            "contract.json: vendor must be a short name in lower case, such as zendesk"
        )
    unpriced = [kind for kind in billable if kind not in prices]
    if unpriced:
        raise InputError(f"contract.json: no price for billable type {', '.join(unpriced)}")
    contradicting = data["contradicting_events"]
    if not isinstance(contradicting, list) or not all(
        kind in CONTRADICTING for kind in contradicting
    ):
        raise InputError(
            f"contract.json: contradicting_events must list types from {', '.join(CONTRADICTING)}"
        )
    sample = _object(data["sample"], "contract.json sample", {"per_10000", "seed"})
    rate = sample["per_10000"]
    if not isinstance(rate, int) or isinstance(rate, bool) or not 0 <= rate <= 10_000:
        raise InputError("contract.json: sample.per_10000 must be a whole number from 0 to 10000")
    seed = sample["seed"]
    if not isinstance(seed, str) or not IDENTIFIER.fullmatch(seed):
        raise InputError("contract.json: sample.seed must be a short line of text")
    note = data.get("note", "")
    if not isinstance(note, str) or not NOTE.fullmatch(note):
        raise InputError("contract.json: note must be text")
    return Contract(
        name=name,
        start=start,
        end=end,
        currency=currency,
        prices=dict(prices),
        billable=frozenset(billable),
        assumed_billable=_flag(data["assumed_billable"], "contract.json assumed_billable"),
        one_per_conversation=_flag(
            data["one_per_conversation"], "contract.json one_per_conversation"
        ),
        reopen_hours=_hours(data["reopen_window_hours"], "contract.json reopen_window_hours"),
        repeat_contact_hours=_hours(
            data["repeat_contact_window_hours"], "contract.json repeat_contact_window_hours"
        ),
        contradicting=frozenset(contradicting),
        contradiction_hours=_hours(
            data["contradiction_window_hours"], "contract.json contradiction_window_hours"
        ),
        human_request_billable=_flag(
            data["human_request_billable"], "contract.json human_request_billable"
        ),
        sample_per_10000=rate,
        sample_seed=seed,
        document=document,
        outcomes=named,
        assumable=frozenset(assumable),
        vendor=vendor,
    )


def read_mapping(path: Path) -> ColumnMap:
    """The column, value and format mapping in ``path``."""
    return _read_mapping(path, COLUMNS)


def optional_columns(table: str, mapping: ColumnMap) -> frozenset[str]:
    """The meter columns a table may lack, given the mapping."""
    extra = {"line_id"} if table == "invoice" and mapping.line_ids == "per_conversation" else set()
    return OPTIONAL_COLUMNS[table] | extra


def _table(folder: Path, table: str, mapping: ColumnMap) -> Table | None:
    return read_table(folder, table, COLUMNS[table], optional_columns(table, mapping), mapping)


def _total_formats(formats: Formats) -> Formats:
    decimals = formats.decimals if formats.amount_unit == "decimal" else formats.minor
    return Formats(amount_unit="decimal", decimals=decimals, minor=formats.minor)


def read_invoice_total(path: Path, contract: Contract, formats: Formats) -> InvoiceTotal:
    """The stated invoice total in ``path``: ``{"total": "1234.56", "currency": "USD"}``,
    with an optional ``source`` saying where the figure came from."""
    try:
        document = signed.parse(path.read_bytes())
    except signed.FormatError as exc:
        raise InputError(f"invoice_total.json: {exc}") from exc
    data = _object(document, "invoice_total.json", {"total", "currency"}, {"source"})
    if data["currency"] != contract.currency:
        raise InputError(
            f"invoice_total.json: currency {data['currency']!r} is not the contract's "
            f"{contract.currency}"
        )
    if not isinstance(data["total"], str):
        raise InputError('invoice_total.json: total must be text, such as "1234.56"')
    formats = replace(formats, minor=minor_units(contract.currency))
    cents = parse_amount(data["total"], "invoice_total.json", "total", _total_formats(formats))
    note = data.get("source", "")
    if not isinstance(note, str) or not NOTE.fullmatch(note):
        raise InputError("invoice_total.json: source must be text")
    return InvoiceTotal(cents, "invoice_total.json", note)


def load(folder: Path, billed_total: str | int | None = None) -> Inputs:
    """Read a meter folder.

    ``billed_total`` is the invoice's stated total when no ``invoice_total.json`` gives it:
    text in the currency's units as ``fiduciary meter run --billed-total`` takes it, or whole cents
    when a statement that recorded it is checked again.

    :raises InputError: on a problem with a file's structure, or listing every bad row.
    """
    if not folder.is_dir():
        raise InputError(f"{folder} is not a folder")
    present = {name: (folder / name).is_file() for name in (*FILES, *JSON_FILES)}
    missing = sorted(
        name
        for name in REQUIRED
        if not present[name] and not present.get(name.replace(".csv", ".json"), False)
    )
    if missing:
        raise InputError(f"{folder}: missing {', '.join(missing)} (or its .json form)")
    digests = {
        name: (signed.file_digest(folder / name) if present[name] else None) for name in FILES
    }
    digests.update(
        {name: signed.file_digest(folder / name) for name in JSON_FILES if present[name]}
    )
    mapping = read_mapping(folder / "mapping.json") if present["mapping.json"] else ColumnMap()
    contract = read_contract(folder / "contract.json")
    formats = replace(mapping.formats, minor=minor_units(contract.currency))
    invoice_total: InvoiceTotal | None = None
    if present["invoice_total.json"]:
        if billed_total is not None:
            raise InputError(
                f"{folder}: invoice_total.json states the invoice total already; give it once"
            )
        invoice_total = read_invoice_total(folder / "invoice_total.json", contract, formats)
    elif isinstance(billed_total, int):
        invoice_total = InvoiceTotal(billed_total, "run option")
    elif billed_total is not None:
        cents = parse_amount(billed_total, "--billed-total", "total", _total_formats(formats))
        invoice_total = InvoiceTotal(cents, "run option")
    problems: list[str] = []
    files: dict[str, str] = {}
    headers: dict[str, tuple[str, ...]] = {}
    sources: dict[str, dict[str, str | None]] = {}

    def rows(table: str) -> tuple[tuple[str, dict[str, str]], ...]:
        try:
            found = _table(folder, table, mapping)
        except InputError as exc:
            problems.extend(exc.problems)
            return ()
        if found is None:
            return ()
        files[table] = found.file
        headers[table] = found.header
        sources[table] = dict(found.sources)
        return found.rows

    conversations: dict[str, Conversation] = {}
    for where, row in rows("conversations"):
        try:
            cid = _identifier(row["conversation_id"], where, "conversation_id")
            if cid in conversations:
                raise InputError(f"{where}: conversation {cid} appears twice")
            outcome = _outcome(row["outcome"], where, mapping, True, contract.outcomes)
            opened = _instant(row["opened_at"], where, "opened_at", formats)
            outcome_at = None
            if outcome is not None:
                if not row["outcome_at"]:
                    raise InputError(f"{where}: outcome {outcome} has no outcome_at")
                outcome_at = _instant(row["outcome_at"], where, "outcome_at", formats)
                if outcome_at < opened:
                    raise InputError(
                        f"{where}: outcome_at {row['outcome_at']!r} comes before opened_at "
                        f"{row['opened_at']!r}"
                    )
            conversations[cid] = Conversation(
                id=cid,
                customer=_identifier(row["customer_id"], where, "customer_id"),
                opened_at=opened,
                outcome=outcome,
                outcome_at=outcome_at,
                confirmed=None
                if sources["conversations"].get("confirmed") is None
                else _boolean(row["confirmed"], where, "confirmed", mapping),
                human_requested=None
                if sources["conversations"].get("human_requested") is None
                else _boolean(row["human_requested"], where, "human_requested", mapping),
            )
        except InputError as exc:
            problems.extend(exc.problems)

    events: list[Event] = []
    seen_events: set[str] = set()
    for where, row in rows("events"):
        try:
            eid = _identifier(row["event_id"], where, "event_id")
            if eid in seen_events:
                raise InputError(f"{where}: event {eid} appears twice")
            seen_events.add(eid)
            kind = mapping.value("type", row["type"])
            if kind not in EVENT_TYPES:
                raise InputError(
                    f"{where}: type {row['type']!r} is not one of {', '.join(EVENT_TYPES)}"
                )
            conversation = row["conversation_id"] or None
            if conversation is not None:
                _identifier(conversation, where, "conversation_id")
            events.append(
                Event(
                    id=eid,
                    conversation=conversation,
                    customer=_identifier(row["customer_id"], where, "customer_id"),
                    type=kind,
                    at=_instant(row["at"], where, "at", formats),
                )
            )
        except InputError as exc:
            problems.extend(exc.problems)

    lines: list[Line] = []
    seen_lines: set[str] = set()
    charges: dict[str, int] = {}
    skipped = 0
    for where, row in rows("invoice"):
        try:
            amount = parse_amount(row["amount_cents"], where, "amount", formats)
            if amount == 0 and mapping.skip_zero_amount:
                skipped += 1
                continue
            conversation = _identifier(row["conversation_id"], where, "conversation_id")
            if mapping.line_ids == "per_conversation":
                charges[conversation] = charges.get(conversation, 0) + 1
                count = charges[conversation]
                lid = conversation if count == 1 else f"{conversation}#{count}"
            else:
                lid = _identifier(row["line_id"], where, "line_id")
            if lid in seen_lines:
                raise InputError(f"{where}: line {lid} appears twice")
            seen_lines.add(lid)
            billed = _outcome(row["outcome"], where, mapping, False, contract.outcomes)
            assert billed is not None
            lines.append(
                Line(
                    id=lid,
                    conversation=conversation,
                    outcome=billed,
                    billed_at=_instant(row["billed_at"], where, "billed_at", formats),
                    amount_cents=amount,
                    position=len(lines),
                )
            )
        except InputError as exc:
            problems.extend(exc.problems)

    reviews: dict[str, Review] = {}
    for where, row in rows("reviews"):
        try:
            lid = _identifier(row["line_id"], where, "line_id")
            if lid not in seen_lines and unmarked(lid) in seen_lines:
                lid = unmarked(lid)
            if lid not in seen_lines:
                raise InputError(f"{where}: line {lid} is not on the invoice")
            if lid in reviews:
                raise InputError(f"{where}: line {lid} is reviewed twice")
            verdict = row["verdict"].lower()
            if verdict not in REVIEW_VERDICTS:
                raise InputError(
                    f"{where}: verdict {row['verdict']!r} is not confirmed or contradicted"
                )
            note = row["note"]
            if not NOTE.fullmatch(note):
                raise InputError(f"{where}: note holds a control character or is too long")
            reviews[lid] = Review(
                line=lid,
                verdict=verdict,
                reviewer=_identifier(row["reviewer"], where, "reviewer"),
                note=note,
            )
        except InputError as exc:
            problems.extend(exc.problems)

    if problems:
        raise InputError(problems)
    return Inputs(
        contract=contract,
        conversations=conversations,
        events=tuple(events),
        lines=tuple(lines),
        reviews=reviews,
        digests=digests,
        files=files,
        headers=headers,
        mapping=mapping,
        sources=sources,
        skipped_zero_amount=skipped,
        invoice_total=invoice_total,
    )
