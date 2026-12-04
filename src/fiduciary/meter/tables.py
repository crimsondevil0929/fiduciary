"""Reading the buyer's tables: CSV or JSON, in their own column names, dates and amounts.

Real exports differ from the meter's sample folders in four ways, and each is handled here
so the rules never see a guessed value:

- **Format.** Each table is ``<table>.csv`` or ``<table>.json`` (an array of objects, or an
  object holding one such array). Not both.
- **Column names and values.** ``mapping.json`` renames columns and translates values, as
  before.
- **Dates.** ISO 8601 by default. ``mapping.json`` can give a ``strptime`` format, and a
  time zone for times written without one. A local time the clocks skipped, or one they
  passed twice, is refused rather than guessed.
- **Amounts.** Whole cents by default, or decimal amounts in the currency's units with at
  most a set number of decimal places. A currency symbol, a thousands separator or a minus
  sign is refused with a message that says which.

Every row is checked. A run stops on the first problem with the structure of a file (a
missing column, a duplicated header), and otherwise lists every bad row it found, up to
:data:`MAX_PROBLEMS`, so one pass over an export finds them all.
"""

from __future__ import annotations

import csv
import difflib
import io
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from decimal import Decimal
from pathlib import Path
from typing import Any, Final
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fiduciary import signed

MAX_PROBLEMS: Final = 25
"""How many bad rows one error message lists before it counts the rest."""

EARLIEST_YEAR: Final = 2000
LATEST_YEAR: Final = 2100
"""A date outside these years is taken for a misread column, not a real time."""

DELIMITERS: Final = (",", ";", "\t", "|")
CURRENCY_SIGNS: Final = frozenset("$€£¥₹¢")
OFFSET: Final = re.compile(r"([+-])(\d\d):?(\d\d)")
CENTS: Final = re.compile(r"0|[1-9][0-9]{0,12}")
MINOR_UNITS: Final[Mapping[str, int]] = {
    **dict.fromkeys(
        (
            *("BIF", "CLP", "DJF", "GNF", "ISK", "JPY", "KMF", "KRW", "PYG", "RWF", "UGX"),
            *("UYI", "VND", "VUV", "XAF", "XOF", "XPF"),
        ),
        0,
    ),
    **dict.fromkeys(("BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND"), 3),
    **dict.fromkeys(("CLF", "UYW"), 4),
}
"""ISO 4217 currencies whose smallest unit is not a hundredth. Every other code has two places."""


class InputError(ValueError):
    """Records the meter cannot read: each problem with its file, row and field."""

    def __init__(self, problems: str | Sequence[str]) -> None:
        self.problems: tuple[str, ...] = (
            (problems,) if isinstance(problems, str) else tuple(problems)
        )
        shown = list(self.problems[:MAX_PROBLEMS])
        if len(self.problems) > MAX_PROBLEMS:
            shown.append(f"... and {len(self.problems) - MAX_PROBLEMS} more")
        super().__init__("\n".join(shown))


@dataclass(frozen=True)
class Formats:
    """How the buyer's export writes dates and amounts."""

    date_format: str | None = None
    """A ``strptime`` format, or ``None`` for ISO 8601."""
    zone: tzinfo | None = None
    """The time zone of times written without one, or ``None`` to refuse them."""
    zone_name: str = ""
    amount_unit: str = "cents"
    """``cents`` (whole minor units) or ``decimal`` (currency units, such as 12.50)."""
    decimals: int = 2
    """Decimal places a ``decimal`` amount may have."""
    minor: int = 2
    """Decimal places of the contract currency's smallest unit, which every amount is counted
    in: 2 for USD, 0 for JPY, 3 for KWD. :func:`minor_units` gives it for a currency."""
    delimiter: str = ","
    """The CSV delimiter of every table that does not name its own."""


PLAIN: Final = Formats()
"""ISO 8601 times with their zone, and whole cents: what the meter reads with no mapping."""


LINE_IDS: Final = ("column", "per_conversation")
"""Where an invoice line's id comes from: its own column, or its conversation (0.4.0)."""
VALUE_KINDS: Final = ("outcome", "type", "confirmed", "human_requested")
SHARED_SOURCES: Final = frozenset({"line_id", "conversation_id"})
"""Meter columns that may read the same column of the buyer's file: a vendor's usage export
bills one line per ticket, so its ticket id is both."""


@dataclass(frozen=True)
class ColumnMap:
    """The buyer's column names, values and formats, translated to the meter's."""

    columns: Mapping[str, Mapping[str, tuple[str, ...]]] = field(default_factory=dict)
    """For each table and meter column, the buyer's column names to try, in order (0.4.0)."""
    values: Mapping[str, Mapping[str, str]] = field(default_factory=dict)
    formats: Formats = PLAIN
    delimiters: Mapping[str, str] = field(default_factory=dict)
    """A table's own CSV delimiter, where it differs from the others."""
    skip_zero_amount: bool = False
    """Leave invoice rows that bill nothing out of the lines, and count them (0.4.0)."""
    line_ids: str = "column"
    """``column``, or ``per_conversation``: a line's id is its conversation's, and a second
    charge for the same conversation gets ``#2`` (0.4.0)."""

    def delimiter(self, table: str) -> str:
        return self.delimiters.get(table, self.formats.delimiter)

    def candidates(self, table: str, name: str) -> tuple[str, ...]:
        """The buyer's column names to look for, in order."""
        return self.columns.get(table, {}).get(name, (name,))

    def column(self, table: str, name: str) -> str:
        """The first name the mapping gives for a meter column."""
        return self.candidates(table, name)[0]

    def resolve(self, table: str, name: str, header: Sequence[str]) -> str | None:
        """The column of ``header`` that holds a meter column, or ``None``."""
        return next((c for c in self.candidates(table, name) if c in header), None)

    def value(self, kind: str, text: str) -> str:
        return self.values.get(kind, {}).get(text, text)


@dataclass(frozen=True)
class Table:
    """One table as read: the file it came from, its columns and its rows."""

    file: str
    header: tuple[str, ...]
    rows: tuple[tuple[str, dict[str, str]], ...]
    """Each row as ``(where, values)``, with values under the meter's column names."""
    sources: Mapping[str, str | None] = field(default_factory=dict)
    """Each meter column, and the column of the file it was read from (``None``: absent)."""


# -- values ---------------------------------------------------------------------------------


def parse_zone(name: str, where: str) -> tzinfo:
    """A time zone: ``UTC``, ``Z``, an offset such as ``+02:00``, or an IANA name."""
    if name in ("UTC", "Z"):
        return UTC
    found = OFFSET.fullmatch(name)
    if found:
        sign, hours, minutes = found.groups()
        delta = timedelta(hours=int(hours), minutes=int(minutes))
        if delta > timedelta(hours=14):
            raise InputError(f"{where}: offset {name!r} is more than 14 hours")
        return timezone(-delta if sign == "-" else delta)
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise InputError(
            f"{where}: time zone {name!r} is not UTC, an offset such as +02:00, or a known "
            "zone name such as Europe/Berlin"
        ) from exc


def _localize(naive: datetime, zone: tzinfo, where: str, what: str, text: str) -> datetime:
    """``naive`` read in ``zone``, refusing a local time that did not happen or happened twice."""
    early = naive.replace(tzinfo=zone, fold=0)
    late = naive.replace(tzinfo=zone, fold=1)
    if early.utcoffset() != late.utcoffset():
        if early.astimezone(UTC).astimezone(zone).replace(tzinfo=None) != naive:
            raise InputError(
                f"{where}: {what} {text!r} did not happen in {zone}: the clocks skipped that "
                "hour. Export the time with its offset."
            )
        raise InputError(
            f"{where}: {what} {text!r} happened twice in {zone}, when the clocks went back. "
            "Export the time with its offset."
        )
    return early


def parse_instant(text: str, where: str, what: str, formats: Formats = PLAIN) -> datetime:
    """A moment in UTC from a date and time as the export writes it."""
    text = text.strip()
    if not text:
        raise InputError(f"{where}: {what} is empty")
    if formats.date_format is None:
        try:
            moment = datetime.fromisoformat(text)
        except ValueError as exc:
            raise InputError(
                f"{where}: {what} {text!r} is not an ISO 8601 time such as "
                "2026-10-05T14:30:00Z. If the export writes dates another way, set "
                "dates.format in mapping.json."
            ) from exc
    else:
        try:
            moment = datetime.strptime(text, formats.date_format)
        except ValueError as exc:
            raise InputError(
                f"{where}: {what} {text!r} does not match the date format "
                f"{formats.date_format!r} in mapping.json"
            ) from exc
    if not EARLIEST_YEAR <= moment.year <= LATEST_YEAR:
        raise InputError(
            f"{where}: {what} {text!r} is in the year {moment.year}. Check that the column "
            "holds this date and that the format reads it in the right order."
        )
    if moment.tzinfo is None:
        if formats.zone is None:
            raise InputError(
                f"{where}: {what} {text!r} has no time zone. Add Z or an offset, or set "
                "dates.timezone in mapping.json."
            )
        moment = _localize(moment, formats.zone, where, what, text)
    return moment.astimezone(UTC)


FORMULA_START: Final = ("=", "+", "-", "@", "\t", "\r")
"""What makes a spreadsheet run a cell as a formula instead of showing it."""
PLAIN_NUMBER: Final = re.compile(r"-?[0-9]+(?:\.[0-9]+)?")


def cell(value: object) -> object:
    """``value`` as a spreadsheet shows it and never runs it (0.5.2).

    An id or a note from an export, such as ``=HYPERLINK(...)``, gets a leading ``'``, the
    mark spreadsheets read as "this is text". Numbers, negative ones too, are left alone. The
    signed statement keeps every value exactly; only the CSV files a person opens are marked.
    """
    text = value if isinstance(value, str) else ""
    if text.startswith(FORMULA_START) and not PLAIN_NUMBER.fullmatch(text):
        return "'" + text
    return value


def unmarked(text: str) -> str:
    """``text`` without the mark :func:`cell` added, for an id read back from such a file."""
    return text[1:] if text.startswith("'") and text[1:].startswith(FORMULA_START) else text


class CsvOut:
    """A CSV writer for files a person opens in a spreadsheet: every cell goes through
    :func:`cell`."""

    def __init__(self, buffer: io.StringIO) -> None:
        self._writer = csv.writer(buffer, lineterminator="\n")

    def writerow(self, row: Sequence[object]) -> None:
        self._writer.writerow([cell(value) for value in row])


def minor_units(currency: str) -> int:
    """Decimal places of ``currency``'s smallest unit."""
    return MINOR_UNITS.get(currency, 2)


def price_formats(currency: str) -> Formats:
    """How a price typed as a decimal amount, such as 1.50, is read for ``currency``."""
    minor = minor_units(currency)
    return Formats(amount_unit="decimal", decimals=max(2, minor), minor=minor)


def parse_amount(text: str, where: str, what: str, formats: Formats = PLAIN) -> int:
    """An amount in whole minor units (cents for USD), from minor units or a decimal amount.

    ``formats.decimals`` bounds how many decimal places a decimal amount may show;
    ``formats.minor`` scales it to the currency's smallest unit, so ``1.500`` is 150 cents."""
    text = text.strip()
    if not text:
        raise InputError(f"{where}: {what} is empty")
    coded = text[:3].isalpha() and any(c.isdigit() for c in text)
    if text[0] in CURRENCY_SIGNS or text[-1] in CURRENCY_SIGNS or coded:
        raise InputError(f"{where}: {what} {text!r} has a currency sign or code; export the number")
    if text.startswith(("-", "(")):
        raise InputError(f"{where}: {what} {text!r} is negative; an invoice line is a charge")
    if "," in text or " " in text or "'" in text:
        raise InputError(
            f"{where}: {what} {text!r} has a separator in it. Export plain numbers, with a "
            "point for decimals and no thousands separators."
        )
    if formats.amount_unit == "cents":
        if CENTS.fullmatch(text):
            return int(text)
        if re.fullmatch(r"[0-9]+\.[0-9]+", text):
            raise InputError(
                f"{where}: {what} {text!r} looks like an amount in currency units, not cents. "
                'Set amounts.unit to "decimal" in mapping.json.'
            )
        raise InputError(f"{where}: {what} {text!r} is not a whole number of cents")
    places = formats.decimals
    pattern = r"(0|[1-9][0-9]{0,10})" + (rf"(\.[0-9]{{1,{places}}})?" if places else "")
    if re.fullmatch(pattern, text):
        value = Decimal(text).scaleb(formats.minor)
        if value != value.to_integral_value():
            raise InputError(
                f"{where}: {what} {text!r} is smaller than the currency's smallest unit, which "
                f"has {formats.minor} decimal places"
            )
        return int(value)
    if re.fullmatch(r"(0|[1-9][0-9]{0,10})\.[0-9]+", text):
        if not places:
            raise InputError(
                f"{where}: {what} {text!r} has decimal places, and amounts.decimals is 0"
            )
        raise InputError(f"{where}: {what} {text!r} has more than {places} decimal places")
    raise InputError(f"{where}: {what} {text!r} is not a decimal amount such as 12.50")


# -- mapping.json ---------------------------------------------------------------------------


def _object(
    value: Any, where: str, names: set[str], optional: set[str] | frozenset[str] = frozenset()
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise InputError(f"{where}: must be a JSON object")
    missing = names - value.keys()
    extra = value.keys() - names - optional
    if missing:
        raise InputError(f"{where}: missing {', '.join(sorted(missing))}")
    if extra:
        raise InputError(f"{where}: unknown field {', '.join(sorted(extra))}")
    return value


def _date_format(text: Any) -> str:
    where = "mapping.json dates.format"
    if not isinstance(text, str) or not text:
        raise InputError(f"{where}: must be a strptime format such as %d/%m/%Y %H:%M")
    for needed, alternatives in (
        ("day", ("%d", "%j")),
        ("month", ("%m", "%b", "%B", "%j")),
        ("year", ("%Y", "%y")),
    ):
        if not any(code in text for code in alternatives):
            raise InputError(f"{where}: {text!r} has no {needed}")
    sample = datetime(2026, 10, 5, 14, 30, 15)
    try:
        back = datetime.strptime(sample.strftime(text), text)
    except ValueError as exc:
        raise InputError(f"{where}: {text!r} cannot read back a date it writes") from exc
    if back.date() != sample.date():
        raise InputError(f"{where}: {text!r} reads the date back wrong")
    return text


def read_mapping(path: Path, tables: Mapping[str, Sequence[str]]) -> ColumnMap:
    """The column, value and format mapping in ``path``, checked against the meter's tables."""
    try:
        document = signed.parse(path.read_bytes())
    except signed.FormatError as exc:
        raise InputError(f"mapping.json: {exc}") from exc
    sections = {"columns", "values", "dates", "amounts", "csv", "invoice"}
    data = _object(document, "mapping.json", set(), sections)
    raw_columns = _object(data.get("columns", {}), "mapping.json columns", set(), set(tables))
    columns: dict[str, dict[str, tuple[str, ...]]] = {}
    for table, renames in raw_columns.items():
        known = set(tables[table])
        renames = _object(renames, f"mapping.json columns.{table}", set(), known)
        sources: dict[str, str] = {}
        columns[table] = {}
        for name, given in renames.items():
            names = [given] if isinstance(given, str) else given
            if (
                not isinstance(names, list)
                or not 1 <= len(names) <= 20
                or not all(isinstance(n, str) and n.strip() for n in names)
            ):
                raise InputError(
                    f"mapping.json: columns.{table}.{name} must be a column name, or a list of "
                    "up to 20 names to try in order"
                )
            for source in names:
                other = sources.get(source)
                if other is not None and other != name and {other, name} != SHARED_SOURCES:
                    raise InputError(
                        f"mapping.json: columns.{table} reads {source!r} as both {other} and {name}"
                    )
                sources[source] = name
            columns[table][name] = tuple(names)
    values = _object(data.get("values", {}), "mapping.json values", set(), set(VALUE_KINDS))
    for kind, table in values.items():
        if not isinstance(table, dict) or not all(isinstance(v, str) for v in table.values()):
            raise InputError(f"mapping.json: values.{kind} must map text to text")
    dates = _object(data.get("dates", {}), "mapping.json dates", set(), {"format", "timezone"})
    amounts = _object(data.get("amounts", {}), "mapping.json amounts", set(), {"unit", "decimals"})
    options = _object(data.get("csv", {}), "mapping.json csv", set(), {"delimiter", *tables})
    delimiters: dict[str, str] = {}
    for table in tables:
        if table in options:
            own = _object(options[table], f"mapping.json csv.{table}", {"delimiter"})
            if own["delimiter"] not in DELIMITERS:
                raise InputError(
                    f"mapping.json csv.{table}.delimiter: must be a comma, semicolon, tab or bar"
                )
            delimiters[table] = own["delimiter"]
    zone_name = dates.get("timezone", "")
    if not isinstance(zone_name, str):
        raise InputError("mapping.json dates.timezone: must be text")
    unit = amounts.get("unit", "cents")
    if unit not in ("cents", "decimal"):
        raise InputError('mapping.json amounts.unit: must be "cents" or "decimal"')
    decimals = amounts.get("decimals", 2)
    if not isinstance(decimals, int) or isinstance(decimals, bool) or not 0 <= decimals <= 4:
        raise InputError("mapping.json amounts.decimals: must be a whole number from 0 to 4")
    if "decimals" in amounts and unit != "decimal":
        raise InputError('mapping.json amounts.decimals: only applies when unit is "decimal"')
    delimiter = options.get("delimiter", ",")
    if delimiter not in DELIMITERS:
        raise InputError("mapping.json csv.delimiter: must be a comma, semicolon, tab or bar")
    invoice = _object(
        data.get("invoice", {}), "mapping.json invoice", set(), {"skip_zero_amount", "line_ids"}
    )
    skip = invoice.get("skip_zero_amount", False)
    if not isinstance(skip, bool):
        raise InputError("mapping.json invoice.skip_zero_amount: must be true or false")
    line_ids = invoice.get("line_ids", "column")
    if line_ids not in LINE_IDS:
        raise InputError('mapping.json invoice.line_ids: must be "column" or "per_conversation"')
    formats = Formats(
        date_format=_date_format(dates["format"]) if "format" in dates else None,
        zone=parse_zone(zone_name, "mapping.json dates.timezone") if zone_name else None,
        zone_name=zone_name,
        amount_unit=unit,
        decimals=decimals,
        delimiter=delimiter,
    )
    return ColumnMap(
        columns=columns,
        values=values,
        formats=formats,
        delimiters=delimiters,
        skip_zero_amount=skip,
        line_ids=line_ids,
    )


# -- the tables ----------------------------------------------------------------------------


def _missing_column(
    file: str, table: str, wanted: Sequence[str], name: str, header: Sequence[str]
) -> InputError:
    close = next(
        (hit for c in wanted for hit in difflib.get_close_matches(c, header, n=1, cutoff=0.6)),
        None,
    )
    hint = f" Did you mean {close!r}?" if close else ""
    listed = ", ".join(repr(h) for h in header[:20]) + (", ..." if len(header) > 20 else "")
    looked = (
        f"no column {wanted[0]!r}"
        if len(wanted) == 1
        else "none of the columns " + ", ".join(repr(c) for c in wanted)
    )
    return InputError(
        f"{file}: {looked}, which the meter reads as {name}.{hint} The file has "
        f"{listed}. Map your column to {name} under columns.{table} in mapping.json."
    )


def _sources(
    file: str,
    table: str,
    columns: Sequence[str],
    optional: frozenset[str],
    mapping: ColumnMap,
    header: Sequence[str],
) -> dict[str, str | None]:
    found: dict[str, str | None] = {}
    for name in columns:
        found[name] = mapping.resolve(table, name, header)
        if found[name] is None and name not in optional:
            raise _missing_column(file, table, mapping.candidates(table, name), name, header)
    return found


def _decode(path: Path) -> str:
    try:
        return path.read_bytes().decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise InputError(
            f"{path.name}: is not UTF-8 text (byte {exc.start}). Save or export it as UTF-8."
        ) from exc


def _csv(
    path: Path, table: str, columns: Sequence[str], optional: frozenset[str], mapping: ColumnMap
) -> Table:
    file = path.name
    delimiter = mapping.delimiter(table)
    reader = csv.reader(io.StringIO(_decode(path), newline=""), delimiter=delimiter, strict=True)
    try:
        raw_header = next(reader, None)
        if raw_header is None:
            raise InputError(f"{file}: is empty; it needs a header row")
        header = [name.strip() for name in raw_header]
        if any(not name for name in header):
            raise InputError(f"{file}: the header has a column with no name")
        doubled = sorted({name for name in header if header.count(name) > 1})
        if doubled:
            raise InputError(f"{file}: the header has {', '.join(doubled)} more than once")
        if len(header) == 1:
            for other in DELIMITERS:
                if other != delimiter and other in header[0]:
                    shown = "tab" if other == "\t" else repr(other)
                    raise InputError(
                        f"{file}: the header is one column holding {shown}. If the file uses "
                        f"it to separate columns, set csv.{table}.delimiter (or csv.delimiter, "
                        "for every table) in mapping.json."
                    )
        sources = _sources(file, table, columns, optional, mapping, header)
        index = {name: header.index(name) for name in header}
        rows: list[tuple[str, dict[str, str]]] = []
        problems: list[str] = []
        for record in reader:
            where = f"{file} line {reader.line_num}"
            if not any(cell.strip() for cell in record):
                continue
            if [cell.strip() for cell in record] == header:
                problems.append(
                    f"{where}: repeats the header row, as two exports pasted into one file do. "
                    "Delete that row, and check that the two exports do not overlap."
                )
                continue
            if len(record) != len(header):
                problems.append(
                    f"{where}: has {len(record)} fields where the header has {len(header)}. "
                    "Look for a stray delimiter or an unquoted field."
                )
                continue
            values = {}
            for name in columns:
                source = sources[name]
                values[name] = "" if source is None else record[index[source]].strip()
            rows.append((where, values))
    except csv.Error as exc:
        raise InputError(f"{file} line {reader.line_num}: {exc}") from exc
    if problems:
        raise InputError(problems)
    return Table(file=file, header=tuple(header), rows=tuple(rows), sources=sources)


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [key for key, _ in pairs]
    doubled = sorted({key for key in keys if keys.count(key) > 1})
    if doubled:
        raise ValueError(f"a record has {', '.join(doubled)} more than once")
    return dict(pairs)


def _constant(name: str) -> Any:
    raise ValueError(f"{name} is not a number")


def _cell(value: Any) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    return None


def _json(
    path: Path, table: str, columns: Sequence[str], optional: frozenset[str], mapping: ColumnMap
) -> Table:
    file = path.name
    try:
        document = json.loads(
            _decode(path),
            object_pairs_hook=_no_duplicates,
            parse_float=str,
            parse_int=str,
            parse_constant=_constant,
        )
    except ValueError as exc:
        raise InputError(f"{file}: is not valid JSON: {exc}") from exc
    if isinstance(document, dict) and len(document) == 1:
        (document,) = document.values()
    if not isinstance(document, list):
        raise InputError(
            f"{file}: must be an array of records, or an object holding one array of records"
        )
    header: list[str] = []
    for record in document:
        if isinstance(record, dict):
            header += [key for key in record if key not in header]
    sources = _sources(file, table, columns, optional, mapping, header)
    rows: list[tuple[str, dict[str, str]]] = []
    problems: list[str] = []
    for number, record in enumerate(document, 1):
        where = f"{file} record {number}"
        if not isinstance(record, dict):
            problems.append(f"{where}: is not an object")
            continue
        values = {}
        for name in columns:
            source = sources[name]
            if source is None or source not in record:
                if name not in optional:
                    problems.append(f"{where}: has no field {source!r} ({name})")
                    break
                values[name] = ""
                continue
            cell = _cell(record[source])
            if cell is None:
                problems.append(f"{where}: field {source!r} holds a list or an object, not a value")
                break
            values[name] = cell
        else:
            rows.append((where, values))
    if problems:
        raise InputError(problems)
    return Table(file=file, header=tuple(header), rows=tuple(rows), sources=sources)


def read_table(
    folder: Path,
    table: str,
    columns: Sequence[str],
    optional: frozenset[str],
    mapping: ColumnMap,
) -> Table | None:
    """``<table>.csv`` or ``<table>.json`` in ``folder``, or ``None`` when neither is there.

    :raises InputError: on a structural problem, or listing every bad row.
    """
    as_csv, as_json = folder / f"{table}.csv", folder / f"{table}.json"
    if as_csv.is_file() and as_json.is_file():
        raise InputError(f"{folder}: holds both {table}.csv and {table}.json; keep one")
    if as_csv.is_file():
        return _csv(as_csv, table, columns, optional, mapping)
    if as_json.is_file():
        return _json(as_json, table, columns, optional, mapping)
    return None


@dataclass(frozen=True)
class HeaderMatch:
    """How one table's header meets the mapping, read without reading a single row (0.4.0)."""

    table: str
    file: str | None
    """The file that holds the table, or ``None`` when neither form is there."""
    header: tuple[str, ...] = ()
    sources: Mapping[str, str | None] = field(default_factory=dict)
    """Each meter column, and the column of the file that holds it (``None``: none does)."""
    missing: tuple[str, ...] = ()
    """Meter columns the table must have and the file lacks."""
    problem: str | None = None
    """Why the header could not be read, when it could not."""


def _header(path: Path, delimiter: str) -> list[str]:
    if path.suffix == ".csv":
        reader = csv.reader(io.StringIO(_decode(path), newline=""), delimiter=delimiter)
        return [name.strip() for name in next(reader, [])]
    try:
        document = json.loads(_decode(path), parse_float=str, parse_int=str)
    except ValueError as exc:
        raise InputError(f"{path.name}: is not valid JSON: {exc}") from exc
    if isinstance(document, dict) and len(document) == 1:
        (document,) = document.values()
    header: list[str] = []
    for record in document if isinstance(document, list) else []:
        if isinstance(record, dict):
            header += [key for key in record if key not in header]
    return header


def match_headers(
    folder: Path,
    table: str,
    columns: Sequence[str],
    optional: frozenset[str],
    mapping: ColumnMap,
) -> HeaderMatch:
    """Which of the mapping's column names a table's file has, and which it lacks."""
    path = next(
        (
            folder / f"{table}{suffix}"
            for suffix in (".csv", ".json")
            if (folder / f"{table}{suffix}").is_file()
        ),
        None,
    )
    if path is None:
        return HeaderMatch(table, None)
    try:
        header = _header(path, mapping.delimiter(table))
    except InputError as exc:
        return HeaderMatch(table, path.name, problem=str(exc))
    sources = {name: mapping.resolve(table, name, header) for name in columns}
    missing = tuple(n for n in columns if sources[n] is None and n not in optional)
    return HeaderMatch(table, path.name, tuple(header), sources, missing)
