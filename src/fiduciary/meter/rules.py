"""The reconciliation rules: does the buyer's own record support each billed outcome?

Every rule is deterministic: the same files give the same verdicts, so a statement can be
replayed by anyone who holds them. No model is called.

Each invoice line ends with one verdict, the most serious its findings reach:

=================  ==========================================================================
``confirmed``      The records support the outcome and the customer confirmed it.
``assumed``        Billable under the contract, but the customer never confirmed it.
``contradicted``   Something after the outcome says it did not hold: a reopen, the customer
                   coming back, a refund, an escalation or a chargeback inside the window.
``not_billable``   The contract does not bill it: wrong period, a second charge for one
                   conversation, an excluded type, no outcome on record, a customer who asked
                   for a person, or an assumed resolution the contract does not bill.
``unmatched``      The invoice bills a conversation that is not in the export at all.
=================  ==========================================================================

A price above the contract's is a separate finding: the line keeps its verdict, and the
difference counts as disputed money.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Any, Final

from fiduciary.meter.records import Contract, Conversation, Event, Inputs, Line, Review
from fiduciary.meter.tables import minor_units

RULES: Final = "outcome-rules/v2"
"""v2 (0.5.1): a refund, escalation or chargeback with no conversation id counts against one
outcome only, its customer's latest before it, where v1 counted it against every outcome of
that customer inside the window."""

SEVERITY: Final[Mapping[str, int]] = {
    "confirmed": 0,
    "assumed": 1,
    "contradicted": 2,
    "not_billable": 3,
    "unmatched": 4,
}
VERDICTS: Final = tuple(SEVERITY)
REVIEWABLE: Final = frozenset({"confirmed", "assumed", "contradicted"})
"""Verdicts a reviewer may overrule. The others rest on the contract and the data."""

RULE_NAMES: Final[Mapping[str, str]] = {
    "unmatched": "Not in your export",
    "outside-period": "Billed outside the contract period",
    "duplicate": "A second charge for one conversation",
    "no-outcome": "No AI outcome in your export",
    "excluded-type": "An outcome type the contract does not bill",
    "human-requested": "The customer asked for a person",
    "reopened": "Reopened after the outcome",
    "repeat-contact": "The customer came back",
    "refund-after": "A refund after the outcome",
    "escalation-after": "An escalation after the outcome",
    "chargeback-after": "A chargeback after the outcome",
    "assumed": "Not confirmed by the customer",
    "price": "Charged above the contract price",
    "type-mismatch": "Billed as a different outcome type",
    "same-time": "Recorded at the same time as the outcome",
}
"""What each rule is called in a report."""


@dataclass(frozen=True)
class Finding:
    """One rule's view of one line."""

    rule: str
    effect: str
    """The verdict this finding pushes the line toward, or ``note`` when it changes none."""
    detail: str
    evidence: tuple[str, ...] = ()
    overcharge_cents: int = 0

    def document(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "effect": self.effect,
            "detail": self.detail,
            "evidence": list(self.evidence),
            "overcharge_cents": self.overcharge_cents,
        }


@dataclass(frozen=True)
class Result:
    """One invoice line, judged."""

    line: Line
    findings: tuple[Finding, ...]
    meter_verdict: str
    review: Review | None
    verdict: str
    """The meter's verdict, or the reviewer's where a reviewer may overrule it."""
    supported_cents: int
    """How much of the line the records support: nothing, or up to the contract price."""
    overcharge_cents: int
    sampled: bool


# -- wording ---------------------------------------------------------------------------------


def gap(start: datetime, later: datetime) -> str:
    """How long after ``start`` something happened, in plain words."""
    minutes = int((later - start).total_seconds() // 60)
    if minutes < 60:
        return "1 minute" if minutes == 1 else f"{minutes} minutes"
    hours = minutes // 60
    return "1 hour" if hours == 1 else f"{hours} hours"


def money(cents: int, currency: str) -> str:
    """``cents``, the currency's smallest unit, written as ``USD 1,234.56`` or ``JPY 1,235``."""
    return f"{currency} {decimal(cents, currency, thousands=True)}"


def decimal(amount: int, currency: str, *, thousands: bool = False) -> str:
    """``amount`` in ``currency``'s smallest unit, written in currency units: ``1234.56``."""
    sign = "-" if amount < 0 else ""
    places = minor_units(currency)
    whole, part = divmod(abs(amount), 10**places)
    text = f"{whole:,}" if thousands else str(whole)
    return f"{sign}{text}.{part:0{places}d}" if places else f"{sign}{text}"


def day(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%d")


# -- the rules -------------------------------------------------------------------------------


TIE_NOUNS: Final[Mapping[str, str]] = {
    "reopened": "reopen",
    "new_contact": "new contact",
    "refund": "refund",
    "escalation": "escalation",
    "chargeback": "chargeback",
}


def _within(start: datetime, later: datetime, hours: int) -> bool:
    """Whether ``later`` falls after ``start`` and no more than ``hours`` after it.

    Something at the very same time as the outcome is not counted: the export cannot say which
    came first, and exports that keep only minutes make such ties common. The ``same-time``
    note names each one instead (0.5.2). The window's last moment counts."""
    return start < later <= start + timedelta(hours=hours)


def sampled(contract: Contract, line_id: str) -> bool:
    """Whether a line falls in the review sample. It depends only on the contract's seed and
    the line's id, so anyone can recompute the sample."""
    if contract.sample_per_10000 == 0:
        return False
    material = f"{contract.sample_seed}\n{line_id}".encode()
    draw = int.from_bytes(hashlib.sha256(material).digest()[:8], "big") % 10_000
    return draw < contract.sample_per_10000


NUMBER: Final = re.compile(r"0*([0-9]+)(?:\.0+)?")
SCIENTIFIC: Final = re.compile(r"[0-9](?:\.[0-9]+)?e\+?[0-9]{1,2}")


def loose_id(text: str) -> str:
    """An id as a spreadsheet or a copy and paste might have rewritten it, undone: case, spaces
    and invisible characters (a zero-width space) dropped, look-alike characters such as
    full-width digits folded (NFKC), and a number without its leading zeros, a trailing ``.0``
    or its scientific notation (``1.0001E+4``).

    It never decides a verdict. It only points an unmatched line at the conversation it may
    have meant, for a person to check."""
    shown = unicodedata.normalize("NFKC", text)
    key = "".join(ch for ch in shown if unicodedata.category(ch) != "Cf").strip().casefold()
    if SCIENTIFIC.fullmatch(key):
        value = Decimal(key)
        if value == value.to_integral_value():
            return str(int(value))
    number = NUMBER.fullmatch(key)
    return number.group(1) if number else key


class _Index:
    """The records, arranged for the questions the rules ask."""

    def __init__(self, inputs: Inputs) -> None:
        loose: dict[str, list[str]] = defaultdict(list)
        for cid in inputs.conversations:
            loose[loose_id(cid)].append(cid)
        self.loose = {key: ids[0] for key, ids in loose.items() if len(ids) == 1}
        self.by_customer: dict[str, list[Conversation]] = defaultdict(list)
        for conversation in inputs.conversations.values():
            self.by_customer[conversation.customer].append(conversation)
        for group in self.by_customer.values():
            group.sort(key=lambda item: (item.opened_at, item.id))
        self.events_by_conversation: dict[str, list[Event]] = defaultdict(list)
        self.events_by_customer: dict[str, list[Event]] = defaultdict(list)
        for event in inputs.events:
            if event.conversation is not None:
                self.events_by_conversation[event.conversation].append(event)
            self.events_by_customer[event.customer].append(event)
        for events in (*self.events_by_conversation.values(), *self.events_by_customer.values()):
            events.sort(key=lambda item: (item.at, item.id))
        self.customer_events: dict[str, list[Event]] = defaultdict(list)
        """Each event with no conversation id, under the one conversation it counts against:
        its customer's latest outcome before it. One refund disputes one line, not every line
        of that customer inside the window."""
        for event in inputs.events:
            if event.conversation is not None:
                continue
            before = [
                (conversation.outcome_at, conversation.id)
                for conversation in self.by_customer.get(event.customer, [])
                if conversation.outcome_at is not None and conversation.outcome_at < event.at
            ]
            if before:
                self.customer_events[max(before)[1]].append(event)
        self.first_charge: dict[str, Line] = {}
        for line in sorted(inputs.lines, key=lambda item: (item.billed_at, item.position)):
            self.first_charge.setdefault(line.conversation, line)


def _after_outcome(conversation: Conversation, contract: Contract, index: _Index) -> list[Finding]:
    """What happened after the outcome that says it did not hold."""
    assert conversation.outcome_at is not None
    at = conversation.outcome_at
    findings: list[Finding] = []

    reopens = [
        event
        for event in index.events_by_conversation.get(conversation.id, [])
        if event.type == "reopened" and _within(at, event.at, contract.reopen_hours)
    ]
    if reopens:
        findings.append(
            Finding(
                "reopened",
                "contradicted",
                f"Reopened {gap(at, reopens[0].at)} after the outcome "
                f"(the contract allows {contract.reopen_hours} hours).",
                tuple(event.id for event in reopens),
            )
        )

    returns = [
        other
        for other in index.by_customer.get(conversation.customer, [])
        if other.id != conversation.id
        and _within(at, other.opened_at, contract.repeat_contact_hours)
    ]
    contacts = [
        event
        for event in index.events_by_customer.get(conversation.customer, [])
        if event.type == "new_contact"
        and event.conversation != conversation.id
        and _within(at, event.at, contract.repeat_contact_hours)
    ]
    if returns or contacts:
        first = min([item.opened_at for item in returns] + [item.at for item in contacts])
        findings.append(
            Finding(
                "repeat-contact",
                "contradicted",
                f"The same customer came back {gap(at, first)} later "
                f"(the contract allows {contract.repeat_contact_hours} hours).",
                tuple([item.id for item in returns] + [item.id for item in contacts]),
            )
        )

    related = list(index.events_by_conversation.get(conversation.id, []))
    related += index.customer_events.get(conversation.id, [])
    for kind in sorted(contract.contradicting):
        hits = sorted(
            (
                event
                for event in related
                if event.type == kind and _within(at, event.at, contract.contradiction_hours)
            ),
            key=lambda item: (item.at, item.id),
        )
        if hits:
            noun = {
                "refund": "A refund",
                "escalation": "An escalation",
                "chargeback": "A chargeback",
            }
            findings.append(
                Finding(
                    f"{kind}-after",
                    "contradicted",
                    f"{noun[kind]} came {gap(at, hits[0].at)} after the outcome "
                    f"(the contract allows {contract.contradiction_hours} hours).",
                    tuple(event.id for event in hits),
                )
            )
    ties = [
        event
        for event in index.events_by_conversation.get(conversation.id, [])
        if event.at == at and (event.type == "reopened" or event.type in contract.contradicting)
    ]
    ties += [
        event
        for event in index.events_by_customer.get(conversation.customer, [])
        if event.at == at
        and event.conversation != conversation.id
        and (
            event.type == "new_contact"
            or (event.conversation is None and event.type in contract.contradicting)
        )
    ]
    opened = [
        other.id
        for other in index.by_customer.get(conversation.customer, [])
        if other.id != conversation.id and other.opened_at == at
    ]
    if ties or opened:
        names = sorted({TIE_NOUNS[event.type] for event in ties})
        names += ["new conversation"] if opened else []
        listed = " and ".join(f"a {name}" for name in names)
        one = len(ties) + len(opened) == 1
        findings.append(
            Finding(
                "same-time",
                "note",
                f"{listed[0].upper()}{listed[1:]} {'has' if one else 'have'} the same time as "
                "the outcome, so your export cannot say which came first. "
                f"{'It is' if one else 'They are'} not counted against the outcome; check by hand.",
                (*sorted(event.id for event in ties), *opened),
            )
        )
    return findings


def judge(line: Line, inputs: Inputs, index: _Index) -> list[Finding]:
    """Every finding for one invoice line."""
    contract = inputs.contract
    conversation = inputs.conversations.get(line.conversation)
    if conversation is None:
        detail = f"The invoice bills conversation {line.conversation}, which is not in your export."
        near = index.loose.get(loose_id(line.conversation))
        if near is None:
            return [Finding("unmatched", "unmatched", detail)]
        detail += (
            f" Your export has {near}, which may be the same id written differently, as a "
            "spreadsheet does when it drops leading zeros or adds .0. Check it before raising "
            "this line."
        )
        return [Finding("unmatched", "unmatched", detail, (near,))]

    findings: list[Finding] = []
    if not contract.start <= line.billed_at < contract.end:
        findings.append(
            Finding(
                "outside-period",
                "not_billable",
                f"Billed on {day(line.billed_at)}, outside the contract period "
                f"({day(contract.start)} up to {day(contract.end)}).",
            )
        )
    if contract.one_per_conversation:
        first = index.first_charge[line.conversation]
        if first.id != line.id:
            findings.append(
                Finding(
                    "duplicate",
                    "not_billable",
                    f"Conversation {line.conversation} was already billed on line {first.id}; "
                    "the contract bills one outcome per conversation.",
                    (first.id,),
                )
            )
    if conversation.outcome is None:
        findings.append(
            Finding("no-outcome", "not_billable", "Your export records no AI outcome here.")
        )
    elif conversation.outcome != line.outcome:
        unbilled = conversation.outcome not in contract.billable
        detail = f"Billed as {line.outcome}, but your export records {conversation.outcome}"
        findings.append(
            Finding(
                "type-mismatch",
                "not_billable" if unbilled else "note",
                f"{detail}, which the contract does not bill." if unbilled else f"{detail}.",
            )
        )
    if line.outcome not in contract.billable:
        findings.append(
            Finding(
                "excluded-type",
                "not_billable",
                f"The contract does not bill {line.outcome} outcomes.",
            )
        )
    if conversation.human_requested and not contract.human_request_billable:
        findings.append(
            Finding(
                "human-requested",
                "not_billable",
                "The customer asked for a person; the contract does not bill those.",
            )
        )
    if conversation.outcome_at is not None:
        findings.extend(_after_outcome(conversation, contract, index))
    if conversation.outcome in contract.assumable and conversation.confirmed is False:
        if contract.assumed_billable:
            detail = "The customer never confirmed the answer; billed as an assumed resolution."
            findings.append(Finding("assumed", "assumed", detail))
        else:
            detail = "The customer never confirmed the answer, and the contract bills only "
            detail += "confirmed resolutions."
            findings.append(Finding("assumed", "not_billable", detail))
    price = contract.prices.get(line.outcome)
    if price is not None and line.amount_cents > price:
        findings.append(
            Finding(
                "price",
                "note",
                f"Billed {money(line.amount_cents, contract.currency)}, but the contract price "
                f"for {line.outcome} is {money(price, contract.currency)}.",
                overcharge_cents=line.amount_cents - price,
            )
        )
    return findings


def verdict_of(findings: Sequence[Finding]) -> str:
    """The most serious verdict the findings reach; ``confirmed`` when none does."""
    verdicts = [finding.effect for finding in findings if finding.effect in SEVERITY]
    return max(verdicts, key=SEVERITY.__getitem__, default="confirmed")


def reconcile(inputs: Inputs) -> list[Result]:
    """Judge every invoice line, in invoice order."""
    index = _Index(inputs)
    contract = inputs.contract
    results = []
    for line in inputs.lines:
        findings = tuple(judge(line, inputs, index))
        meter_verdict = verdict_of(findings)
        review = inputs.reviews.get(line.id)
        verdict = meter_verdict
        if review is not None and meter_verdict in REVIEWABLE:
            verdict = review.verdict
        price = contract.prices.get(line.outcome, 0)
        billable = verdict == "confirmed" or (verdict == "assumed" and contract.assumed_billable)
        supported = min(line.amount_cents, price) if billable else 0
        overcharge = max(0, line.amount_cents - price) if billable else 0
        results.append(
            Result(
                line=line,
                findings=findings,
                meter_verdict=meter_verdict,
                review=review,
                verdict=verdict,
                supported_cents=supported,
                overcharge_cents=overcharge,
                sampled=meter_verdict in REVIEWABLE and sampled(contract, line.id),
            )
        )
    return results


TABLES: Final = ("conversations", "events", "invoice", "reviews")


def _gap(check: str, extent: str, why: str) -> dict[str, str]:
    return {"check": check, "extent": extent, "why": why}


def coverage(inputs: Inputs) -> dict[str, Any]:
    """Which tables the statement was built from, and every check the inputs could not support.

    An optional table or column that is missing is never read as "nothing happened": the checks
    that need it are listed here, signed with the rest, so a statement says what it could not
    see (0.3.0). An optional table given with no rows counts as given: it says nothing happened.
    """
    contract = inputs.contract
    tables = {table: inputs.files.get(table) for table in TABLES}

    def lacks(table: str, column: str) -> bool:
        found = inputs.sources.get(table)
        return found is not None and found.get(column) is None

    gaps: list[dict[str, str]] = []
    if tables["events"] is None:
        gaps.append(
            _gap("reopened", "none", "There is no events table, so reopens are not checked.")
        )
        for kind in sorted(contract.contradicting):
            gaps.append(
                _gap(
                    f"{kind}-after",
                    "none",
                    f"There is no events table, so a {kind} after an outcome is not checked.",
                )
            )
        gaps.append(
            _gap(
                "repeat-contact",
                "partial",
                "There is no events table, so a customer coming back is seen only as a new "
                "conversation in the conversations table.",
            )
        )
    elif lacks("events", "conversation_id"):
        gaps.append(
            _gap(
                "reopened",
                "none",
                "The events table has no conversation_id column, so a reopen cannot be tied to "
                "the conversation it reopened.",
            )
        )
        for kind in sorted(contract.contradicting):
            gaps.append(
                _gap(
                    f"{kind}-after",
                    "partial",
                    f"The events table has no conversation_id column, so a {kind} counts "
                    "against its customer's latest outcome before it.",
                )
            )
    if lacks("conversations", "human_requested") and not contract.human_request_billable:
        gaps.append(
            _gap(
                "human-requested",
                "none",
                "The conversations table has no human_requested column, so a line where the "
                "customer asked for a person is not found.",
            )
        )
    if lacks("conversations", "confirmed") and contract.assumable:
        gaps.append(
            _gap(
                "assumed",
                "none",
                "The conversations table has no confirmed column, so an assumed "
                f"{' or '.join(sorted(contract.assumable))} cannot be told from a confirmed one.",
            )
        )
    return {
        "tables": tables,
        "rows": {
            "conversations": len(inputs.conversations),
            "events": len(inputs.events),
            "invoice": len(inputs.lines),
            "reviews": len(inputs.reviews),
        },
        "skipped": {"invoice_zero_amount": inputs.skipped_zero_amount},
        "not_checked": gaps,
    }
