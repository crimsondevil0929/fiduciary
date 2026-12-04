"""Synthetic records for the demo and the tests. Nothing here is real customer data: every id
starts ``SYN-``, and the contract says it is synthetic.

The generator plants known problems (reopens, customers who come back, refunds, escalations,
second charges, excluded types, conversations missing from the export, charges outside the
period, prices above the contract) and decoys that must not count (a reopen after the window,
a return after the window, a refund before the outcome). It also writes down, by its own
bookkeeping and not by calling the rules, the verdict each invoice line should get, so the
tests can hold the rules to it.

``generate_zendesk`` (0.4.0) writes the same kind of folder in the shape of Zendesk's exports:
a resolution usage CSV as the invoice, a ticket export, an events table, the preset's mapping
and contract, and the invoice's stated total.
"""

from __future__ import annotations

import csv
import io
import json
import random
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Final

from fiduciary.meter import presets
from fiduciary.meter.rules import SEVERITY

START: Final = datetime(2026, 10, 1, tzinfo=UTC)
END: Final = datetime(2026, 11, 1, tzinfo=UTC)
PRICE: Final = 99
CONTRACT: Final = {
    "name": "Synthetic example: support AI order form",
    "note": "Synthetic data for a demonstration. No real customer, vendor or invoice.",
    "period": {"start": "2026-10-01T00:00:00Z", "end": "2026-11-01T00:00:00Z"},
    "currency": "USD",
    "price_cents": {
        "resolution": PRICE,
        "procedure_handoff": PRICE,
        "qualification": PRICE,
        "disqualification": PRICE,
    },
    "billable": ["resolution", "procedure_handoff", "qualification"],
    "assumed_billable": True,
    "one_per_conversation": True,
    "reopen_window_hours": 168,
    "repeat_contact_window_hours": 72,
    "contradicting_events": ["refund", "escalation", "chargeback"],
    "contradiction_window_hours": 168,
    "human_request_billable": False,
    "sample": {"per_10000": 1000, "seed": "synthetic-2026-10"},
}


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class _Book:
    conversations: list[list[str]] = field(default_factory=list)
    events: list[list[str]] = field(default_factory=list)
    lines: list[list[str]] = field(default_factory=list)
    labels: dict[str, set[str]] = field(default_factory=dict)
    """What should hold for each conversation's charge, by conversation id."""
    expected: dict[str, str] = field(default_factory=dict)
    """The verdict each line should get, by line id."""

    def conversation(
        self,
        cid: str,
        customer: str,
        opened: datetime,
        outcome: str | None,
        outcome_at: datetime | None,
        confirmed: bool,
        human: bool,
    ) -> None:
        self.conversations.append(
            [
                cid,
                customer,
                _iso(opened),
                outcome or "none",
                _iso(outcome_at) if outcome_at else "",
                "yes" if confirmed else "no",
                "yes" if human else "no",
            ]
        )
        labels = self.labels.setdefault(cid, set())
        if outcome is None:
            labels.add("not_billable")
        if outcome == "disqualification":
            labels.add("not_billable")
        if human:
            labels.add("not_billable")
        if outcome == "resolution" and not confirmed:
            labels.add("assumed")

    def event(self, customer: str, cid: str, kind: str, at: datetime) -> None:
        self.events.append([f"SYN-E-{len(self.events):05d}", cid, customer, kind, _iso(at)])

    def line(self, cid: str, outcome: str, billed: datetime, cents: int, extra: set[str]) -> None:
        lid = f"SYN-L-{len(self.lines):05d}"
        self.lines.append([lid, cid, outcome, _iso(billed), str(cents)])
        labels = self.labels.get(cid, {"unmatched"}) | extra
        self.expected[lid] = max(labels, key=SEVERITY.__getitem__, default="confirmed")


def _table(header: list[str], rows: list[list[str]]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(header)
    writer.writerows(rows)
    return buffer.getvalue()


def generate(seed: int = 2026, conversations: int = 300) -> tuple[dict[str, str], dict[str, str]]:
    """Synthetic input files (file name to text) and the verdict each invoice line should get."""
    rng = random.Random(seed)  # noqa: S311 - seeded, so the synthetic month is the same each run
    book = _Book()
    billed: list[tuple[str, str, datetime]] = []

    for number in range(conversations):
        cid = f"SYN-C-{number:04d}"
        customer = f"SYN-U-{number:04d}"
        opened = START + timedelta(minutes=rng.randrange(0, 27 * 24 * 60))
        draw = rng.random()
        outcome = (
            "resolution"
            if draw < 0.70
            else "procedure_handoff"
            if draw < 0.85
            else "qualification"
            if draw < 0.92
            else "disqualification"
            if draw < 0.97
            else None
        )
        outcome_at = opened + timedelta(minutes=rng.randrange(2, 40)) if outcome else None
        confirmed = outcome == "resolution" and rng.random() < 0.35
        human = outcome is not None and rng.random() < 0.03
        book.conversation(cid, customer, opened, outcome, outcome_at, confirmed, human)

        if outcome is None or outcome_at is None:
            if rng.random() < 0.35:
                billed_at = opened + timedelta(hours=1)
                book.line(cid, "resolution", billed_at, PRICE, set())
            continue

        if rng.random() < 0.07:
            book.event(
                customer, cid, "reopened", outcome_at + timedelta(hours=rng.randrange(1, 167))
            )
            book.labels[cid].add("contradicted")
        if rng.random() < 0.03:
            book.event(
                customer, cid, "reopened", outcome_at + timedelta(hours=rng.randrange(170, 400))
            )
        if rng.random() < 0.05:
            back = outcome_at + timedelta(hours=rng.randrange(1, 71), minutes=rng.randrange(0, 59))
            rid = f"SYN-C-R{number:04d}"
            book.conversation(
                rid, customer, back, "procedure_handoff", back + timedelta(minutes=5), False, False
            )
            book.line(rid, "procedure_handoff", back + timedelta(hours=1), PRICE, set())
            book.labels[cid].add("contradicted")
        elif rng.random() < 0.03:
            back = outcome_at + timedelta(hours=rng.randrange(73, 120))
            if back < END - timedelta(days=1):
                rid = f"SYN-C-L{number:04d}"
                book.conversation(
                    rid, customer, back, "qualification", back + timedelta(minutes=5), True, False
                )
                book.line(rid, "qualification", back + timedelta(hours=1), PRICE, set())
        if rng.random() < 0.02:
            book.event(customer, cid, "refund", outcome_at + timedelta(hours=rng.randrange(1, 160)))
            book.labels[cid].add("contradicted")
        if rng.random() < 0.02:
            book.event(
                customer, cid, "escalation", outcome_at + timedelta(hours=rng.randrange(1, 160))
            )
            book.labels[cid].add("contradicted")
        if rng.random() < 0.02:
            book.event(customer, cid, "refund", outcome_at - timedelta(hours=1))

        billed_at = outcome_at + timedelta(hours=1)
        cents = 149 if rng.random() < 0.02 else PRICE
        book.line(cid, outcome, billed_at, cents, set())
        billed.append((cid, outcome, billed_at))

    for cid, outcome, billed_at in rng.sample(billed, 5):
        book.line(cid, outcome, billed_at + timedelta(hours=2), PRICE, {"not_billable"})
    for number in range(3):
        missing = f"SYN-C-X{number:03d}"
        book.line(missing, "resolution", START + timedelta(days=10 + number), PRICE, set())
    for number in range(2):
        cid = f"SYN-C-N{number:03d}"
        opened = END - timedelta(hours=2)
        book.conversation(
            cid,
            f"SYN-U-N{number:03d}",
            opened,
            "resolution",
            opened + timedelta(minutes=10),
            True,
            False,
        )
        book.line(cid, "resolution", END + timedelta(hours=1), PRICE, {"not_billable"})

    files = {
        "contract.json": json.dumps(CONTRACT, indent=2) + "\n",
        "conversations.csv": _table(
            [
                "conversation_id",
                "customer_id",
                "opened_at",
                "outcome",
                "outcome_at",
                "confirmed",
                "human_requested",
            ],
            book.conversations,
        ),
        "events.csv": _table(
            ["event_id", "conversation_id", "customer_id", "type", "at"], book.events
        ),
        "invoice.csv": _table(
            ["line_id", "conversation_id", "outcome", "billed_at", "amount_cents"], book.lines
        ),
    }
    return files, book.expected


ZENDESK_PRICE: Final = 150
"""The synthetic contract's price per Verified resolution, in cents."""
TIER_LABEL: Final = {value: label for label, value in presets.ZENDESK_TIERS.items()}


def _zt(moment: datetime) -> str:
    """A time as a Zendesk export might write it: no zone, read as UTC by the preset."""
    return moment.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S")


def _cost(cents: int) -> str:
    return f"{cents // 100}.{cents % 100:02d}"


@dataclass
class _Zendesk:
    tickets: list[list[str]] = field(default_factory=list)
    events: list[list[str]] = field(default_factory=list)
    usage: list[list[str]] = field(default_factory=list)
    labels: dict[str, set[str]] = field(default_factory=dict)
    charges: dict[str, int] = field(default_factory=dict)
    expected: dict[str, str] = field(default_factory=dict)

    def ticket(
        self, tid: str, requester: str, created: datetime, tier: str | None, solved: datetime
    ) -> None:
        self.tickets.append(
            [tid, requester, _zt(created), TIER_LABEL[tier] if tier else "", _zt(solved)]
        )
        self.labels.setdefault(tid, set())
        if tier is None or tier != "verified_resolution":
            self.labels[tid].add("not_billable")

    def event(self, tid: str, requester: str, kind: str, at: datetime) -> None:
        self.events.append([f"SYN-E-{len(self.events):05d}", tid, requester, kind, _zt(at)])

    def charge(self, tid: str, tier: str, at: datetime, cents: int, extra: set[str]) -> None:
        self.usage.append([tid, TIER_LABEL[tier], "Digital", "SYN brand", _zt(at), _cost(cents)])
        if cents == 0:
            return
        self.charges[tid] = self.charges.get(tid, 0) + 1
        count = self.charges[tid]
        lid = tid if count == 1 else f"{tid}#{count}"
        labels = set(self.labels.get(tid, {"unmatched"})) | extra
        if tier != "verified_resolution":
            labels.add("not_billable")
        if count > 1:
            labels.add("not_billable")
        self.expected[lid] = max(labels, key=SEVERITY.__getitem__, default="confirmed")


def generate_zendesk(seed: int = 2026, tickets: int = 150) -> tuple[dict[str, str], dict[str, str]]:
    """A synthetic Zendesk folder (file name to text) and each billed line's expected verdict.

    Planted: reopens, refunds and escalations inside their windows, customers who come back,
    Contained resolutions that carry a cost, resolutions for deleted tickets, second charges
    for one ticket, tickets whose own tier is not billed, tickets with no AI outcome, a charge
    outside the period and prices above the contract. Decoys that must not count: a reopen
    after its window, a return after its window, a refund before the outcome.
    """
    rng = random.Random(seed)  # noqa: S311 - seeded, so the synthetic month is the same each run
    book = _Zendesk()
    verified: list[tuple[str, str, datetime]] = []
    contained: list[tuple[str, datetime]] = []

    for number in range(tickets):
        tid = f"SYN-{10001 + number}"
        requester = f"SYN-R-{number:04d}"
        created = START + timedelta(minutes=rng.randrange(0, 26 * 24 * 60))
        solved = created + timedelta(minutes=rng.randrange(5, 90))
        draw = rng.random()
        tier = (
            "verified_resolution"
            if draw < 0.60
            else "contained_resolution"
            if draw < 0.85
            else "assisted_escalation"
        )
        book.ticket(tid, requester, created, tier, solved)
        if tier != "verified_resolution":
            book.charge(tid, tier, solved, 0, set())
            if tier == "contained_resolution":
                contained.append((tid, solved))
            continue

        if rng.random() < 0.08:
            book.event(tid, requester, "Reopened", solved + timedelta(hours=rng.randrange(1, 71)))
            book.labels[tid].add("contradicted")
        if rng.random() < 0.04:
            book.event(tid, requester, "Reopened", solved + timedelta(hours=rng.randrange(80, 200)))
        if rng.random() < 0.05:
            back = solved + timedelta(hours=rng.randrange(1, 71), minutes=rng.randrange(0, 59))
            rid = f"SYN-B{10001 + number}"
            book.ticket(rid, requester, back, "contained_resolution", back + timedelta(minutes=9))
            book.charge(rid, "contained_resolution", back + timedelta(minutes=9), 0, set())
            book.labels[tid].add("contradicted")
        elif rng.random() < 0.03:
            back = solved + timedelta(hours=rng.randrange(80, 120))
            if back < END - timedelta(days=1):
                rid = f"SYN-L{10001 + number}"
                book.ticket(
                    rid, requester, back, "contained_resolution", back + timedelta(minutes=9)
                )
                book.charge(rid, "contained_resolution", back + timedelta(minutes=9), 0, set())
        if rng.random() < 0.03:
            book.event(tid, requester, "Refund", solved + timedelta(hours=rng.randrange(1, 160)))
            book.labels[tid].add("contradicted")
        if rng.random() < 0.03:
            at = solved + timedelta(hours=rng.randrange(1, 160))
            book.event(tid, requester, "Escalation", at)
            book.labels[tid].add("contradicted")
        if rng.random() < 0.02:
            book.event(tid, requester, "Refund", solved - timedelta(minutes=1))

        cents = 200 if rng.random() < 0.03 else ZENDESK_PRICE
        book.charge(tid, "verified_resolution", solved, cents, set())
        verified.append((tid, requester, solved))

    for tid, solved in rng.sample(contained, 3):
        book.charge(tid, "contained_resolution", solved, ZENDESK_PRICE, set())
    for number in range(2):
        gone = f"SYN-D{number:03d}"
        book.charge(
            gone, "verified_resolution", START + timedelta(days=9 + number), ZENDESK_PRICE, set()
        )
    for tid, _requester, solved in rng.sample(verified, 3):
        book.charge(tid, "verified_resolution", solved + timedelta(hours=2), ZENDESK_PRICE, set())
    for number in range(2):
        tid = f"SYN-M{number:03d}"
        created = START + timedelta(days=12 + number)
        book.ticket(
            tid,
            f"SYN-R-M{number:03d}",
            created,
            "contained_resolution",
            created + timedelta(minutes=20),
        )
        book.charge(
            tid, "verified_resolution", created + timedelta(minutes=20), ZENDESK_PRICE, set()
        )
    for number in range(2):
        tid = f"SYN-N{number:03d}"
        created = START + timedelta(days=15 + number)
        book.ticket(tid, f"SYN-R-N{number:03d}", created, None, created + timedelta(minutes=20))
        book.charge(
            tid, "verified_resolution", created + timedelta(minutes=20), ZENDESK_PRICE, set()
        )
    late = END - timedelta(hours=2)
    book.ticket("SYN-P000", "SYN-R-P000", late, "verified_resolution", late + timedelta(minutes=5))
    book.charge(
        "SYN-P000", "verified_resolution", END + timedelta(hours=1), ZENDESK_PRICE, {"not_billable"}
    )

    total = sum(int(row[5].replace(".", "")) for row in book.usage)
    contract = presets.zendesk_contract("2026-10", ZENDESK_PRICE)
    contract["name"] = "Synthetic example: Zendesk AI agents, 2026-10"
    contract["note"] = "Synthetic data for a demonstration. No real customer, vendor or invoice."
    files = {
        "contract.json": json.dumps(contract, indent=2) + "\n",
        "mapping.json": json.dumps(presets.zendesk_mapping(), indent=2) + "\n",
        "invoice.csv": _table(
            ["Ticket ID", "Tier", "Channel group", "Brand", "Resolution timestamp", "Cost"],
            book.usage,
        ),
        "conversations.csv": _table(
            ["Ticket ID", "Requester ID", "Created at", "Resolution tier", "Solved at"],
            book.tickets,
        ),
        "events.csv": _table(
            ["Event ID", "Ticket ID", "Requester ID", "Type", "Time"], book.events
        ),
        "invoice_total.json": json.dumps(
            {
                "total": _cost(total),
                "currency": "USD",
                "source": "Synthetic Zendesk invoice for October 2026",
            },
            indent=2,
        )
        + "\n",
    }
    return files, book.expected
