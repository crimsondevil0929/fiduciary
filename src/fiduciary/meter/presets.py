"""Vendor presets (0.4.0): a ``mapping.json``, a ``contract.json`` template and a short guide
for one vendor's exports, so a buyer starts from the vendor's own files instead of a blank page.

``zendesk`` follows what Zendesk's help center documents, as read on 2026-11-19:

- **The invoice** is the resolution usage export (Admin Center > Account > Usage >
  Resolutions). Zendesk lists, for each resolution, the ticket ID, tier, channel group,
  brand, resolution timestamp and cost. It bills Verified resolutions only; Contained
  resolutions and Assisted escalations are not billed.
- **The conversations** are a ticket export with each ticket's Resolution tier.
- **The events** are reopens, follow-ups, refunds and escalations with their times, from
  whatever system records them.

Zendesk does not document the exact header text, so the mapping lists the likely names for
each column, in order, and ``fiduciary meter check`` reports which one matched. Every window and
price in the template is a starting value to replace with the contract's own terms, not
advice.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

ZENDESK_TIERS: Final = {
    "Verified resolution": "verified_resolution",
    "Contained resolution": "contained_resolution",
    "Assisted escalation": "assisted_escalation",
}
"""Zendesk's Resolution tier values, and the outcome names the contract template uses."""

PRESETS: Final = ("zendesk",)
FILES: Final = ("mapping.json", "contract.json", "ZENDESK.md")


def _next_month(month: str) -> str:
    year, number = (int(part) for part in month.split("-"))
    return f"{year + number // 12}-{number % 12 + 1:02d}"


def previous_month(today: datetime | None = None) -> str:
    """The calendar month before ``today`` (UTC), as ``YYYY-MM``."""
    now = today or datetime.now(UTC)
    year, number = (now.year, now.month - 1) if now.month > 1 else (now.year - 1, 12)
    return f"{year}-{number:02d}"


def zendesk_mapping() -> dict[str, Any]:
    """How Zendesk's exports map to the meter's tables."""
    return {
        "columns": {
            "invoice": {
                "conversation_id": ["Ticket ID", "Ticket id", "ID", "Id", "ticket_id"],
                "outcome": ["Tier", "Resolution tier", "tier"],
                "billed_at": ["Resolution timestamp", "Used", "Resolved at", "timestamp"],
                "amount_cents": ["Cost", "cost", "Amount"],
            },
            "conversations": {
                "conversation_id": ["Ticket ID", "ID", "Id", "id"],
                "customer_id": ["Requester ID", "Requester id", "requester_id"],
                "opened_at": ["Created at", "Ticket created - Timestamp", "created_at"],
                "outcome": ["Resolution tier", "resolution_tier"],
                "outcome_at": ["Solved at", "Ticket solved - Timestamp", "solved_at"],
                "human_requested": ["Human requested", "human_requested"],
            },
            "events": {
                "event_id": ["Event ID", "event_id"],
                "conversation_id": ["Ticket ID", "ticket_id"],
                "customer_id": ["Requester ID", "requester_id"],
                "type": ["Type", "Event", "type"],
                "at": ["Time", "Timestamp", "at"],
            },
        },
        "values": {
            "outcome": dict(ZENDESK_TIERS),
            "type": {
                "Reopened": "reopened",
                "Follow-up": "new_contact",
                "Refund": "refund",
                "Escalation": "escalation",
                "Chargeback": "chargeback",
            },
        },
        "dates": {"timezone": "UTC"},
        "amounts": {"unit": "decimal", "decimals": 2},
        "invoice": {"skip_zero_amount": True, "line_ids": "per_conversation"},
    }


def zendesk_contract(month: str, price_cents: int, currency: str = "USD") -> dict[str, Any]:
    """A contract template for one month of Zendesk AI agent resolutions."""
    return {
        "name": f"Zendesk AI agents, {month}",
        "note": (
            "Made by fiduciary meter preset zendesk. Replace the price, the windows and the period "
            "with your contract's terms: these are starting values, not advice."
        ),
        "vendor": "zendesk",
        "period": {
            "start": f"{month}-01T00:00:00Z",
            "end": f"{_next_month(month)}-01T00:00:00Z",
        },
        "currency": currency,
        "outcomes": list(ZENDESK_TIERS.values()),
        "billable": ["verified_resolution"],
        "assumable": [],
        "price_cents": {"verified_resolution": price_cents},
        "assumed_billable": False,
        "one_per_conversation": True,
        "reopen_window_hours": 72,
        "repeat_contact_window_hours": 72,
        "contradicting_events": ["refund", "escalation", "chargeback"],
        "contradiction_window_hours": 168,
        "human_request_billable": False,
        "sample": {"per_10000": 1000, "seed": f"zendesk-{month}"},
    }


ZENDESK_GUIDE: Final = """# Checking a Zendesk AI agent bill

Made by `fiduciary meter preset zendesk`. Put these files in this folder, then run
`fiduciary meter check .` to see how each one was read.

## The files

1. **`invoice.csv`: the resolution usage export.** In Admin Center, go to Account > Usage >
   Resolutions, choose the billing period, and export the contributing resolutions. Zendesk
   emails a link to the CSV. Zendesk says it holds, for each resolution, the ticket ID, tier,
   channel group, brand, resolution timestamp and cost. Save it here as `invoice.csv`.
2. **`conversations.csv`: a ticket export.** Every ticket from the billing period, and from
   the days after it that your windows reach, with its ticket ID, requester ID, created time,
   Resolution tier and solved time. An Explore report or a ticket export both work.
3. **`events.csv` (optional): what happened after.** One row per event with an event ID, the
   ticket ID, the requester ID, a type (Reopened, Follow-up, Refund, Escalation or
   Chargeback) and its time. If you keep none of these, leave the file out: the statement then
   says which checks it could not run, and a customer coming back is still seen as a new
   ticket.
4. **`invoice_total.json` (recommended): the total on Zendesk's invoice.** For example
   `{"total": "1234.50", "currency": "USD", "source": "Zendesk invoice for the period"}`.
   The statement then says whether the line-level export adds up to the invoice.

## Before you run

- **Price and windows.** Open `contract.json` and set `price_cents` to your contract's price
  per Verified resolution, in cents. Set the reopen, repeat contact and refund windows to the
  terms you agreed. The values written here are placeholders.
- **Column names.** `mapping.json` lists the likely header names for each column, in order.
  If `fiduciary meter check` says a column is missing, add your file's header name to that list.
- **Time zone.** Times written without a zone are read as UTC. If your exports show your
  account's local time, set `dates.timezone` in `mapping.json`, for example
  `America/New_York`.
- **Unbilled rows.** Rows that cost nothing (Contained resolutions and Assisted escalations)
  are left out of the billed lines and counted in the statement. A row of either tier that
  does carry a cost is flagged: the contract does not bill those tiers.
- **Contract period and time zone.** `contract.json` writes the period as UTC midnights. If
  Zendesk's invoice counts the month in your account's local time, write the period with the
  same offset, for example `2026-10-01T00:00:00-04:00`, and keep `dates.timezone` consistent
  with it. Before raising anything, look at the lines billed on the first and last day of the
  month: a line marked "Billed outside the contract period" near either edge usually means the
  period and the invoice disagree on the time zone, not that Zendesk billed the wrong month.
- **Refunds that were the answer.** If the AI agent's answer was itself a refund, the refund
  your payment system records minutes later is the outcome working, not failing. Leave
  refunds the AI agent gave out of `events.csv`, or the meter counts them against the outcome.
  A refund with no ticket ID counts against that requester's latest resolution before it.
- **Deleted tickets.** Zendesk says deleting a ticket does not undo the resolution it
  consumed, so a resolution on a deleted ticket is still billed. If your ticket export leaves
  deleted tickets out, those lines show as "Not in your export". Before raising any of them,
  ask whoever owns the Zendesk account to include deleted tickets in the export, or to confirm
  each unmatched ticket ID. Never raise an unmatched line that nobody has checked.

## Handling the data

- **Export only the columns listed above.** Leave out names, emails, subjects and message
  text: the meter does not read them, and a file without them is easier to share under an NDA.
  Match customers by Requester ID, never by name: two people with one name would look like
  one customer coming back.
- **Keep the downloads as they came.** The statement records each file's SHA-256, so a file
  opened and saved again in a spreadsheet no longer matches. Keep the originals, and work on
  copies if you need to look.
- **Everything stays on this machine.** The meter makes no network request. The dispute
  packet holds ticket IDs, times, amounts and reasons, and no customer records.
- **Keep your key file private.** `fiduciary meter keygen --out buyer.pem` writes it, readable only
  by you. Share the public key it prints, so others can check your statement with
  `fiduciary meter verify --key`.

## Then

```
fiduciary meter check .
fiduciary meter run . --key KEY --out statement-folder
fiduciary meter packet statement-folder/statement.json --inputs . --out dispute-packet.zip
```

Zendesk's help center says to dispute a resolution tier by contacting Zendesk Customer
Support. The packet lists the ticket IDs to raise, with the reason for each.
"""


def write(name: str, folder: Path, *, month: str, price_cents: int, currency: str) -> list[Path]:
    """Write a preset's files into ``folder`` and return them. Nothing is overwritten.

    :raises FileExistsError: if any of the files is already there.
    :raises ValueError: for an unknown preset, a malformed month or currency.
    """
    if name not in PRESETS:
        raise ValueError(f"no preset called {name!r}; there is {', '.join(PRESETS)}")
    if not (
        len(currency) == 3 and currency.isascii() and currency.isalpha() and currency.isupper()
    ):
        raise ValueError(f"currency {currency!r} is not three capital letters, such as USD")
    try:
        datetime.strptime(month, "%Y-%m")
    except ValueError as exc:
        raise ValueError(f"month {month!r} is not written as YYYY-MM") from exc
    folder.mkdir(parents=True, exist_ok=True)
    taken = [file for file in FILES if (folder / file).exists()]
    if taken:
        raise FileExistsError(f"{folder}: already holds {', '.join(taken)}; nothing was written")
    written = {
        "mapping.json": json.dumps(zendesk_mapping(), indent=2) + "\n",
        "contract.json": json.dumps(zendesk_contract(month, price_cents, currency), indent=2)
        + "\n",
        "ZENDESK.md": ZENDESK_GUIDE,
    }
    paths = []
    for file, text in written.items():
        path = folder / file
        path.write_text(text, encoding="utf-8")
        paths.append(path)
    return paths
