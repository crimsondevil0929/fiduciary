"""The dispute packet (0.4.0): one zip a buyer forwards to procurement or the vendor.

``fiduciary meter packet`` builds it only from a statement that checks out against its input files
(and from counter-signatures that check out, when there are any). The packet holds:

- ``cover.md`` and ``cover.html``: one page saying what is disputed, why, and how to check it,
  stating that it is not legal advice;
- ``disputes.csv``: one row per disputed line, with ids, amounts, the reason and the evidence
  ids, and no conversation text or customer names;
- ``statement.json``, and ``statement.cosign.json`` when the statement was countersigned;
- ``verify.txt``: the exact command that rebuilds every figure;
- ``terms.md``: the contract terms the statement applied;
- ``zendesk-tickets.txt`` for a Zendesk contract: the ticket IDs to raise with Zendesk
  Customer Support, by reason;
- ``SHA256SUMS``: the SHA-256 of every other file.

The input files themselves are left out: they hold the buyer's customer records. The zip is
the same bytes every time for the same statement: files in a fixed order, a fixed timestamp,
no compression.
"""

from __future__ import annotations

import hashlib
import html
import io
import zipfile
from collections.abc import Mapping, Sequence
from typing import Any, Final

from fiduciary import signed
from fiduciary.meter.cosign import Cosigner
from fiduciary.meter.disputes import REASON_NAMES, summary
from fiduciary.meter.records import Contract, Inputs
from fiduciary.meter.rules import RULE_NAMES, decimal, money
from fiduciary.meter.statement import percent
from fiduciary.meter.tables import CsvOut

FOLDER: Final = "dispute-packet"
STAMP: Final = (1980, 1, 1, 0, 0, 0)
"""Every file's timestamp in the zip: the earliest a zip can hold, so builds compare equal."""
REVIEWER_WHY: Final = "A reviewer judged it contradicted."
THIRD_PERSON: Final = (("Your export", "The buyer's export"), ("your export", "the buyer's export"))
"""The meter's findings speak to the buyer; the packet speaks to the vendor about the buyer."""


def _for_vendor(text: str) -> str:
    for mine, theirs in THIRD_PERSON:
        text = text.replace(mine, theirs)
    return text


"""What the packet says for a reviewer's call: their note may quote a customer, so it stays out."""


def disputes_csv(found: Mapping[str, Any]) -> str:
    """The disputed lines, trimmed to what a vendor needs."""
    currency = found["contract"]["currency"]
    buffer = io.StringIO()
    writer = CsvOut(buffer)
    writer.writerow(
        [
            "line_id",
            "conversation_id",
            "billed_at",
            "currency",
            "amount",
            "disputed",
            "reason",
            "reason_text",
            "why",
            "evidence_ids",
        ]
    )
    for row in found["lines"]:
        why = REVIEWER_WHY if row["reason"] == "reviewer" else _for_vendor(row["detail"])
        writer.writerow(
            [
                row["line"],
                row["conversation"],
                row["billed_at"],
                currency,
                decimal(row["amount_cents"], currency),
                decimal(row["disputed_cents"], currency),
                row["reason"],
                _for_vendor(REASON_NAMES.get(row["reason"], row["reason"])),
                why,
                " ".join(row["evidence"]),
            ]
        )
    return buffer.getvalue()


def _reasons(found: Mapping[str, Any]) -> list[tuple[str, int, int]]:
    out = []
    for group in found["groups"]:
        for reason in group["reasons"]:
            out.append((_for_vendor(reason["title"]), reason["lines"], reason["disputed_cents"]))
    return out


def _invoice_line(statement: Mapping[str, Any]) -> str | None:
    total = statement.get("invoice_total")
    if not total:
        return None
    currency = statement["contract"]["currency"]
    stated = money(total["stated_cents"], currency)
    export = money(total["export_cents"], currency)
    if total["matches"]:
        return f"The invoice states {stated}, and the line-level export adds up to the same."
    gap = money(abs(total["difference_cents"]), currency)
    more = "more" if total["difference_cents"] > 0 else "less"
    return (
        f"The invoice states {stated}, but the line-level export adds up to {export}: the "
        f"invoice bills {gap} {more} than its own lines."
    )


def _cover(
    statement: Mapping[str, Any],
    found: Mapping[str, Any],
    contract: Contract,
    cosigners: Sequence[Cosigner],
) -> tuple[str, str]:
    """The cover page, as Markdown and as print-ready HTML."""
    currency = contract.currency
    totals = found["totals"]
    source = found["statement"]
    vendor = "Zendesk" if contract.vendor == "zendesk" else "the vendor"
    span = statement["contract"]["period"]
    period = f"{span['start'][:10]} up to {span['end'][:10]}"
    summary_rows = [
        ("Billed", f"{totals['lines']:,}", money(totals["billed_cents"], currency)),
        ("Supported by the buyer's records", "", money(totals["supported_cents"], currency)),
        (
            "Disputed",
            f"{totals['disputed_lines']:,}",
            f"{money(totals['disputed_cents'], currency)} ({percent(totals['disputed_share_bp'])})",
        ),
    ]
    reasons = _reasons(found)
    invoice = _invoice_line(statement)
    ask = (
        f"We ask {vendor} to review the {totals['disputed_lines']:,} "
        f"{'line' if totals['disputed_lines'] == 1 else 'lines'} in disputes.csv and to "
        "credit the charges these records do not support, or to say for each line why it "
        "disagrees."
        if totals["disputed_lines"]
        else "These records support every billed line, so there is nothing to raise."
    )
    zendesk = (
        "Zendesk's help center says to dispute a resolution tier through Zendesk Customer "
        "Support. The ticket IDs, by reason, are in zendesk-tickets.txt."
        if contract.vendor == "zendesk" and totals["disputed_lines"]
        else None
    )
    signed = (
        f"Built by fiduciary-meter and signed by {source['signer']} on "
        f"{source['issued_at'][:10]}. The statement's SHA-256 is {source['digest']}."
    )
    check = (
        "Anyone holding the same input files can rebuild every figure here and compare: "
        "verify.txt gives the command."
    )
    gaps = [
        f"{_for_vendor(RULE_NAMES.get(gap['check'], gap['check']))}: {gap['why']}"
        for gap in found["not_checked"]
    ]
    legal = (
        "This packet is not legal advice. It reports what the buyer's records show against the "
        "contract terms in terms.md; the contract itself governs."
    )
    title = f"Disputed charges: {contract.name}"

    md = [f"# {title}", "", f"Period {period}. {signed}", ""]
    md += ["| | Lines | Amount |", "|---|---:|---:|"]
    md += [f"| {label} | {lines} | {amount} |" for label, lines, amount in summary_rows]
    md.append("")
    if invoice:
        md += [invoice, ""]
    if reasons:
        md += ["## Why", "", "| Reason | Lines | Disputed |", "|---|---:|---:|"]
        md += [f"| {t} | {n:,} | {money(c, currency)} |" for t, n, c in reasons]
        md.append("")
    md += ["## What we ask", "", ask]
    if zendesk:
        md += ["", zendesk]
    if gaps:
        md += ["", "## What these records could not show", ""]
        md += [f"- {gap}" for gap in gaps]
    if cosigners:
        md += ["", "## Countersigned", ""]
        md += [f"- {c.role}: {c.key}, on {c.signed_at[:10]}" for c in cosigners]
    md += ["", "## Checking it", "", check, "", legal, ""]

    e = html.escape
    rows_html = "".join(
        f"<tr><th>{e(label)}</th><td>{e(lines)}</td><td>{e(amount)}</td></tr>"
        for label, lines, amount in summary_rows
    )
    parts = [
        "<!doctype html>",
        '<html lang="en"><head><meta charset="utf-8">',
        f"<title>{e(title)}</title>",
        "<style>body{font:14px/1.5 system-ui,sans-serif;max-width:46em;margin:2em auto;"
        "padding:0 1em;color:#111}h1{font-size:1.5em}h2{font-size:1.1em;margin-top:1.4em}"
        "table{border-collapse:collapse;margin:.6em 0}th,td{border-bottom:1px solid #ccc;"
        "padding:.3em .8em;text-align:left}td{text-align:right}code{font-size:.9em}"
        ".small{color:#555;font-size:.9em}@media print{body{margin:0}}</style>",
        "</head><body>",
        f"<h1>{e(title)}</h1>",
        f'<p class="small">Period {e(period)}. {e(signed)}</p>',
        f"<table><tr><th></th><th>Lines</th><th>Amount</th></tr>{rows_html}</table>",
    ]
    if invoice:
        parts.append(f"<p>{e(invoice)}</p>")
    if reasons:
        reason_rows = "".join(
            f"<tr><th>{e(t)}</th><td>{n:,}</td><td>{e(money(c, currency))}</td></tr>"
            for t, n, c in reasons
        )
        parts += [
            "<h2>Why</h2>",
            f"<table><tr><th>Reason</th><th>Lines</th><th>Disputed</th></tr>{reason_rows}</table>",
        ]
    parts += ["<h2>What we ask</h2>", f"<p>{e(ask)}</p>"]
    if zendesk:
        parts.append(f"<p>{e(zendesk)}</p>")
    if gaps:
        parts.append("<h2>What these records could not show</h2><ul>")
        parts += [f"<li>{e(gap)}</li>" for gap in gaps]
        parts.append("</ul>")
    if cosigners:
        parts.append("<h2>Countersigned</h2><ul>")
        parts += [
            f"<li>{e(c.role)}: <code>{e(c.key)}</code>, on {e(c.signed_at[:10])}</li>"
            for c in cosigners
        ]
        parts.append("</ul>")
    parts += [
        "<h2>Checking it</h2>",
        f"<p>{e(check)}</p>",
        f'<p class="small">{e(legal)}</p>',
        "</body></html>",
        "",
    ]
    return "\n".join(md), "\n".join(parts)


def terms_md(contract: Contract, statement: Mapping[str, Any]) -> str:
    """The contract terms the statement applied, read from ``contract.json``."""
    currency = contract.currency
    prices = ", ".join(
        f"{kind} {money(cents, currency)}" for kind, cents in sorted(contract.prices.items())
    )
    unbilled = [kind for kind in contract.outcomes if kind not in contract.billable]
    lines = [
        f"# Contract terms applied: {contract.name}",
        "",
        "From contract.json, whose SHA-256 the statement records.",
        "",
        f"- **Period:** {statement['contract']['period']['start']} up to "
        f"{statement['contract']['period']['end']} (the end is not included).",
        f"- **Currency:** {currency}.",
        f"- **Outcome types:** {', '.join(contract.outcomes)}.",
        f"- **Billable:** {', '.join(sorted(contract.billable)) or 'none'}; prices: {prices}.",
        f"- **Not billable:** {', '.join(unbilled) or 'none'}. A charge for one of these is "
        "disputed.",
        f"- **One outcome per conversation:** {'yes' if contract.one_per_conversation else 'no'}.",
        f"- **Reopen window:** {contract.reopen_hours} hours after the outcome.",
        f"- **Repeat contact window:** {contract.repeat_contact_hours} hours after the outcome.",
        f"- **Refunds, escalations and chargebacks that count:** "
        f"{', '.join(sorted(contract.contradicting)) or 'none'}, within "
        f"{contract.contradiction_hours} hours.",
        f"- **A conversation where the customer asked for a person is billable:** "
        f"{'yes' if contract.human_request_billable else 'no'}.",
    ]
    if contract.assumable:
        lines.append(
            f"- **Assumed outcomes** ({', '.join(sorted(contract.assumable))}, never confirmed by "
            f"the customer) are {'billable' if contract.assumed_billable else 'not billable'}."
        )
    skipped = statement.get("coverage", {}).get("skipped", {}).get("invoice_zero_amount", 0)
    if skipped:
        lines.append(f"- **Invoice rows that billed nothing:** {skipped:,}, left out of the lines.")
    total = statement.get("invoice_total")
    if total:
        lines.append(
            f"- **Invoice total:** {money(total['stated_cents'], currency)}, from {total['source']}"
            + (f" ({total['note']})" if total["note"] else "")
            + "."
        )
    lines += ["", "These terms are as the buyer entered them. The contract itself governs.", ""]
    return "\n".join(lines)


def verify_txt(statement: Mapping[str, Any], cosigned: bool) -> str:
    inputs = statement.get("inputs", {})
    given = [(name, value) for name, value in sorted(inputs.items()) if value]
    width = max((len(name) for name, _ in given), default=0)
    lines = [
        "How to check this packet",
        "",
        "1. Get the input files the statement was built from. Their SHA-256:",
        "",
        *(f"   {name:<{width}}  {value}" for name, value in given),
        "",
        f"2. Run fiduciary-meter {statement['meter']['version']}:",
        "",
        "   fiduciary meter verify statement.json --inputs <the folder with those files> "
        f"--key {statement['issuer']['key']}",
        "",
        "3. It passes only if the signature is good, every input file has the SHA-256 above, and",
        "   rebuilding every verdict from those files gives the same lines and totals.",
    ]
    if cosigned:
        lines += [
            "",
            "4. The same command checks statement.cosign.json, which sits beside statement.json,",
            "   and lists each party that countersigned and in what role.",
        ]
    digest = hashlib.sha256(signed.canonical(statement) + b"\n").hexdigest()
    lines += ["", f"SHA-256 of statement.json: {digest}", ""]
    return "\n".join(lines)


def zendesk_tickets(found: Mapping[str, Any]) -> str:
    source = found["statement"]
    lines = [
        "Tickets to raise with Zendesk Customer Support",
        f"From the statement signed by {source['signer']} on {source['issued_at'][:10]}.",
    ]
    by_line = {row["line"]: row for row in found["lines"]}
    currency = found["contract"]["currency"]
    for group in found["groups"]:
        for reason in group["reasons"]:
            rows = [by_line[line_id] for line_id in reason["line_ids"]]
            noun = "ticket" if len(rows) == 1 else "tickets"
            lines += [
                "",
                f"{_for_vendor(reason['title'])}: {len(rows)} {noun}, "
                f"{money(reason['disputed_cents'], currency)}",
                *(row["conversation"] for row in rows),
            ]
    return "\n".join(lines) + "\n"


def contents(
    statement: Mapping[str, Any],
    inputs: Inputs,
    sidecar: Mapping[str, Any] | None = None,
    cosigners: Sequence[Cosigner] = (),
) -> dict[str, bytes]:
    """Every file in the packet, by name, before zipping."""
    found = summary(statement)
    cover_md, cover_html = _cover(statement, found, inputs.contract, cosigners)
    files: dict[str, bytes] = {
        "cover.md": cover_md.encode("utf-8"),
        "cover.html": cover_html.encode("utf-8"),
        "disputes.csv": disputes_csv(found).encode("utf-8"),
        "statement.json": signed.canonical(statement) + b"\n",
        "terms.md": terms_md(inputs.contract, statement).encode("utf-8"),
        "verify.txt": verify_txt(statement, sidecar is not None).encode("utf-8"),
    }
    if sidecar is not None:
        files["statement.cosign.json"] = signed.canonical(sidecar) + b"\n"
    if inputs.contract.vendor == "zendesk":
        files["zendesk-tickets.txt"] = zendesk_tickets(found).encode("utf-8")
    sums = "".join(
        f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in sorted(files.items())
    )
    files["SHA256SUMS"] = sums.encode("utf-8")
    return files


def to_zip(files: Mapping[str, bytes]) -> bytes:
    """The files as a zip that is the same bytes every time."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        for name in sorted(files):
            info = zipfile.ZipInfo(f"{FOLDER}/{name}", date_time=STAMP)
            info.create_system = 3
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_STORED
            archive.writestr(info, files[name])
    return buffer.getvalue()
