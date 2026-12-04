"""The dispute summary (0.3.0): what to raise with the vendor, grouped by verdict and reason.

Everything here is drawn from a signed statement and nothing else, so the summary can never
say more than the statement does. Each disputed cent is counted once:

- a line whose verdict is ``contradicted``, ``not_billable`` or ``unmatched`` disputes what it
  was billed less what the records support, under the one reason that decided its verdict
  (the most serious finding, in the order of :data:`ORDER`; a reviewer's overrule is its own
  reason);
- a line the records support but that was billed above the contract price disputes the
  difference, under ``price``.

So the groups add up to the statement's ``disputed_cents`` exactly. Findings that change no
amount (a different outcome type, an assumed resolution the contract bills) are listed apart as
flags, and so is every check the inputs could not support.

Three files come out: ``disputes.md`` to read and forward, ``disputes.csv`` with one row per
disputed line, and ``disputes.json`` with the same groups for a program. None of them is
signed; each names the statement it came from by its digest and signer.
"""

from __future__ import annotations

import io
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final

from fiduciary import signed
from fiduciary.meter.rules import RULE_NAMES, money
from fiduciary.meter.statement import percent, share_bp
from fiduciary.meter.tables import CsvOut

CATEGORIES: Final[tuple[tuple[str, str, str, tuple[str, ...]], ...]] = (
    (
        "outcome-did-not-hold",
        "The outcome did not hold",
        "contradicted",
        (
            "reopened",
            "repeat-contact",
            "refund-after",
            "escalation-after",
            "chargeback-after",
            "reviewer",
        ),
    ),
    (
        "not-billable",
        "Not billable under the contract",
        "not_billable",
        (
            "outside-period",
            "duplicate",
            "no-outcome",
            "excluded-type",
            "type-mismatch",
            "human-requested",
            "assumed",
        ),
    ),
    ("not-in-export", "Not in your records", "unmatched", ("unmatched",)),
    ("above-price", "Charged above the contract price", "billable", ("price",)),
)
"""Each group: its key, its heading, the verdict it holds, and its reasons in order."""

ORDER: Final = tuple(rule for *_, rules in CATEGORIES for rule in rules)
DISPUTED_VERDICTS: Final = frozenset({"contradicted", "not_billable", "unmatched"})
REASON_NAMES: Final[Mapping[str, str]] = {
    **RULE_NAMES,
    "reviewer": "A reviewer judged it contradicted",
    "price": "Charged above the contract price",
}
LISTED: Final = 25
"""Lines shown under each reason in ``disputes.md``; ``disputes.csv`` has all of them."""


def _deciding(line: Mapping[str, Any]) -> dict[str, Any] | None:
    """The finding that decided a disputed line's verdict, or ``None`` for a reviewer's call."""
    if line["verdict"] != line["meter_verdict"]:
        return None
    hits = [item for item in line["findings"] if item["effect"] == line["verdict"]]
    hits.sort(key=lambda item: ORDER.index(item["rule"]) if item["rule"] in ORDER else len(ORDER))
    return hits[0] if hits else None


def _row(line: Mapping[str, Any]) -> dict[str, Any] | None:
    """One disputed line, or ``None`` when the line disputes nothing."""
    disputed = line["amount_cents"] - line["supported_cents"]
    if disputed <= 0:
        return None
    if line["verdict"] in DISPUTED_VERDICTS:
        finding = _deciding(line)
        if finding is None:
            reviewer = line["review"]["reviewer"] if line["review"] else "a reviewer"
            rule, detail, evidence = "reviewer", f"Judged contradicted by {reviewer}.", []
            if line["review"] and line["review"]["note"]:
                detail += f" {line['review']['note']}"
        else:
            rule, detail, evidence = finding["rule"], finding["detail"], finding["evidence"]
    else:
        price = next((item for item in line["findings"] if item["rule"] == "price"), None)
        rule = "price"
        detail = price["detail"] if price else "Billed above what the records support."
        evidence = []
    others = [
        item["rule"]
        for item in line["findings"]
        if item["rule"] != rule and item["effect"] in DISPUTED_VERDICTS | {"note"}
    ]
    category = next(key for key, _, _, rules in CATEGORIES if rule in rules)
    return {
        "line": line["line"],
        "conversation": line["conversation"],
        "billed": line["billed"],
        "billed_at": line["billed_at"],
        "amount_cents": line["amount_cents"],
        "supported_cents": line["supported_cents"],
        "disputed_cents": disputed,
        "verdict": line["verdict"],
        "category": category,
        "reason": rule,
        "detail": detail,
        "evidence": list(evidence),
        "also": others,
    }


def summary(statement: Mapping[str, Any]) -> dict[str, Any]:
    """The dispute summary of a statement, as plain data."""
    contract, totals = statement["contract"], statement["totals"]
    rows = [row for line in statement["lines"] if (row := _row(line)) is not None]
    groups = []
    for key, title, verdict, rules in CATEGORIES:
        mine = [row for row in rows if row["category"] == key]
        reasons = []
        for rule in rules:
            hits = [row for row in mine if row["reason"] == rule]
            if hits:
                reasons.append(
                    {
                        "reason": rule,
                        "title": REASON_NAMES.get(rule, rule),
                        "lines": len(hits),
                        "disputed_cents": sum(row["disputed_cents"] for row in hits),
                        "line_ids": [row["line"] for row in hits],
                    }
                )
        groups.append(
            {
                "category": key,
                "title": title,
                "verdict": verdict,
                "lines": len(mine),
                "disputed_cents": sum(row["disputed_cents"] for row in mine),
                "reasons": reasons,
            }
        )
    lines = statement["lines"]
    flags = []
    mismatched = [
        x["line"]
        for x in lines
        if any(f["rule"] == "type-mismatch" and f["effect"] == "note" for f in x["findings"])
    ]
    if mismatched:
        flags.append(
            {
                "flag": "type-mismatch",
                "title": "Billed as a different outcome type than your export records",
                "lines": len(mismatched),
                "line_ids": mismatched,
            }
        )
    assumed = [x["line"] for x in lines if x["verdict"] == "assumed" and x["supported_cents"] > 0]
    if assumed:
        flags.append(
            {
                "flag": "assumed",
                "title": "Assumed resolutions the contract bills: never confirmed by the customer",
                "lines": len(assumed),
                "line_ids": assumed,
            }
        )
    disputed = sum(row["disputed_cents"] for row in rows)
    assert disputed == totals["disputed_cents"], "the groups must add up to the statement"
    return {
        "statement": {
            "digest": signed.digest(statement),
            "signer": statement["issuer"]["key"],
            "key_id": statement["sig"]["key_id"],
            "issued_at": statement["issued_at"],
            "meter": f"{statement['meter']['name']} {statement['meter']['version']}",
        },
        "contract": {
            "name": contract["name"],
            "currency": contract["currency"],
            "period": contract["period"],
        },
        "totals": {
            "lines": totals["lines"],
            "billed_cents": totals["billed_cents"],
            "supported_cents": totals["supported_cents"],
            "disputed_cents": disputed,
            "disputed_lines": len(rows),
            "disputed_share_bp": share_bp(disputed, totals["billed_cents"]),
        },
        "groups": groups,
        "flags": flags,
        "not_checked": list(statement.get("coverage", {}).get("not_checked", [])),
        "invoice_total": statement.get("invoice_total"),
        "skipped_zero_amount": statement.get("coverage", {})
        .get("skipped", {})
        .get("invoice_zero_amount", 0),
        "lines": rows,
    }


def to_json(found: Mapping[str, Any]) -> str:
    return json.dumps(found, indent=2, ensure_ascii=False) + "\n"


def to_csv(found: Mapping[str, Any]) -> str:
    """One row per disputed line."""
    buffer = io.StringIO()
    writer = CsvOut(buffer)
    writer.writerow(
        [
            "line_id",
            "conversation_id",
            "billed_outcome",
            "billed_at",
            "amount_cents",
            "supported_cents",
            "disputed_cents",
            "verdict",
            "category",
            "reason",
            "reason_text",
            "detail",
            "evidence",
            "other_reasons",
        ]
    )
    for row in found["lines"]:
        writer.writerow(
            [
                row["line"],
                row["conversation"],
                row["billed"],
                row["billed_at"],
                row["amount_cents"],
                row["supported_cents"],
                row["disputed_cents"],
                row["verdict"],
                row["category"],
                row["reason"],
                REASON_NAMES.get(row["reason"], row["reason"]),
                row["detail"],
                " ".join(row["evidence"]),
                " ".join(row["also"]),
            ]
        )
    return buffer.getvalue()


def _count(n: int, noun: str) -> str:
    return f"{n:,} {noun}" if n == 1 else f"{n:,} {noun}s"


def invoice_lines(found: Mapping[str, Any], cash: Any) -> list[str]:
    """What the summary says about the invoice's stated total and the rows left out."""
    out = []
    total = found.get("invoice_total")
    if total:
        if total["matches"]:
            out.append(
                f"The invoice states {cash(total['stated_cents'])}, and the line-level export "
                "adds up to the same."
            )
        else:
            more = "more" if total["difference_cents"] > 0 else "less"
            out.append(
                f"**The invoice states {cash(total['stated_cents'])}, but the line-level export "
                f"adds up to {cash(total['export_cents'])}:** the invoice bills "
                f"{cash(abs(total['difference_cents']))} {more} than its own lines. That gap is "
                "not in the disputed total above, which counts lines."
            )
    skipped = found.get("skipped_zero_amount", 0)
    if skipped:
        noun = "row" if skipped == 1 else "rows"
        out.append(f"{skipped:,} invoice {noun} that billed nothing were left out of the lines.")
    return [*out, ""] if out else []


def to_markdown(found: Mapping[str, Any]) -> str:
    """A page to read, and to forward with ``disputes.csv``."""
    contract, totals, source = found["contract"], found["totals"], found["statement"]
    currency = contract["currency"]

    def cash(cents: int) -> str:
        return money(cents, currency)

    out = [
        f"# Disputed lines: {contract['name']}",
        "",
        f"Contract period {contract['period']['start'][:10]} up to "
        f"{contract['period']['end'][:10]}. Drawn from the statement signed by "
        f"`{source['signer']}` on {source['issued_at'][:10]} ({source['meter']}). The "
        f"statement's digest is `{source['digest'][:16]}`; every figure here comes from it.",
        "",
        "## Summary",
        "",
        "| | Lines | Amount |",
        "|---|---:|---:|",
        f"| Billed | {totals['lines']:,} | {cash(totals['billed_cents'])} |",
        f"| Supported by your records | | {cash(totals['supported_cents'])} |",
        f"| **Disputed** | **{totals['disputed_lines']:,}** | "
        f"**{cash(totals['disputed_cents'])}** ({percent(totals['disputed_share_bp'])}) |",
        "",
    ]
    out += invoice_lines(found, cash)
    if not totals["disputed_lines"]:
        out += ["Nothing to dispute: your records support every billed line.", ""]
    else:
        out += [
            "## Disputed, by reason",
            "",
            "| Reason | Lines | Disputed |",
            "|---|---:|---:|",
        ]
        for group in found["groups"]:
            if not group["lines"]:
                continue
            out.append(
                f"| **{group['title']}** | **{group['lines']:,}** | "
                f"**{cash(group['disputed_cents'])}** |"
            )
            if len(group["reasons"]) == 1:
                continue
            for reason in group["reasons"]:
                out.append(
                    f"| {reason['title']} | {reason['lines']:,} | "
                    f"{cash(reason['disputed_cents'])} |"
                )
        out += [
            "",
            "Each line is counted once, under the reason that decided its verdict. The other "
            "reasons a line has are in the other_reasons column of `disputes.csv`.",
            "",
        ]
    if found["flags"]:
        out += ["## Flags that change no amount", ""]
        out += [f"- {_count(flag['lines'], 'line')}: {flag['title']}." for flag in found["flags"]]
        out.append("")
    out += ["## What could not be checked", ""]
    if found["not_checked"]:
        for gap in found["not_checked"]:
            extent = "Not checked" if gap["extent"] == "none" else "Checked in part"
            name = REASON_NAMES.get(gap["check"], gap["check"])
            out.append(f"- **{extent}: {name}.** {gap['why']}")
        out += [
            "",
            "A missing table or column is never read as nothing happened. Lines these checks "
            "would have caught may be among the supported ones.",
        ]
    else:
        out.append("Every check had the records it needs.")
    out.append("")
    if totals["disputed_lines"]:
        out += ["## Line by line", ""]
        by_line = {row["line"]: row for row in found["lines"]}
        for group in found["groups"]:
            for reason in group["reasons"]:
                out += [
                    f"### {reason['title']}: {_count(reason['lines'], 'line')}, "
                    f"{cash(reason['disputed_cents'])}",
                    "",
                    "| Line | Conversation | Billed on | Disputed | Why | Evidence |",
                    "|---|---|---|---:|---|---|",
                ]
                for line_id in reason["line_ids"][:LISTED]:
                    row = by_line[line_id]
                    evidence = ", ".join(row["evidence"]) or "-"
                    out.append(
                        f"| {row['line']} | {row['conversation']} | {row['billed_at'][:10]} | "
                        f"{cash(row['disputed_cents'])} | {row['detail']} | {evidence} |"
                    )
                left = reason["lines"] - LISTED
                if left > 0:
                    out.append(f"| | | | | {_count(left, 'more line')} in disputes.csv | |")
                out.append("")
    out += [
        "## Sending this to the vendor",
        "",
        "Send `disputes.csv` with `statement.json`. Anyone holding the same input files, the "
        "vendor included, can rebuild every verdict and compare:",
        "",
        "```",
        "fiduciary meter verify statement.json --inputs <the input folder> "
        f"--key {source['signer']}",
        "```",
        "",
        "This summary is not signed. The statement is, and the summary identifies it by digest.",
        "",
    ]
    return "\n".join(out)


def write(folder: Path, statement: Mapping[str, Any]) -> Sequence[str]:
    """Write the three files into ``folder`` and return their names."""
    found = summary(statement)
    (folder / "disputes.md").write_text(to_markdown(found), encoding="utf-8")
    (folder / "disputes.csv").write_text(to_csv(found), encoding="utf-8")
    (folder / "disputes.json").write_text(to_json(found), encoding="utf-8")
    return ("disputes.md", "disputes.csv", "disputes.json")
