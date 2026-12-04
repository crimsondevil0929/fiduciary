"""What a person reads: the statement as a short Markdown page, the lines as a spreadsheet, and
the sample a reviewer should look at. Everything here is drawn from the signed statement, so
the page can never say more than the statement does."""

from __future__ import annotations

import io
from collections.abc import Mapping
from typing import Any, Final

from fiduciary.meter.rules import RULE_NAMES, money
from fiduciary.meter.statement import percent
from fiduciary.meter.tables import CsvOut

VERDICT_NAMES: Final[Mapping[str, str]] = {
    "confirmed": "Confirmed",
    "assumed": "Assumed (billable, never confirmed)",
    "contradicted": "Contradicted by later records",
    "not_billable": "Not billable under the contract",
    "unmatched": "Not in your export",
}
DISPUTED: Final = ("contradicted", "not_billable", "unmatched")
LISTED: Final = 50


def _reasons(line: Mapping[str, Any]) -> str:
    findings = [item for item in line["findings"] if item["effect"] != "assumed"]
    return " ".join(item["detail"] for item in findings) or "-"


def markdown(statement: Mapping[str, Any]) -> str:
    contract = statement["contract"]
    totals = statement["totals"]
    currency = contract["currency"]
    start = contract["period"]["start"][:10]
    end = contract["period"]["end"][:10]
    meter = statement["meter"]
    out = [
        f"# Outcome statement: {contract['name']}",
        "",
        f"Contract period {start} up to {end}. Built by {meter['name']} {meter['version']} "
        f"with rules {meter['rules']} on {statement['issued_at'][:10]}.",
        f"Signed by `{statement['issuer']['key']}` (key id `{statement['sig']['key_id']}`).",
        "",
        "## The bill",
        "",
        "| Verdict | Lines | Billed |",
        "|---|---:|---:|",
    ]
    for verdict, name in VERDICT_NAMES.items():
        row = totals["by_verdict"][verdict]
        out.append(f"| {name} | {row['lines']:,} | {money(row['cents'], currency)} |")
    out += [
        f"| **All billed lines** | **{totals['lines']:,}** | "
        f"**{money(totals['billed_cents'], currency)}** |",
        "",
        f"- Supported by your records: {money(totals['supported_cents'], currency)}.",
        f"- Disputed: {money(totals['disputed_cents'], currency)}, "
        f"{percent(totals['disputed_share_bp'])} of the bill"
        + (
            f", including {money(totals['overcharge_cents'], currency)} charged above the "
            "contract price."
            if totals["overcharge_cents"]
            else "."
        ),
    ]
    total = statement.get("invoice_total")
    if total:
        stated = money(total["stated_cents"], currency)
        if total["matches"]:
            out.append(f"- The invoice states {stated}; the line-level export adds up to the same.")
        else:
            out.append(
                f"- The invoice states {stated}, but the line-level export adds up to "
                f"{money(total['export_cents'], currency)}: a gap of "
                f"{money(abs(total['difference_cents']), currency)} the lines do not explain."
            )
    skipped = statement.get("coverage", {}).get("skipped", {}).get("invoice_zero_amount", 0)
    if skipped:
        out.append(f"- {skipped:,} invoice rows that billed nothing were left out of the lines.")
    assumed = totals["by_verdict"]["assumed"]
    if assumed["lines"]:
        out.append(
            f"- {assumed['lines']:,} billed lines rest on a customer who never confirmed the "
            "answer. The contract bills them, so they count as supported; they are the ones "
            "most worth sampling."
        )
    reviewed = totals["reviewed"]
    if reviewed["lines"]:
        out.append(
            f"- A reviewer looked at {reviewed['lines']:,} sampled lines and agreed with the "
            f"meter on {reviewed['agreed']:,}."
        )
    gaps = statement.get("coverage", {}).get("not_checked", [])
    out += ["", "## What could not be checked", ""]
    if gaps:
        for gap in gaps:
            extent = "Not checked" if gap["extent"] == "none" else "Checked in part"
            out.append(
                f"- **{extent}: {RULE_NAMES.get(gap['check'], gap['check'])}.** {gap['why']}"
            )
    else:
        out.append("Every check had the records it needs.")
    out += ["", "## Why lines were disputed or flagged", "", "| Reason | Lines |", "|---|---:|"]
    for rule, count in sorted(totals["by_rule"].items(), key=lambda item: (-item[1], item[0])):
        out.append(f"| {RULE_NAMES.get(rule, rule)} | {count:,} |")
    out += [
        "",
        "A line can have more than one reason. Its verdict is the most serious one.",
        "",
        f"## Lines to raise with the vendor (first {LISTED})",
        "",
        "| Line | Conversation | Billed | Amount | Verdict | Why |",
        "|---|---|---|---:|---|---|",
    ]
    disputed = [line for line in statement["lines"] if line["verdict"] in DISPUTED]
    for line in disputed[:LISTED]:
        out.append(
            f"| {line['line']} | {line['conversation']} | {line['billed']} | "
            f"{money(line['amount_cents'], currency)} | {VERDICT_NAMES[line['verdict']]} | "
            f"{_reasons(line)} |"
        )
    if not disputed:
        out.append("| - | - | - | - | - | Nothing to raise. |")
    out += [
        "",
        f"All {totals['lines']:,} lines, with every reason, are in `lines.csv`. "
        f"The {totals['sampled_lines']:,} lines picked for a reviewer are in `sample.csv`. "
        "The disputed lines, grouped by reason, are in `disputes.md` and `disputes.csv`.",
        "",
        "## Check this statement yourself",
        "",
        "Anyone holding the same input files can rebuild every verdict and compare:",
        "",
        "```",
        "fiduciary meter verify statement.json --inputs <the input folder> "
        f"--key {statement['issuer']['key']}",
        "```",
        "",
        "The statement records the SHA-256 of each input file, so a changed file is caught "
        "before any verdict is compared.",
        "",
    ]
    return "\n".join(out)


def lines_csv(statement: Mapping[str, Any]) -> str:
    """Every line, one row each, for a spreadsheet."""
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
            "verdict",
            "meter_verdict",
            "rules",
            "reasons",
            "evidence",
            "sampled",
            "reviewer_verdict",
        ]
    )
    for line in statement["lines"]:
        writer.writerow(
            [
                line["line"],
                line["conversation"],
                line["billed"],
                line["billed_at"],
                line["amount_cents"],
                line["supported_cents"],
                line["verdict"],
                line["meter_verdict"],
                " ".join(item["rule"] for item in line["findings"]),
                " ".join(item["detail"] for item in line["findings"]),
                " ".join(ref for item in line["findings"] for ref in item["evidence"]),
                "yes" if line["sampled"] else "no",
                "" if line["review"] is None else line["review"]["verdict"],
            ]
        )
    return buffer.getvalue()


def sample_csv(statement: Mapping[str, Any]) -> str:
    """The lines picked for review, ready to fill in and return as ``reviews.csv``."""
    buffer = io.StringIO()
    writer = CsvOut(buffer)
    writer.writerow(
        ["line_id", "conversation_id", "meter_verdict", "reasons", "verdict", "reviewer", "note"]
    )
    for line in statement["lines"]:
        if line["sampled"]:
            reasons = " ".join(item["detail"] for item in line["findings"])
            writer.writerow(
                [line["line"], line["conversation"], line["meter_verdict"], reasons, "", "", ""]
            )
    return buffer.getvalue()
