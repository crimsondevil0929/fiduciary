"""The outcome statement: every line's verdict and the totals, signed, and replayable.

A statement is a FIDU1 document of type ``outcome-statement``. It holds the SHA-256 of every
input file, so whoever checks it knows exactly which records it was built from, and the
meter's verdicts follow from those records alone, so anyone holding them can rebuild the
statement and compare. Checking a statement means three things:

1. the signature is good (and, if asked, made by the expected key);
2. the input files are the ones the statement names;
3. rebuilding from those files gives the same lines and totals.

When the invoice states a total (``invoice_total.json``, or ``fiduciary meter run --billed-total``),
the statement compares it with the sum of the line-level export and signs the comparison
(0.4.0). A total given on the command line is recorded as such, and a check rebuilds the
comparison from the recorded figure.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Final

from agentgov.receipts.signing import Signer

from fiduciary import fidu1, signed
from fiduciary.meter.records import InputError, Inputs, load
from fiduciary.meter.rules import REVIEWABLE, RULES, VERDICTS, Result, coverage, reconcile

TYPE: Final = "outcome-statement"
DOMAIN: Final = fidu1.DOMAINS[TYPE]
"""``FIDU1/outcome-statement/v1\n``, registered with every other FIDU1 domain."""
ENGINE: Final = {"name": "fiduciary-meter", "version": "0.5.2", "rules": RULES}
"""What a statement says built it. The version is the meter's own, not the package's: it
changes only when the same files would give a different statement, so a statement made by the
standalone prototype at 0.5.2 replays here unchanged."""
SIGNED_ONLY: Final = frozenset({"v", "type", "issued_at", "issuer", "sig"})
"""Fields that belong to the signing, not to what the records say."""


def share_bp(part: int, whole: int) -> int:
    """``part`` as a share of ``whole`` in basis points (hundredths of a percent), rounded."""
    return (part * 10_000 + whole // 2) // whole if whole else 0


def percent(bp: int) -> str:
    return f"{bp // 100}.{bp % 100:02d}%"


def totals(results: Sequence[Result]) -> dict[str, Any]:
    by_verdict = {verdict: {"lines": 0, "cents": 0} for verdict in VERDICTS}
    for result in results:
        by_verdict[result.verdict]["lines"] += 1
        by_verdict[result.verdict]["cents"] += result.line.amount_cents
    rules = Counter(finding.rule for result in results for finding in result.findings)
    billed = sum(result.line.amount_cents for result in results)
    supported = sum(result.supported_cents for result in results)
    reviewed = [
        result
        for result in results
        if result.review is not None and result.meter_verdict in REVIEWABLE
    ]
    agreed = sum(
        1
        for result in reviewed
        if result.review is not None
        and result.review.verdict
        == ("contradicted" if result.meter_verdict == "contradicted" else "confirmed")
    )
    return {
        "lines": len(results),
        "billed_cents": billed,
        "supported_cents": supported,
        "disputed_cents": billed - supported,
        "disputed_share_bp": share_bp(billed - supported, billed),
        "overcharge_cents": sum(result.overcharge_cents for result in results),
        "by_verdict": by_verdict,
        "by_rule": dict(sorted(rules.items())),
        "sampled_lines": sum(1 for result in results if result.sampled),
        "reviewed": {"lines": len(reviewed), "agreed": agreed},
    }


def line_document(result: Result) -> dict[str, Any]:
    review = result.review
    return {
        "line": result.line.id,
        "conversation": result.line.conversation,
        "billed": result.line.outcome,
        "billed_at": signed.instant(result.line.billed_at),
        "amount_cents": result.line.amount_cents,
        "meter_verdict": result.meter_verdict,
        "verdict": result.verdict,
        "supported_cents": result.supported_cents,
        "sampled": result.sampled,
        "findings": [finding.document() for finding in result.findings],
        "review": None
        if review is None
        else {"verdict": review.verdict, "reviewer": review.reviewer, "note": review.note},
    }


def invoice_total(inputs: Inputs) -> dict[str, Any] | None:
    """The stated invoice total against the sum of the billed lines, or ``None``."""
    stated = inputs.invoice_total
    if stated is None:
        return None
    export = sum(line.amount_cents for line in inputs.lines)
    return {
        "stated_cents": stated.cents,
        "source": stated.source,
        "note": stated.note,
        "export_cents": export,
        "difference_cents": stated.cents - export,
        "matches": stated.cents == export,
    }


def body(inputs: Inputs, results: Sequence[Result]) -> dict[str, Any]:
    """Everything a statement says about the records: all of it but the signing."""
    contract = inputs.contract
    return {
        "meter": dict(ENGINE),
        "contract": {
            "name": contract.name,
            "digest": signed.digest(contract.document),
            "currency": contract.currency,
            "period": {
                "start": signed.instant(contract.start),
                "end": signed.instant(contract.end),
            },
        },
        "inputs": dict(sorted(inputs.digests.items())),
        "coverage": coverage(inputs),
        "invoice_total": invoice_total(inputs),
        "totals": totals(results),
        "lines": [line_document(result) for result in results],
    }


def build(inputs: Inputs, key: Signer, issued_at: datetime) -> dict[str, Any]:
    """The signed statement for ``inputs``."""
    document = {"v": signed.VERSION, "type": TYPE, **body(inputs, reconcile(inputs))}
    document["issued_at"] = signed.instant(issued_at)
    return signed.sign(document, TYPE, key)


@dataclass
class Check:
    """What checking a statement found."""

    key: str | None = None
    problems: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not self.problems


def _differences(stated: Mapping[str, Any], rebuilt: Mapping[str, Any]) -> list[str]:
    problems = []
    if stated.get("meter") != rebuilt["meter"]:
        problems.append(
            f"replay: the statement was built by {stated.get('meter')}, "
            f"and this is {rebuilt['meter']}"
        )
    for name in ("contract", "coverage", "invoice_total", "totals"):
        if stated.get(name) != rebuilt[name]:
            problems.append(f"replay: the {name} section differs from a rebuild")
    stated_lines = stated.get("lines")
    if not isinstance(stated_lines, list):
        return [*problems, "replay: the statement has no list of lines"]
    if len(stated_lines) != len(rebuilt["lines"]):
        problems.append(
            f"replay: the statement has {len(stated_lines)} lines; a rebuild has "
            f"{len(rebuilt['lines'])}"
        )
    shown = 0
    for old, new in zip(stated_lines, rebuilt["lines"], strict=False):
        if old == new:
            continue
        shown += 1
        if shown > 10:
            continue
        old_verdict = old.get("verdict") if isinstance(old, dict) else None
        if old_verdict != new["verdict"]:
            problems.append(
                f"replay: line {new['line']} says {old_verdict}; a rebuild says {new['verdict']}"
            )
        else:
            problems.append(f"replay: line {new['line']} differs from a rebuild in its details")
    if shown > 10:
        problems.append(f"replay: {shown - 10} more lines differ")
    return problems


def check(statement: Mapping[str, Any], folder: Path, expected_key: str | None = None) -> Check:
    """Check a statement against the files it claims to be built from."""
    result = Check()
    if statement.get("v") != signed.VERSION or statement.get("type") != TYPE:
        result.problems.append("format: this is not a FIDU1 outcome statement")
        return result
    try:
        result.key = signed.verify(statement, TYPE, expected_key)
    except (signed.SignatureError, signed.FormatError) as exc:
        result.problems.append(f"signature: {exc}")
    recorded = statement.get("invoice_total")
    from_option = (
        recorded.get("stated_cents")
        if isinstance(recorded, dict) and recorded.get("source") == "run option"
        else None
    )
    try:
        inputs = load(folder, from_option if isinstance(from_option, int) else None)
    except (InputError, OSError) as exc:
        result.problems.append(f"inputs: {exc}")
        return result
    stated_inputs = statement.get("inputs")
    if stated_inputs != dict(sorted(inputs.digests.items())):
        changed = sorted(
            name
            for name, value in inputs.digests.items()
            if not isinstance(stated_inputs, dict) or stated_inputs.get(name) != value
        )
        result.problems.append(
            "inputs: these files differ from the ones the statement was built from: "
            + ", ".join(changed)
        )
    stated = {name: value for name, value in statement.items() if name not in SIGNED_ONLY}
    rebuilt = body(inputs, reconcile(inputs))
    if signed.canonical(stated) != signed.canonical(rebuilt):
        result.problems.extend(
            _differences(stated, rebuilt) or ["replay: the statement differs from a rebuild"]
        )
    return result


def read(path: Path) -> dict[str, Any]:
    """A statement file, parsed strictly."""
    document = signed.parse(path.read_bytes())
    if not isinstance(document, dict):
        raise signed.FormatError(f"{path}: not a JSON object")
    return document


def write(path: Path, statement: Mapping[str, Any]) -> None:
    """Write a statement as canonical JSON followed by a newline."""
    path.write_bytes(signed.canonical(statement) + b"\n")
