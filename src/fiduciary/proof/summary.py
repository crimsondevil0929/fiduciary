"""Summaries a person reads after a run (0.3.0): one per verdict, and one per range.

Everything here is drawn from signed verdicts, plus the warnings the safety checks printed
before the run. The warnings are not part of any verdict, and the summary says so. Neither
summary is signed; each names the verdicts it came from by digest and signer.

A verdict's summary groups the claims (verified, contradicted, not verified), lists each check
with what was expected and seen on each side, and lists every command run, passed or failed,
with its exit code and log. A range's summary has one row per commit, its failing checks, and
the first commit that is not verified.
"""

from __future__ import annotations

import json
import shlex
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final

from fiduciary import signed

CLAIM_GROUPS: Final = (
    ("verified", ("verified",)),
    ("contradicted", ("contradicted",)),
    ("not_verified", ("unverifiable", "incomplete")),
)
SIDES: Final = (("before", "the base, with the head's tests"), ("after", "the head"))


def _seen(side: Mapping[str, Any]) -> str:
    observed = side["observed"]
    if side["expected"] == "skip" and not observed:
        return "skipped"
    return "/".join(observed) or "not run"


def verdict_summary(
    document: Mapping[str, Any],
    *,
    warnings: Sequence[str] = (),
    subject: str | None = None,
) -> dict[str, Any]:
    """The summary of one signed verdict."""
    claims = document["claims"]
    grouped = {
        name: [c for c in claims if c["status"] in statuses] for name, statuses in CLAIM_GROUPS
    }
    checks = []
    runs = []
    for check in document["checks"]:
        command = shlex.join(check["argv"])
        checks.append(
            {
                "id": check["id"],
                "command": command,
                "status": check["status"],
                "before": {"expected": check["before"]["expected"], "seen": _seen(check["before"])},
                "after": {"expected": check["after"]["expected"], "seen": _seen(check["after"])},
                "details": list(check["details"]),
            }
        )
        for phase, _ in SIDES:
            side = check[phase]
            for outcome, code, log in zip(
                side["observed"], side["exit_codes"], side["logs"], strict=True
            ):
                runs.append(
                    {
                        "check": check["id"],
                        "side": phase,
                        "command": command,
                        "outcome": outcome,
                        "exit_code": code,
                        "log": log["path"],
                        "log_sha256": log["sha256"],
                    }
                )
    return {
        "verdict": document["verdict"],
        "change": {
            "base": document["change"]["base"],
            "head": document["change"]["head"],
            "subject": subject,
        },
        "source": {
            "digest": signed.digest(document),
            "signer": document["issuer"]["key"],
            "issued_at": document["issued_at"],
            "runner": f"{document['runner']['name']} {document['runner']['version']}",
        },
        "environment": dict(document["environment"]),
        "claims": {
            "counts": {name: len(items) for name, items in grouped.items()},
            "items": [{"id": c["id"], "text": c["text"], "status": c["status"]} for c in claims],
        },
        "checks": checks,
        "runs": runs,
        "reasons": list(document["reasons"]),
        "warnings": list(warnings),
    }


def range_summary(
    entries: Sequence[tuple[str, str, Mapping[str, Any]]],
    *,
    base: str,
    head: str,
    warnings: Sequence[str] = (),
) -> dict[str, Any]:
    """The summary of a range: ``entries`` are ``(folder, subject, verdict)``, oldest first."""
    commits = []
    for folder, subject, document in entries:
        failing = [c["id"] for c in document["checks"] if c["status"] != "verified"]
        commits.append(
            {
                "commit": document["change"]["head"],
                "parent": document["change"]["base"],
                "subject": subject,
                "verdict": document["verdict"],
                "failing_checks": failing,
                "folder": folder,
                "verdict_digest": signed.digest(document),
            }
        )
    counts = {
        verdict: sum(1 for c in commits if c["verdict"] == verdict)
        for verdict in ("verified", "contradicted", "incomplete")
    }
    first = next((c["commit"] for c in commits if c["verdict"] != "verified"), None)
    return {
        "range": {"base": base, "head": head, "commits": len(commits)},
        "counts": counts,
        "first_not_verified": first,
        "commits": commits,
        "warnings": list(warnings),
    }


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


def _warnings(warnings: Sequence[str]) -> list[str]:
    out = ["## Warnings", ""]
    if not warnings:
        return [*out, "The safety checks before the run raised none.", ""]
    out += [f"- {warning}" for warning in warnings]
    return [
        *out,
        "",
        "These come from the safety checks before the run. They are not part of the signed "
        "verdict.",
        "",
    ]


def verdict_markdown(found: Mapping[str, Any], *, replay: str | None = None) -> str:
    change, source, counts = found["change"], found["source"], found["claims"]["counts"]
    title = f"Change {change['base'][:12]} to {change['head'][:12]}"
    if change["subject"]:
        title += f": {change['subject']}"
    out = [
        f"# Proof summary: {found['verdict']}",
        "",
        f"{title}. Signed by `{source['signer']}` on {source['issued_at'][:10]} "
        f"({source['runner']}); the verdict's digest is `{source['digest'][:16]}`.",
        "",
        "## Claims",
        "",
        f"{counts['verified']} verified, {counts['contradicted']} contradicted, "
        f"{counts['not_verified']} not verified.",
        "",
        "| Claim | Status |",
        "|---|---|",
    ]
    out += [f"| {c['text']} | {c['status']} |" for c in found["claims"]["items"]]
    out += [
        "",
        "## Checks",
        "",
        "| Check | Command | Before: expected, seen | After: expected, seen | Status |",
        "|---|---|---|---|---|",
    ]
    for check in found["checks"]:
        before, after = check["before"], check["after"]
        out.append(
            f"| {check['id']} | `{check['command']}` | {before['expected']}, {before['seen']} | "
            f"{after['expected']}, {after['seen']} | {check['status']} |"
        )
    troubled = [c for c in found["checks"] if c["details"]]
    if troubled:
        out.append("")
        for check in troubled:
            out += [f"- **{check['id']}:** {detail}" for detail in check["details"]]
    for title_, wanted in (
        ("Commands that failed", ("fail", "timeout", "error")),
        ("Commands that passed", ("pass",)),
    ):
        runs = [r for r in found["runs"] if r["outcome"] in wanted]
        out += ["", f"## {title_}", ""]
        if not runs:
            out.append("None.")
            continue
        for run in runs:
            side = dict(SIDES)[run["side"]]
            code = "no exit code" if run["exit_code"] is None else f"exit {run['exit_code']}"
            out.append(
                f"- `{run['command']}` on {side}: {run['outcome']}, {code} (log `{run['log']}`)"
            )
    environment = found["environment"]
    files = ", ".join(environment["files"]) or "none listed"
    out += [
        "",
        "## Environment",
        "",
        ("Matches" if environment["match"] else "Differs from") + f" the bundle ({files}).",
        "",
    ]
    if found["reasons"]:
        out += ["## Why it is not verified", ""]
        out += [f"- {reason}" for reason in found["reasons"]]
        out.append("")
    out += _warnings(found["warnings"])
    replay = replay or "fiduciary proof check verdict.json"
    out += ["## Check it yourself", "", "```", replay, "```", ""]
    return "\n".join(out)


def range_markdown(found: Mapping[str, Any]) -> str:
    span, counts = found["range"], found["counts"]
    out = [
        f"# Range summary: {counts['verified']} of {span['commits']} commits verified",
        "",
        f"From {span['base'][:12]} (not included) to {span['head'][:12]}, each commit checked "
        "against its parent along first parents.",
        "",
        f"{_count(counts['verified'], 'commit')} verified, {counts['contradicted']} "
        f"contradicted, {counts['incomplete']} incomplete.",
        "",
    ]
    if found["first_not_verified"]:
        out += [
            f"The first commit that is not verified is `{found['first_not_verified'][:12]}`.",
            "",
        ]
    out += [
        "| # | Commit | Verdict | Failing checks | Subject | Folder |",
        "|---|---|---|---|---|---|",
    ]
    for number, commit in enumerate(found["commits"], 1):
        failing = ", ".join(commit["failing_checks"]) or "-"
        out.append(
            f"| {number} | `{commit['commit'][:12]}` | {commit['verdict']} | {failing} | "
            f"{commit['subject']} | `{commit['folder']}` |"
        )
    out.append("")
    out += _warnings(found["warnings"])
    out += [
        "Each folder holds the commit's bundle, its signed verdict, its logs and its own summary.",
        "",
    ]
    return "\n".join(out)


def write(folder: Path, found: Mapping[str, Any], markdown: str) -> None:
    (folder / "summary.json").write_text(
        json.dumps(found, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (folder / "summary.md").write_text(markdown, encoding="utf-8")
