"""The verdict: what the re-run showed, judged against the bundle, and signed.

Each check is one of:

==================  ===========================================================================
``verified``        Every run on each side did what the bundle expects, and what the author
                    reported matches.
``contradicted``    A run did the opposite of what the bundle expects, or the author reported
                    something the runner did not see.
``flaky``           Repeated runs of the same command on the same side disagreed.
``error``           A command timed out or could not start.
==================  ===========================================================================

A claim is ``verified`` when all its checks are, ``contradicted`` when any is, ``unverifiable``
when it names no check, and ``incomplete`` otherwise. The bundle as a whole is
``contradicted`` if any claim is, or if the environment files differ from the ones the bundle
names; ``verified`` if every claim is; and ``incomplete`` otherwise.

Replaying a verdict means running the bundle again and comparing outcomes and verdicts.
Log contents are not compared, because test runners print timings.
"""

from __future__ import annotations

import platform
import shlex
import sys
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Final

from agentgov.receipts.signing import Signer

from fiduciary import fidu1, signed
from fiduciary.proof.bundle import SCHEMA, Bundle, Check
from fiduciary.proof.runner import Observation, Run, argv_of, observe

TYPE: Final = "proof-verdict"
DOMAIN: Final = fidu1.DOMAINS[TYPE]
VERSION: Final = "0.3.0"
"""The runner's own version, which a verdict records: proof's, not the package's."""


def _expected(expected: str, runs: Sequence[Run]) -> bool:
    return expected in ("any", "skip") or all(run.outcome == expected for run in runs)


def judge_check(
    check: Check, runs: Mapping[str, Sequence[Run]], reported: Mapping[str, str]
) -> tuple[str, list[str]]:
    """A check's status and the plain reasons for it."""
    details: list[str] = []
    outcomes = {phase: [run.outcome for run in runs[phase]] for phase in ("before", "after")}
    if any(outcome in ("timeout", "error") for side in outcomes.values() for outcome in side):
        stuck = [o for side in outcomes.values() for o in side if o in ("timeout", "error")]
        details.append("A run timed out." if "timeout" in stuck else "A command could not start.")
        return "error", details
    if any(len(set(side)) > 1 for side in outcomes.values()):
        details.append("Repeated runs on the same side disagreed, so the check is flaky.")
        return "flaky", details
    contradicted = False
    if outcomes["before"] and not _expected(check.before, runs["before"]):
        contradicted = True
        if check.before == "fail":
            details.append(
                "The check passes without the change, so it does not show the problem the "
                "change claims to fix."
            )
        else:
            details.append("The check already fails before the change.")
    if not _expected(check.after, runs["after"]):
        contradicted = True
        if check.after == "pass":
            details.append("The check fails with the change applied.")
        else:
            details.append("The check passes with the change, but the bundle expects a failure.")
    for phase, said in sorted(reported.items()):
        seen = outcomes[phase]
        if seen and seen[0] != said:
            contradicted = True
            details.append(
                f"The bundle reports {said} {phase} the change; the re-run saw {seen[0]}."
            )
    if contradicted:
        return "contradicted", details
    return "verified", details


@dataclass
class Judgment:
    checks: dict[str, tuple[str, list[str]]]
    claims: dict[str, str]
    environment_match: bool
    verdict: str
    reasons: list[str] = field(default_factory=list)


def judge(bundle: Bundle, observation: Observation) -> Judgment:
    checks = {
        check.id: judge_check(check, observation.runs[check.id], bundle.reported.get(check.id, {}))
        for check in bundle.checks
    }
    claims: dict[str, str] = {}
    for claim in bundle.claims:
        statuses = [checks[ref][0] for ref in claim.checks]
        if not statuses:
            claims[claim.id] = "unverifiable"
        elif "contradicted" in statuses:
            claims[claim.id] = "contradicted"
        elif all(status == "verified" for status in statuses):
            claims[claim.id] = "verified"
        else:
            claims[claim.id] = "incomplete"
    match = observation.environment_digest == bundle.environment_digest
    reasons = []
    if not match:
        reasons.append("The environment files differ from the ones the bundle lists.")
    for claim in bundle.claims:
        if claims[claim.id] != "verified":
            reasons.append(f"Claim {claim.id} is {claims[claim.id]}.")
    if not match or "contradicted" in claims.values():
        verdict = "contradicted"
    elif all(status == "verified" for status in claims.values()):
        verdict = "verified"
    else:
        verdict = "incomplete"
    return Judgment(checks, claims, match, verdict, reasons)


def _side(expected: str, runs: Sequence[Run]) -> dict[str, Any]:
    return {
        "expected": expected,
        "observed": [run.outcome for run in runs],
        "exit_codes": [run.exit_code for run in runs],
        "logs": [{"path": run.log, "sha256": run.log_sha256} for run in runs],
    }


def body(bundle: Bundle, observation: Observation, judgment: Judgment) -> dict[str, Any]:
    """Everything the verdict says about the run: all of it but the signing."""
    return {
        "runner": {
            "name": "fiduciary-proof",
            "version": VERSION,
            "python": platform.python_version(),
            "platform": f"{sys.platform}-{platform.machine()}",
        },
        "bundle": {"schema": SCHEMA, "digest": bundle.digest, "author": dict(bundle.author)},
        "change": {"base": bundle.base, "head": bundle.head},
        "environment": {
            "files": sorted(bundle.environment_files),
            "claimed": bundle.environment_digest,
            "observed": observation.environment_digest,
            "match": judgment.environment_match,
        },
        "checks": [
            {
                "id": check.id,
                "argv": list(check.argv),
                "before": _side(check.before, observation.runs[check.id]["before"]),
                "after": _side(check.after, observation.runs[check.id]["after"]),
                "status": judgment.checks[check.id][0],
                "details": judgment.checks[check.id][1],
            }
            for check in bundle.checks
        ],
        "claims": [
            {
                "id": claim.id,
                "text": claim.text,
                "checks": list(claim.checks),
                "status": judgment.claims[claim.id],
            }
            for claim in bundle.claims
        ],
        "verdict": judgment.verdict,
        "reasons": judgment.reasons,
    }


def build(
    bundle: Bundle, observation: Observation, key: Signer, issued_at: datetime
) -> dict[str, Any]:
    """The signed verdict."""
    document = {
        "v": signed.VERSION,
        "type": TYPE,
        **body(bundle, observation, judge(bundle, observation)),
    }
    document["issued_at"] = signed.instant(issued_at)
    return signed.sign(document, TYPE, key)


def commands(bundle: Bundle) -> list[str]:
    """The commands a run will execute, as a person would type them."""
    return [shlex.join(argv_of(check)) for check in bundle.checks]


@dataclass
class VerdictCheck:
    key: str | None = None
    problems: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not self.problems


def outcomes(document: Mapping[str, Any]) -> dict[str, Any]:
    """What a replay compares: per check, observed outcomes and status; and the verdict."""
    checks = document.get("checks")
    summary: dict[str, Any] = {"verdict": document.get("verdict")}
    if isinstance(checks, list):
        for item in checks:
            if isinstance(item, dict):
                summary[str(item.get("id"))] = (
                    item.get("status"),
                    (item.get("before") or {}).get("observed"),
                    (item.get("after") or {}).get("observed"),
                )
    return summary


def check(
    document: Mapping[str, Any],
    expected_key: str | None = None,
    bundle: Bundle | None = None,
    repo: Path | None = None,
) -> VerdictCheck:
    """Check a verdict's signature; with a bundle, that it is this bundle's; with a repository,
    that running the bundle again gives the same outcomes."""
    result = VerdictCheck()
    if document.get("v") != signed.VERSION or document.get("type") != TYPE:
        result.problems.append("format: this is not a FIDU1 proof verdict")
        return result
    try:
        result.key = signed.verify(document, TYPE, expected_key)
    except (signed.SignatureError, signed.FormatError) as exc:
        result.problems.append(f"signature: {exc}")
    if bundle is not None:
        stated = document.get("bundle")
        if not isinstance(stated, dict) or stated.get("digest") != bundle.digest:
            result.problems.append("bundle: the verdict was made for a different bundle")
    if repo is not None:
        if bundle is None:
            raise ValueError("a replay needs the bundle")
        with tempfile.TemporaryDirectory(prefix="fidproof-replay-") as tmp:
            work = Path(tmp)
            observation = observe(bundle, repo, work / "work", work / "logs")
            again = body(bundle, observation, judge(bundle, observation))
        if outcomes(again) != outcomes(document):
            result.problems.append(
                f"replay: running the bundle again gives {again['verdict']}, with different "
                "outcomes from the ones the verdict records"
            )
    return result


def read(path: Path) -> dict[str, Any]:
    document = signed.parse(path.read_bytes())
    if not isinstance(document, dict):
        raise signed.FormatError(f"{path}: not a JSON object")
    return document


def write(path: Path, document: Mapping[str, Any]) -> None:
    path.write_bytes(signed.canonical(document) + b"\n")
