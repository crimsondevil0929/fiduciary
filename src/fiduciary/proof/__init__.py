"""Fiduciary Proof (1.23.0): agent changes that carry their own proof.

An agent (or a person) hands over a change with a bundle: what it claims, the commands that
show it, and what each command should do before and after the change. The runner rebuilds both
sides from git in clean copies, runs every command itself, never trusting the agent's logs, and
signs a verdict a reviewer or an auditor can check, and replay. No model is involved.
``fiduciary proof`` is its command line, ``docs/PROOF.md`` its guide and
``docs/PROOF_FORMAT.md`` its formats::

    from fiduciary import proof, signed

    checks = proof.parse_checks(["suite={python} -m pytest -q"])
    change = proof.parse_bundle(proof.make_bundle(repo, "main~1", "main", checks))  # runs nothing
    seen = proof.observe(change, repo, work, logs)                       # runs every command
    verdict = proof.build_verdict(change, seen, signed.read_key(key_file), issued_at)
    found = proof.check_verdict(verdict, expected_key, change, repo)     # signature and replay

A verdict is a FIDU1 document of type ``proof-verdict``, signed through
:mod:`fiduciary.signed`. The commands a bundle lists run on the machine that verifies it, with
that user's permissions: proof is not a sandbox.
"""

from fiduciary.proof.bundle import SCHEMA, Bundle, BundleError, Check, Claim
from fiduciary.proof.bundle import load as load_bundle
from fiduciary.proof.bundle import parse as parse_bundle
from fiduciary.proof.local import LocalError, make_bundle, parse_checks, preflight
from fiduciary.proof.runner import Observation, Run, RunError, observe
from fiduciary.proof.verdict import VERSION, Judgment, VerdictCheck, judge
from fiduciary.proof.verdict import build as build_verdict
from fiduciary.proof.verdict import check as check_verdict
from fiduciary.proof.verdict import read as read_verdict
from fiduciary.proof.verdict import write as write_verdict

__all__ = [
    "SCHEMA",
    "VERSION",
    "Bundle",
    "BundleError",
    "Check",
    "Claim",
    "Judgment",
    "LocalError",
    "Observation",
    "Run",
    "RunError",
    "VerdictCheck",
    "build_verdict",
    "check_verdict",
    "judge",
    "load_bundle",
    "make_bundle",
    "observe",
    "parse_bundle",
    "parse_checks",
    "preflight",
    "read_verdict",
    "write_verdict",
]
