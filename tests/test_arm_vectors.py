"""The files the standalone prototypes made, held against the code that replaced them (1.23.0).

``vectors/meter/`` and ``vectors/proof/`` were written once, by fiduciary-meter 0.5.2 and
fiduciary-proof 0.3.0 before they moved into this package, with keys derived from the labels
below (test keys that protect nothing). ``fiduciary.meter`` must rebuild the statement and the
counter-signature byte for byte, and ``fiduciary.proof`` must replay both verdicts against the
demo repository it builds itself. A change that breaks either breaks every file the prototypes
made, so it fails here first.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest
from agentgov.receipts.signing import Ed25519Signer

from fiduciary import signed
from fiduciary.meter import cli as meter_cli
from fiduciary.meter import cosign, statement
from fiduciary.meter.records import load
from fiduciary.meter.rules import RULES
from fiduciary.proof import bundle, demo, verdict

ROOT = Path(__file__).resolve().parent.parent
METER = ROOT / "vectors" / "meter"
PROOF = ROOT / "vectors" / "proof"


def _key(label: str) -> Ed25519Signer:
    return Ed25519Signer(hashlib.sha256(label.encode("ascii")).digest())


BUYER = _key("fiduciary meter vector: buyer")
AUDITOR = _key("fiduciary meter vector: auditor")
RUNNER = _key("fiduciary proof vector: runner")


def test_the_meter_rebuilds_the_prototypes_statement_byte_for_byte() -> None:
    made = statement.build(load(METER / "inputs"), BUYER, datetime(2026, 11, 25, 12, tzinfo=UTC))
    assert signed.canonical(made) + b"\n" == (METER / "statement.json").read_bytes()
    assert made["meter"] == {
        "name": "fiduciary-meter",
        "version": "0.5.2",
        "rules": RULES,
    }
    totals = made["totals"]
    assert (totals["lines"], totals["disputed_cents"]) == (107, 3650)
    assert {k: v["lines"] for k, v in totals["by_verdict"].items()} == {
        "confirmed": 84,
        "assumed": 0,
        "contradicted": 10,
        "not_billable": 11,
        "unmatched": 2,
    }


def test_the_meter_rebuilds_the_prototypes_countersignature_byte_for_byte() -> None:
    document = statement.read(METER / "statement.json")
    entry = cosign.countersign(document, AUDITOR, "auditor", datetime(2026, 11, 26, 9, tzinfo=UTC))
    assert (
        signed.canonical(cosign.add(None, document, entry)) + b"\n"
        == (METER / "statement.cosign.json").read_bytes()
    )


def test_the_prototypes_statement_verifies_with_its_cosigner(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    copy = tmp_path / "statement.json"
    shutil.copyfile(METER / "statement.json", copy)
    shutil.copyfile(METER / "statement.cosign.json", tmp_path / "statement.cosign.json")
    buyer, auditor = BUYER.public_key().spec(), AUDITOR.public_key().spec()
    args = ["verify", str(copy), "--inputs", str(METER / "inputs"), "--key", buyer]
    assert meter_cli.main([*args, "--cosigner", f"auditor={auditor}"]) == 0
    assert f"countersigned by {auditor} as auditor" in capsys.readouterr().out
    assert meter_cli.main([*args, "--cosigner", f"vendor={auditor}"]) == 1


def test_a_changed_input_file_fails_the_prototypes_statement(tmp_path: Path) -> None:
    inputs = tmp_path / "inputs"
    shutil.copytree(METER / "inputs", inputs)
    path = inputs / "events.csv"
    path.write_bytes(
        path.read_bytes().replace(
            b"SYN-10002,SYN-R-0001,Reopened", b"SYN-10003,SYN-R-0001,Reopened", 1
        )
    )
    found = statement.check(statement.read(METER / "statement.json"), inputs)
    assert not found.passed
    assert any("events.csv" in problem for problem in found.problems)
    assert any(problem.startswith("replay:") for problem in found.problems)


@pytest.fixture(scope="module")
def repo(tmp_path_factory: pytest.TempPathFactory) -> Path:
    built, bundles = demo.build(tmp_path_factory.mktemp("proof-demo"))
    for name in ("honest", "overclaim"):
        # fixed names and dates: the same commits as the prototype's, on any machine
        assert bundles[name].read_bytes() == (PROOF / f"{name}.bundle.json").read_bytes()
    return built


@pytest.mark.parametrize(
    ("name", "expected"), [("honest", "verified"), ("overclaim", "contradicted")]
)
def test_proof_replays_the_prototypes_verdicts_from_clean_checkouts(
    repo: Path, name: str, expected: str
) -> None:
    document = verdict.read(PROOF / f"{name}.verdict.json")
    assert document["verdict"] == expected
    assert document["runner"]["name"] == "fiduciary-proof"
    change = bundle.load(PROOF / f"{name}.bundle.json")
    found = verdict.check(document, RUNNER.public_key().spec(), change, repo)
    assert found.passed, found.problems
    assert found.key == RUNNER.public_key().spec()


def test_a_verdict_edited_to_say_verified_fails_its_signature_and_its_replay(
    repo: Path,
) -> None:
    document = json.loads((PROOF / "overclaim.verdict.json").read_text(encoding="utf-8"))
    document["verdict"] = "verified"
    change = bundle.load(PROOF / "overclaim.bundle.json")
    found = verdict.check(document, RUNNER.public_key().spec(), change)
    assert any(problem.startswith("signature:") for problem in found.problems)
    forged = signed.sign(document, verdict.TYPE, signed.generate_key())
    again = verdict.check(forged, None, change, repo)
    assert any(problem.startswith("replay:") for problem in again.problems)
