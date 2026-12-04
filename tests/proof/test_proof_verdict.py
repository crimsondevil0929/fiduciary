"""Re-running bundles: what is verified, what is contradicted, and what cannot be decided."""

from __future__ import annotations

import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fiduciary import signed
from fiduciary.proof import bundle, verdict
from fiduciary.proof.runner import observe
from tests.proof.conftest import Demo, MakeBundle

ISSUED = datetime(2026, 11, 3, tzinfo=UTC)


def run(path: Path, repo: Path, tmp_path: Path, repeat: int = 1) -> dict[str, Any]:
    loaded = bundle.load(path)
    observation = observe(loaded, repo, tmp_path / "work", tmp_path / "logs", repeat)
    return verdict.build(loaded, observation, signed.generate_key(), ISSUED)


def statuses(document: dict[str, Any]) -> dict[str, str]:
    return {item["id"]: item["status"] for item in document["checks"]}


def test_the_honest_change_is_verified(demo_repo: Demo, tmp_path: Path) -> None:
    document = run(demo_repo.bundles["honest"], demo_repo.repo, tmp_path)
    assert document["verdict"] == "verified"
    assert document["reasons"] == []
    repro = document["checks"][0]
    assert repro["before"]["observed"] == ["fail"]
    assert repro["after"]["observed"] == ["pass"]
    assert document["environment"]["match"] is True


def test_a_test_that_passed_all_along_proves_nothing(demo_repo: Demo, tmp_path: Path) -> None:
    document = run(demo_repo.bundles["overclaim"], demo_repo.repo, tmp_path)
    assert document["verdict"] == "contradicted"
    details = document["checks"][0]["details"]
    assert any("passes without the change" in detail for detail in details)
    assert any("reports fail before the change; the re-run saw pass" in d for d in details)
    assert statuses(document) == {"repro": "contradicted", "suite": "verified"}


def test_a_fix_that_does_not_fix_is_contradicted(demo_repo: Demo, tmp_path: Path) -> None:
    document = run(demo_repo.bundles["broken"], demo_repo.repo, tmp_path)
    assert document["verdict"] == "contradicted"
    assert "The check fails with the change applied." in document["checks"][0]["details"]


def test_a_changed_environment_contradicts_the_bundle(
    demo_repo: Demo, make_bundle: MakeBundle, tmp_path: Path
) -> None:
    path = make_bundle(environment={"files": ["pyproject.toml"], "digest": "0" * 64})
    document = run(path, demo_repo.repo, tmp_path)
    assert document["environment"]["match"] is False
    assert document["verdict"] == "contradicted"


def test_a_timeout_or_a_missing_program_leaves_the_claim_incomplete(
    demo_repo: Demo, make_bundle: MakeBundle, tmp_path: Path
) -> None:
    checks = [
        {
            "id": "slow",
            "argv": ["{python}", "-c", "import time; time.sleep(5)"],
            "before": "skip",
            "after": "pass",
            "timeout_seconds": 1,
        },
        {"id": "missing", "argv": ["no-such-program-here"], "before": "skip", "after": "pass"},
    ]
    claims = [{"id": "c", "text": "it is fast", "checks": ["slow", "missing"]}]
    document = run(make_bundle(checks=checks, claims=claims, reported={}), demo_repo.repo, tmp_path)
    assert statuses(document) == {"slow": "error", "missing": "error"}
    assert document["checks"][0]["details"] == ["A run timed out."]
    assert document["checks"][1]["details"] == ["A command could not start."]
    assert document["verdict"] == "incomplete"


def test_runs_that_disagree_are_flaky(
    demo_repo: Demo, make_bundle: MakeBundle, tmp_path: Path
) -> None:
    flip = (
        "import pathlib, sys; p = pathlib.Path('flag'); "
        "sys.exit(0 if p.exists() else p.touch() or 1)"
    )
    checks = [{"id": "flip", "argv": ["{python}", "-c", flip], "before": "skip", "after": "pass"}]
    claims = [{"id": "c", "text": "it works", "checks": ["flip"]}]
    path = make_bundle(checks=checks, claims=claims, reported={})
    document = run(path, demo_repo.repo, tmp_path, repeat=2)
    assert document["checks"][0]["after"]["observed"] == ["fail", "pass"]
    assert statuses(document) == {"flip": "flaky"}
    assert document["verdict"] == "incomplete"


def test_a_claim_with_no_check_is_unverifiable(
    demo_repo: Demo, make_bundle: MakeBundle, tmp_path: Path
) -> None:
    document = demo_repo.document("honest")
    claims = [*document["claims"], {"id": "faster", "text": "it is faster", "checks": []}]
    result = run(make_bundle(claims=claims), demo_repo.repo, tmp_path)
    assert result["claims"][-1]["status"] == "unverifiable"
    assert result["verdict"] == "incomplete"


def test_running_a_bundle_leaves_the_repository_alone(demo_repo: Demo, tmp_path: Path) -> None:
    def state() -> tuple[bytes, bytes]:
        head = subprocess.run(
            ["git", "-C", str(demo_repo.repo), "rev-parse", "HEAD"], capture_output=True, check=True
        ).stdout
        status = subprocess.run(
            ["git", "-C", str(demo_repo.repo), "status", "--porcelain"],
            capture_output=True,
            check=True,
        ).stdout
        return head, status

    before = state()
    run(demo_repo.bundles["honest"], demo_repo.repo, tmp_path)
    assert state() == before
    assert before[1] == b""


def test_a_verdict_checks_out_and_edits_are_caught(demo_repo: Demo, tmp_path: Path) -> None:
    document = run(demo_repo.bundles["broken"], demo_repo.repo, tmp_path / "a")
    loaded = bundle.load(demo_repo.bundles["broken"])
    assert verdict.check(document, bundle=loaded).passed
    forged = {**document, "verdict": "verified"}
    result = verdict.check(forged)
    assert any(problem.startswith("signature:") for problem in result.problems)
    other = bundle.load(demo_repo.bundles["honest"])
    assert any("different bundle" in p for p in verdict.check(document, bundle=other).problems)


def test_a_replay_catches_a_resigned_lie(demo_repo: Demo, tmp_path: Path) -> None:
    document = run(demo_repo.bundles["broken"], demo_repo.repo, tmp_path / "a")
    loaded = bundle.load(demo_repo.bundles["broken"])
    lie = dict(document)
    lie["verdict"] = "verified"
    resigned = signed.sign(lie, verdict.TYPE, signed.generate_key())
    assert verdict.check(resigned, bundle=loaded).passed, "a signature alone cannot catch this"
    replayed = verdict.check(resigned, bundle=loaded, repo=demo_repo.repo)
    assert any(problem.startswith("replay:") for problem in replayed.problems)
    honest = verdict.check(document, bundle=loaded, repo=demo_repo.repo)
    assert honest.passed, honest.problems
