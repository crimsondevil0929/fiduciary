"""Summaries of verify and range runs (0.3.0)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from fiduciary.proof import summary
from fiduciary.proof.cli import main
from tests.proof.conftest import Demo, MakeBundle
from tests.proof.test_proof_local import CODE, NEG, SUITE, TEST, commit, run_git


def _key(tmp_path: Path) -> str:
    key = tmp_path / "key.key"
    if not key.exists():
        main(["keygen", "--out", str(key)])
    return str(key)


def test_a_verify_summary_groups_claims_and_lists_every_command(
    demo_repo: Demo, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "overclaim"
    args = ["verify", str(demo_repo.bundles["overclaim"]), "--repo", str(demo_repo.repo)]
    assert main([*args, "--key", _key(tmp_path), "--out", str(out), "--allow-run"]) == 1
    assert "Summary:" in capsys.readouterr().out
    found = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    signed = json.loads((out / "verdict.json").read_text(encoding="utf-8"))
    assert found["verdict"] == signed["verdict"] == "contradicted"
    assert found["claims"]["counts"] == {"verified": 1, "contradicted": 1, "not_verified": 0}
    repro = next(c for c in found["checks"] if c["id"] == "repro")
    assert repro["before"] == {"expected": "fail", "seen": "pass"}
    assert repro["status"] == "contradicted" and repro["details"]
    sides = {(r["check"], r["side"]): r["outcome"] for r in found["runs"]}
    assert sides[("repro", "before")] == "pass" and sides[("suite", "after")] == "pass"
    assert all((out / "logs" / r["log"]).is_file() for r in found["runs"])
    page = (out / "summary.md").read_text(encoding="utf-8")
    assert page.startswith("# Proof summary: contradicted")
    assert "1 verified, 1 contradicted, 0 not verified." in page
    assert "## Commands that failed" in page and "## Commands that passed" in page
    assert "The safety checks before the run raised none." in page
    assert "--replay" in page and "--allow-run" in page


def test_a_failing_command_is_listed_with_its_exit_code(
    demo_repo: Demo, make_bundle: MakeBundle, tmp_path: Path
) -> None:
    checks = [
        {
            "id": "boom",
            "argv": ["{python}", "-c", "raise SystemExit(3)"],
            "before": "skip",
            "after": "pass",
        }
    ]
    claims = [{"id": "c", "text": "it works", "checks": ["boom"]}]
    path = make_bundle(checks=checks, claims=claims, reported={})
    out = tmp_path / "boom"
    args = ["verify", str(path), "--repo", str(demo_repo.repo), "--key", _key(tmp_path)]
    assert main([*args, "--out", str(out), "--allow-run"]) == 1
    page = (out / "summary.md").read_text(encoding="utf-8")
    failed = page.split("## Commands that failed")[1].split("## Commands that passed")[0]
    assert "on the head: fail, exit 3 (log `boom.after.1.log`)" in failed
    assert "## Commands that passed\n\nNone." in page
    assert "-c 'raise SystemExit(3)'" in page  # quoted as a shell would need it
    assert "| it works | contradicted |" in page


def test_warnings_reach_the_summary_and_are_marked_unsigned(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "calc"
    repo.mkdir()
    run_git(repo, "init", "-q", "-b", "main")
    base = commit(
        repo, {"calc.py": CODE, "tests/__init__.py": "", "tests/test_calc.py": TEST}, "start"
    )
    head = commit(repo, {"tests/test_calc.py": TEST + NEG}, "test negative numbers")
    (repo / "calc.py").write_text("# not committed\n", encoding="utf-8")
    bundle = tmp_path / "b.json"
    assert (
        main(
            [
                "bundle",
                "--repo",
                str(repo),
                "--base",
                base,
                "--head",
                head,
                "--check",
                SUITE,
                "--out",
                str(bundle),
            ]
        )
        == 0
    )
    out = tmp_path / "v"
    assert (
        main(
            [
                "verify",
                str(bundle),
                "--repo",
                str(repo),
                "--key",
                _key(tmp_path),
                "--out",
                str(out),
                "--allow-run",
            ]
        )
        == 0
    )
    found = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert any("uncommitted changes" in w for w in found["warnings"])
    assert found["change"]["subject"] == "test negative numbers"
    page = (out / "summary.md").read_text(encoding="utf-8")
    assert "They are not part of the signed verdict." in page
    assert "Change " in page and ": test negative numbers." in page
    # the working tree's edit did not leak into the run: the committed code passed
    assert found["verdict"] == "verified"


def test_a_range_summary_names_the_first_commit_not_verified() -> None:
    def verdict(head: str, status: str) -> dict[str, object]:
        return {
            "change": {"base": "0" * 40, "head": head},
            "checks": [{"id": "suite", "status": status}],
            "verdict": status,
            "issuer": {"key": "ed25519:" + "0" * 64},
        }

    entries = [
        ("01-a", "first", verdict("a" * 40, "verified")),
        ("02-b", "second", verdict("b" * 40, "contradicted")),
        ("03-c", "third", verdict("c" * 40, "incomplete")),
    ]
    found = summary.range_summary(entries, base="0" * 40, head="c" * 40, warnings=["w"])
    assert found["counts"] == {"verified": 1, "contradicted": 1, "incomplete": 1}
    assert found["first_not_verified"] == "b" * 40
    assert [c["failing_checks"] for c in found["commits"]] == [[], ["suite"], ["suite"]]
    page = summary.range_markdown(found)
    assert page.startswith("# Range summary: 1 of 3 commits verified")
    assert "The first commit that is not verified is `bbbbbbbbbbbb`." in page
    assert "| 2 | `bbbbbbbbbbbb` | contradicted | suite | second | `02-b` |" in page
    assert "- w" in page
