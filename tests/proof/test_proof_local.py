"""A real repository (0.2.0): bundles from revisions, ranges, and what the runner refuses."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from fiduciary.proof import bundle, local
from fiduciary.proof.cli import main
from fiduciary.proof.local import LocalError, parse_checks, preflight

IDENTITY = [
    "-c",
    "user.name=fiduciary proof test",
    "-c",
    "user.email=test@example.invalid",
    "-c",
    "commit.gpgsign=false",
]

CODE = "def add(a, b):\n    return a + b\n"
TEST = (
    "import unittest\nfrom calc import add\n\n\n"
    "class AddTest(unittest.TestCase):\n"
    "    def test_add(self) -> None:\n        self.assertEqual(add(2, 3), 5)\n"
)
NEG = "\n    def test_negative(self) -> None:\n        self.assertEqual(add(-2, -3), -5)\n"
SUITE = "suite={python} -m unittest discover -s tests -t ."


def run_git(repo: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", *IDENTITY, "-C", str(repo), *args], capture_output=True, check=True, text=True
    )
    return done.stdout.strip()


def commit(repo: Path, files: dict[str, str], message: str) -> str:
    for name, text in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    run_git(repo, "add", "-A")
    run_git(repo, "commit", "-q", "-m", message)
    return run_git(repo, "rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path: Path) -> tuple[Path, list[str]]:
    """Four commits: a passing start, a new test, a change that breaks it, and a fix."""
    path = tmp_path / "calc"
    path.mkdir()
    run_git(path, "init", "-q", "-b", "main")
    ids = [
        commit(
            path, {"calc.py": CODE, "tests/__init__.py": "", "tests/test_calc.py": TEST}, "start"
        ),
        commit(path, {"tests/test_calc.py": TEST + NEG}, "test negative numbers"),
        commit(path, {"calc.py": CODE.replace("a + b", "abs(a) + abs(b)")}, "use abs"),
        commit(path, {"calc.py": CODE}, "undo abs"),
    ]
    return path, ids


def test_a_bundle_is_written_from_revisions_and_nothing_runs(
    repo: tuple[Path, list[str]], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path, ids = repo
    out = tmp_path / "b.json"
    args = ["bundle", "--repo", str(path), "--base", "HEAD~2", "--head", "HEAD~1"]
    args += ["--check", SUITE, "--expect", "suite=pass,pass", "--out", str(out)]
    assert main(args) == 0
    printed = capsys.readouterr().out
    assert "Nothing ran" in printed and "-m unittest discover" in printed
    loaded = bundle.load(out)
    assert (loaded.base, loaded.head) == (ids[1], ids[2])
    assert [c.argv[0] for c in loaded.checks] == ["{python}"]
    assert loaded.claims[0].text == "suite passes after the change"
    assert not (path / "__pycache__").exists()
    # and a verify of it, with consent, finds the change broke the suite
    key = tmp_path / "key.key"
    main(["keygen", "--out", str(key)])
    verify = ["verify", str(out), "--repo", str(path), "--key", str(key), "--out"]
    assert main([*verify, str(tmp_path / "v"), "--allow-run"]) == 1
    document = json.loads((tmp_path / "v" / "verdict.json").read_text(encoding="utf-8"))
    assert document["verdict"] == "contradicted"
    assert document["checks"][0]["after"]["observed"] == ["fail"]


def test_a_range_verifies_each_commit_against_its_parent(
    repo: tuple[Path, list[str]], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path, ids = repo
    status = run_git(path, "status", "--porcelain")
    key = tmp_path / "key.key"
    main(["keygen", "--out", str(key)])
    args = ["range", "--repo", str(path), "--range", f"{ids[0][:10]}..main", "--check", SUITE]
    args += ["--key", str(key), "--out", str(tmp_path / "r")]
    assert main(args) == 2  # no consent yet
    err = capsys.readouterr().err
    assert "add --allow-run" in err and "once for each of the 3 commits" in err
    assert not (tmp_path / "r").exists()
    assert main([*args, "--allow-run"]) == 1
    printed = capsys.readouterr().out
    assert "2 of 3 commits verified" in printed
    lines = [line.split() for line in printed.splitlines() if line.strip()[:1].isdigit()]
    assert [row[2] for row in lines[:3]] == ["verified", "contradicted", "verified"]
    folders = sorted(p.name for p in (tmp_path / "r").iterdir() if p.is_dir())
    assert (tmp_path / "r" / "summary.md").is_file() and (tmp_path / "r" / "summary.json").is_file()
    assert folders == [f"{n:02d}-{c[:12]}" for n, c in enumerate(ids[1:], 1)]
    assert (tmp_path / "r" / folders[1] / "run" / "verdict.json").is_file()
    # the repository was only read
    assert run_git(path, "status", "--porcelain") == status
    assert run_git(path, "rev-parse", "HEAD") == ids[3]


def test_what_the_runner_refuses(repo: tuple[Path, list[str]], tmp_path: Path) -> None:
    path, ids = repo
    refusals: list[tuple[Callable[[], object], str]] = [
        (lambda: preflight(tmp_path / "nowhere", "a", "b"), "does not exist"),
        (lambda: preflight(tmp_path, "HEAD~1", "HEAD"), "is not a git repository"),
        (lambda: preflight(path, "--output=/tmp/x", "HEAD"), "is not a revision"),
        (lambda: preflight(path, "no-such-branch", "HEAD"), "is not a commit"),
        (lambda: preflight(path, "HEAD", "main"), "the same commit"),
        (lambda: preflight(path, ids[3], ids[1]), "is not an ancestor"),
        (lambda: preflight(path, ids[0], ids[3], max_commits=2), "3 commits"),
        (lambda: preflight(path, ids[0], ids[3], max_tree_mb=0), "more than the limit of 0 MB"),
    ]
    for call, message in refusals:
        with pytest.raises(LocalError, match=message):
            call()


def test_what_a_clean_export_leaves_out_is_said(
    repo: tuple[Path, list[str]],
) -> None:
    path, ids = repo
    assert preflight(path, ids[0], ids[3]).warnings == ()
    head = commit(
        path,
        {".gitattributes": "*.bin filter=lfs diff=lfs merge=lfs -text\n"},
        "track binaries in LFS",
    )
    (path / "calc.py").write_text("# edited, not committed\n", encoding="utf-8")
    found = preflight(path, ids[0], head)
    assert any("Git LFS" in w for w in found.warnings)
    assert any("uncommitted changes" in w for w in found.warnings)


def test_check_options_are_parsed_strictly() -> None:
    (spec,) = parse_checks(["t=pytest -q 'tests/a b.py'"], ["t=fail,pass"], ["t=30"])
    assert spec.argv == ("pytest", "-q", "tests/a b.py")
    assert (spec.before, spec.after, spec.timeout_seconds) == ("fail", "pass", 30)
    for checks, expect, timeout, message in [
        (["nocommand"], [], [], "ID=COMMAND"),
        (["a=x", "a=y"], [], [], "given twice"),
        (["a=x 'open"], [], [], "No closing quotation"),
        (["a=x"], ["b=fail,pass"], [], "ID=BEFORE,AFTER"),
        (["a=x"], [], ["a=soon"], "ID=SECONDS"),
        ([], [], [], "at least one --check"),
    ]:
        with pytest.raises(LocalError, match=message):
            parse_checks(checks, expect, timeout)


def test_a_bad_expectation_is_caught_before_anything_is_written(
    repo: tuple[Path, list[str]], tmp_path: Path
) -> None:
    path, _ = repo
    with pytest.raises(LocalError, match="would not be valid"):
        local.make_bundle(
            path,
            local.resolve(path, "HEAD~1"),
            local.resolve(path, "HEAD"),
            [local.CheckSpec("t", ("true",), before="maybe")],
        )
