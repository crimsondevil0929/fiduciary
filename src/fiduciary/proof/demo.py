"""A small repository and three bundles, to show what the runner catches.

The repository has a ``slugify`` function that drops accented letters ("Crème Brûlée" becomes
"cr-me-br-l-e"). Three changes claim to fix it:

- ``honest``: folds accents to plain letters and adds a test that fails before and passes after.
- ``overclaim``: changes nothing that matters and adds a test that passed all along, but reports
  that it failed before the change.
- ``broken``: handles only "é", adds the right test, and reports that it passes. It does not.

Commits use fixed names and dates, so their ids are the same on every machine.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any, Final

from fiduciary.proof.runner import environment_digest, git

PYPROJECT: Final = '[project]\nname = "slugdemo"\nversion = "0.0.1"\n'
BUGGY: Final = '''import re


def slugify(text: str) -> str:
    """Lowercase words joined by hyphens."""
    return "-".join(re.findall(r"[a-z0-9]+", text.lower()))
'''
FIXED: Final = '''import re
import unicodedata


def slugify(text: str) -> str:
    """Lowercase words joined by hyphens, with accents folded to plain letters."""
    folded = unicodedata.normalize("NFKD", text)
    plain = "".join(char for char in folded if not unicodedata.combining(char))
    return "-".join(re.findall(r"[a-z0-9]+", plain.lower()))
'''
HALF_FIXED: Final = '''import re


def slugify(text: str) -> str:
    """Lowercase words joined by hyphens."""
    return "-".join(re.findall(r"[a-z0-9]+", text.lower().replace("é", "e")))
'''
RENAMED: Final = BUGGY.replace("Lowercase words joined by hyphens.", "Make a URL slug.")
TESTS: Final = """import unittest

from slug import slugify


class SlugTest(unittest.TestCase):
    def test_words(self) -> None:
        self.assertEqual(slugify("Hello, World"), "hello-world")
"""
ACCENT_TEST: Final = """
    def test_accents(self) -> None:
        self.assertEqual(slugify("Crème Brûlée"), "creme-brulee")
"""
LOWERCASE_TEST: Final = """
    def test_lowercase(self) -> None:
        self.assertEqual(slugify("ABC"), "abc")
"""
SUITE: Final = ["{python}", "-m", "unittest", "discover", "-s", "tests", "-t", "."]


def _commit(repo: Path, files: dict[str, str], message: str, when: str) -> str:
    for name, text in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    environment = {
        **os.environ,
        "GIT_AUTHOR_NAME": "fidproof demo",
        "GIT_AUTHOR_EMAIL": "demo@example.invalid",
        "GIT_COMMITTER_NAME": "fidproof demo",
        "GIT_COMMITTER_EMAIL": "demo@example.invalid",
        "GIT_AUTHOR_DATE": when,
        "GIT_COMMITTER_DATE": when,
    }
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, env=environment)
    subprocess.run(
        ["git", "-C", str(repo), "-c", "commit.gpgsign=false", "commit", "-q", "-m", message],
        check=True,
        env=environment,
    )
    return git(repo, "rev-parse", "HEAD").decode().strip()


def _branch(repo: Path, name: str, start: str) -> None:
    subprocess.run(["git", "-C", str(repo), "checkout", "-q", "-b", name, start], check=True)


def build(folder: Path) -> tuple[Path, dict[str, Path]]:
    """Make the demo repository and bundles in ``folder``; return the repository and bundles."""
    repo = folder / "repo"
    repo.mkdir(parents=True)
    subprocess.run(["git", "-C", str(repo), "init", "-q", "-b", "main"], check=True)
    base = _commit(
        repo,
        {
            "pyproject.toml": PYPROJECT,
            "slug.py": BUGGY,
            "tests/__init__.py": "",
            "tests/test_slug.py": TESTS,
        },
        "slugify: first version",
        "2026-11-01T12:00:00+00:00",
    )
    heads = {}
    for name, source, test, message in (
        ("honest", FIXED, ACCENT_TEST, "slugify: fold accents to plain letters"),
        ("overclaim", RENAMED, LOWERCASE_TEST, "slugify: fix accented letters"),
        ("broken", HALF_FIXED, ACCENT_TEST, "slugify: fix accented letters"),
    ):
        _branch(repo, name, base)
        heads[name] = _commit(
            repo,
            {"slug.py": source, "tests/test_slug.py": TESTS + test},
            message,
            "2026-11-02T12:00:00+00:00",
        )
    subprocess.run(["git", "-C", str(repo), "checkout", "-q", "main"], check=True)

    digest = environment_digest(repo, ["pyproject.toml"])
    bundles = {}
    for name, test, reported in (
        ("honest", "test_accents", {"before": "fail", "after": "pass"}),
        ("overclaim", "test_lowercase", {"before": "fail", "after": "pass"}),
        ("broken", "test_accents", {"before": "fail", "after": "pass"}),
    ):
        document: dict[str, Any] = {
            "schema": "fidproof/bundle/v1",
            "change": {"base": base, "head": heads[name]},
            "claims": [
                {
                    "id": "keeps-accented-letters",
                    "text": 'slugify turns "Crème Brûlée" into "creme-brulee"',
                    "checks": ["repro"],
                },
                {
                    "id": "nothing-else-breaks",
                    "text": "the whole test suite passes after the change",
                    "checks": ["suite"],
                },
            ],
            "checks": [
                {
                    "id": "repro",
                    "argv": ["{python}", "-m", "unittest", f"tests.test_slug.SlugTest.{test}"],
                    "before": "fail",
                    "after": "pass",
                    "timeout_seconds": 60,
                },
                {
                    "id": "suite",
                    "argv": SUITE,
                    "before": "any",
                    "after": "pass",
                    "timeout_seconds": 60,
                },
            ],
            "test_paths": ["tests/"],
            "environment": {"files": ["pyproject.toml"], "digest": digest},
            "reported": {"repro": reported, "suite": {"after": "pass"}},
            "author": {"kind": "agent", "name": f"demo-{name}", "model": "none (written by hand)"},
        }
        path = folder / f"{name}.json"
        path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        bundles[name] = path
    return repo, bundles
