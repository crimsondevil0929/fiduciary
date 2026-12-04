"""Proof's copy rules (1.23.0, from the standalone prototype), held for its guides and every
string in its code: docs/PROOF*.md and src/fiduciary/proof. Plain voice: no dash set tight
between words, no bracketed plural, no marketing words, and no promise the runner cannot keep.
tests/test_prose.py holds the same strings to docs/STYLE.md as well."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
TEXTS = sorted(
    [*(ROOT / "docs").glob("PROOF*.md"), *(ROOT / "src" / "fiduciary" / "proof").glob("*.py")]
)
EM = chr(0x2014)
EN = chr(0x2013)
BANNED = (
    "seamless",
    "leverag",
    "utiliz",
    "robust",
    "holistic",
    "best-in-class",
    "cutting-edge",
    "game-chang",
    "revolutioniz",
    "unlock",
    "empower",
    "supercharg",
    "guarantee",
    "tamper-proof",
    "military-grade",
    "blindly trust",
    "ai-powered",
)


def lines() -> list[tuple[str, int, str]]:
    found = []
    for path in TEXTS:
        for number, text in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            found.append((path.relative_to(ROOT).as_posix(), number, text))
    return found


LINES = lines()


def offenders(rule: re.Pattern[str]) -> list[str]:
    return [f"{name}:{number}: {text.strip()}" for name, number, text in LINES if rule.search(text)]


def test_the_scan_covers_the_docs_and_the_code() -> None:
    names = {name for name, _, _ in LINES}
    assert {"docs/PROOF.md", "docs/PROOF_FORMAT.md"} <= names
    assert "src/fiduciary/proof/verdict.py" in names


def test_no_em_dash_joins_two_words() -> None:
    assert not offenders(re.compile(rf"\w\s?{EM}|{EM}\s?\w")), offenders(re.compile(EM))


def test_no_en_dash_joins_two_words_or_numbers() -> None:
    assert not offenders(re.compile(rf"\w\s?{EN}|{EN}\s?\w")), offenders(re.compile(EN))


def test_no_count_is_written_with_a_bracketed_s() -> None:
    assert not offenders(re.compile(r"\w\(s\)"))


@pytest.mark.parametrize("phrase", BANNED)
def test_no_banned_phrase(phrase: str) -> None:
    assert not offenders(re.compile(re.escape(phrase), re.IGNORECASE))
