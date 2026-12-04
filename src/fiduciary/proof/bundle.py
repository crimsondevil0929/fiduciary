"""The proof bundle: what a change claims, and how to check it.

A bundle is a JSON file (format ``fidproof/bundle/v1``)::

    {
      "schema": "fidproof/bundle/v1",
      "change": {"base": "<commit>", "head": "<commit>"},
      "claims": [{"id": "keeps-accents", "text": "slugify keeps accented letters",
                  "checks": ["repro"]}],
      "checks": [{"id": "repro",
                  "argv": ["{python}", "-m", "unittest", "tests.test_slug.SlugTest.test_accents"],
                  "before": "fail", "after": "pass", "timeout_seconds": 60}],
      "test_paths": ["tests/"],
      "environment": {"files": ["pyproject.toml"], "digest": "<64 hex>"},
      "reported": {"repro": {"before": "fail", "after": "pass"}},
      "author": {"kind": "agent", "name": "example-agent", "model": "unknown"}
    }

- ``before`` is run on the base commit with the head's ``test_paths`` laid over it, so a new
  test meets the old code. A check expected to ``fail`` there is the reproduction: it shows the
  problem exists without the change.
- ``after`` is run on the head commit.
- ``reported`` is what the author says it saw. The runner compares it with what it sees.
- ``author`` is recorded as given. Nothing checks it.
- In ``argv``, ``{python}`` stands for the runner's own Python.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Final

from fiduciary import signed

SCHEMA: Final = "fidproof/bundle/v1"
BEFORE: Final = ("fail", "pass", "any", "skip")
AFTER: Final = ("pass", "fail", "any")
OBSERVED: Final = ("pass", "fail")
ID: Final = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
COMMIT: Final = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
DIGEST: Final = re.compile(r"[0-9a-f]{64}")
TEXT: Final = re.compile(r"[^\x00-\x1f\x7f]{1,500}")
MAX_TIMEOUT: Final = 3600


class BundleError(ValueError):
    """A bundle the runner refuses to read, with where and why."""


@dataclass(frozen=True)
class Check:
    id: str
    argv: tuple[str, ...]
    before: str
    after: str
    timeout_seconds: int


@dataclass(frozen=True)
class Claim:
    id: str
    text: str
    checks: tuple[str, ...]


@dataclass(frozen=True)
class Bundle:
    base: str
    head: str
    claims: tuple[Claim, ...]
    checks: tuple[Check, ...]
    test_paths: tuple[str, ...]
    environment_files: tuple[str, ...]
    environment_digest: str
    reported: Mapping[str, Mapping[str, str]]
    author: Mapping[str, str]
    document: Mapping[str, Any]
    """The bundle exactly as read, for its digest."""

    @property
    def digest(self) -> str:
        return signed.digest(self.document)

    def check(self, check_id: str) -> Check:
        return next(check for check in self.checks if check.id == check_id)


def _object(
    value: Any, where: str, names: set[str], optional: frozenset[str] = frozenset()
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise BundleError(f"{where}: must be an object")
    missing = names - value.keys()
    extra = value.keys() - names - optional
    if missing:
        raise BundleError(f"{where}: missing {', '.join(sorted(missing))}")
    if extra:
        raise BundleError(f"{where}: unknown field {', '.join(sorted(extra))}")
    return value


def _list(value: Any, where: str, limit: int = 256) -> list[Any]:
    if not isinstance(value, list) or len(value) > limit:
        raise BundleError(f"{where}: must be a list of at most {limit} items")
    return value


def _text(value: Any, where: str, pattern: re.Pattern[str] = TEXT) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise BundleError(f"{where}: not a valid value")
    return value


def _relative_path(value: Any, where: str) -> str:
    text = _text(value, where)
    path = PurePosixPath(text)
    if path.is_absolute() or ".." in path.parts or "\\" in text or text.startswith("~"):
        raise BundleError(f"{where}: {text!r} must be a relative path inside the repository")
    return text


def parse(document: Any) -> Bundle:
    """A bundle from its parsed JSON.

    :raises BundleError: on the first field that is missing, unknown or malformed.
    """
    data = _object(
        document,
        "bundle",
        {"schema", "change", "claims", "checks", "environment"},
        frozenset({"test_paths", "reported", "author"}),
    )
    if data["schema"] != SCHEMA:
        raise BundleError(f"bundle: schema must be {SCHEMA!r}")
    change = _object(data["change"], "change", {"base", "head"})
    base = _text(change["base"], "change.base", COMMIT)
    head = _text(change["head"], "change.head", COMMIT)
    if base == head:
        raise BundleError("change: base and head are the same commit")

    checks: list[Check] = []
    for index, raw in enumerate(_list(data["checks"], "checks")):
        where = f"checks[{index}]"
        item = _object(
            raw, where, {"id", "argv", "before", "after"}, frozenset({"timeout_seconds"})
        )
        argv = _list(item["argv"], f"{where}.argv", 64)
        if not argv:
            raise BundleError(f"{where}.argv: must name a program to run")
        timeout = item.get("timeout_seconds", 120)
        if (
            not isinstance(timeout, int)
            or isinstance(timeout, bool)
            or not 1 <= timeout <= MAX_TIMEOUT
        ):
            raise BundleError(f"{where}.timeout_seconds: a whole number from 1 to {MAX_TIMEOUT}")
        if item["before"] not in BEFORE:
            raise BundleError(f"{where}.before: one of {', '.join(BEFORE)}")
        if item["after"] not in AFTER:
            raise BundleError(f"{where}.after: one of {', '.join(AFTER)}")
        checks.append(
            Check(
                id=_text(item["id"], f"{where}.id", ID),
                argv=tuple(_text(arg, f"{where}.argv") for arg in argv),
                before=item["before"],
                after=item["after"],
                timeout_seconds=timeout,
            )
        )
    ids = [check.id for check in checks]
    if len(set(ids)) != len(ids):
        raise BundleError("checks: two checks share an id")

    claims: list[Claim] = []
    for index, raw in enumerate(_list(data["claims"], "claims")):
        where = f"claims[{index}]"
        item = _object(raw, where, {"id", "text", "checks"})
        refs = tuple(
            _text(ref, f"{where}.checks", ID) for ref in _list(item["checks"], f"{where}.checks")
        )
        unknown = [ref for ref in refs if ref not in ids]
        if unknown:
            raise BundleError(f"{where}.checks: no check called {', '.join(unknown)}")
        claims.append(
            Claim(_text(item["id"], f"{where}.id", ID), _text(item["text"], f"{where}.text"), refs)
        )
    if not claims:
        raise BundleError("claims: a bundle makes at least one claim")
    if len({claim.id for claim in claims}) != len(claims):
        raise BundleError("claims: two claims share an id")

    environment = _object(data["environment"], "environment", {"files", "digest"})
    files = tuple(
        _relative_path(name, "environment.files")
        for name in _list(environment["files"], "environment.files", 64)
    )
    reported: dict[str, dict[str, str]] = {}
    for check_id, phases in _object(
        data.get("reported", {}), "reported", set(), frozenset(ids)
    ).items():
        seen = _object(phases, f"reported.{check_id}", set(), frozenset({"before", "after"}))
        for phase, value in seen.items():
            if value not in OBSERVED:
                raise BundleError(f"reported.{check_id}.{phase}: pass or fail")
        reported[check_id] = dict(seen)
    author = data.get("author", {})
    if not isinstance(author, dict) or not all(
        isinstance(key, str) and isinstance(value, str) and TEXT.fullmatch(value)
        for key, value in author.items()
    ):
        raise BundleError("author: an object of short text fields")
    return Bundle(
        base=base,
        head=head,
        claims=tuple(claims),
        checks=tuple(checks),
        test_paths=tuple(
            _relative_path(path, "test_paths")
            for path in _list(data.get("test_paths", []), "test_paths", 64)
        ),
        environment_files=files,
        environment_digest=_text(environment["digest"], "environment.digest", DIGEST),
        reported=reported,
        author=dict(author),
        document=document,
    )


def load(path: Path) -> Bundle:
    """The bundle in a file."""
    try:
        document = signed.parse(path.read_bytes())
    except signed.FormatError as exc:
        raise BundleError(f"{path}: {exc}") from exc
    return parse(document)
