"""Reading bundles strictly."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from fiduciary.proof import bundle
from tests.proof.conftest import Demo


def test_the_demo_bundles_read(demo_repo: Demo) -> None:
    for path in demo_repo.bundles.values():
        loaded = bundle.load(path)
        assert [check.id for check in loaded.checks] == ["repro", "suite"]
        assert loaded.test_paths == ("tests/",)


def _with(demo_repo: Demo, **changes: Any) -> dict[str, Any]:
    document = demo_repo.document("honest")
    document.update(changes)
    return document


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"schema": "fidproof/bundle/v9"}, "schema must be"),
        ({"surprise": 1}, "unknown field"),
        ({"test_paths": ["/etc"]}, "relative path"),
        ({"test_paths": ["../outside"]}, "relative path"),
        ({"claims": []}, "at least one claim"),
        ({"claims": [{"id": "x", "text": "y", "checks": ["nope"]}]}, "no check called nope"),
        ({"reported": {"nope": {"after": "pass"}}}, "unknown field"),
        ({"reported": {"repro": {"after": "maybe"}}}, "pass or fail"),
    ],
)
def test_a_bad_bundle_is_refused(demo_repo: Demo, changes: dict[str, Any], message: str) -> None:
    with pytest.raises(bundle.BundleError, match=message):
        bundle.parse(_with(demo_repo, **changes))


def test_checks_are_validated(demo_repo: Demo) -> None:
    document = demo_repo.document("honest")
    document["checks"][0]["before"] = "maybe"
    with pytest.raises(bundle.BundleError, match="before"):
        bundle.parse(document)
    document = demo_repo.document("honest")
    document["checks"][1]["id"] = "repro"
    with pytest.raises(bundle.BundleError, match="share an id"):
        bundle.parse(document)
    document = demo_repo.document("honest")
    document["checks"][0]["argv"] = []
    with pytest.raises(bundle.BundleError, match="name a program"):
        bundle.parse(document)


def test_the_same_commit_on_both_sides_is_refused(demo_repo: Demo) -> None:
    document = demo_repo.document("honest")
    document["change"]["head"] = document["change"]["base"]
    with pytest.raises(bundle.BundleError, match="same commit"):
        bundle.parse(document)


def test_a_float_anywhere_is_refused(tmp_path: Path, demo_repo: Demo) -> None:
    document = demo_repo.document("honest")
    document["checks"][0]["timeout_seconds"] = 1.5
    path = tmp_path / "float.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(bundle.BundleError, match="floats are not allowed"):
        bundle.load(path)


def test_the_digest_follows_the_content(demo_repo: Demo) -> None:
    first = bundle.parse(demo_repo.document("honest")).digest
    assert first == bundle.parse(demo_repo.document("honest")).digest
    assert first != bundle.parse(demo_repo.document("broken")).digest
