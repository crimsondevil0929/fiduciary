"""The demo repository, built once, and a helper for writing bundles against it."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from fiduciary.proof import demo


@dataclass(frozen=True)
class Demo:
    folder: Path
    repo: Path
    bundles: dict[str, Path]

    def document(self, name: str) -> dict[str, Any]:
        loaded: dict[str, Any] = json.loads(self.bundles[name].read_text(encoding="utf-8"))
        return loaded


MakeBundle = Callable[..., Path]


@pytest.fixture(scope="session")
def demo_repo(tmp_path_factory: pytest.TempPathFactory) -> Demo:
    folder = tmp_path_factory.mktemp("demo")
    repo, bundles = demo.build(folder)
    return Demo(folder, repo, bundles)


@pytest.fixture
def make_bundle(demo_repo: Demo, tmp_path: Path) -> MakeBundle:
    """A copy of the honest bundle with fields replaced, written to a file."""
    count = 0

    def make(**changes: Any) -> Path:
        nonlocal count
        count += 1
        document = copy.deepcopy(demo_repo.document("honest"))
        document.update(changes)
        path = tmp_path / f"bundle-{count}.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    return make
