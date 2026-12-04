"""Re-running a bundle's checks from scratch.

For each side of the change the runner exports a clean copy of the commit with ``git archive``,
so nothing in the working tree (uncommitted files, build output, caches) can leak in, and the
repository itself is not modified. The "before" copy is the base commit with the head's test
paths laid over it, so a new test meets the old code.

Every command runs as an argument list (no shell), in its copy, with a fixed, small
environment: ``PATH``, a fresh ``HOME``, ``LANG=C.UTF-8``, ``TZ=UTC``, ``PYTHONHASHSEED=0``.
Output goes to log files whose SHA-256 the verdict records.

This is not a sandbox. The commands can do anything the user running them can do, including
reach the network. Run bundles only for code you would run in CI anyway.
"""

from __future__ import annotations

import hashlib
import io
import os
import shutil
import subprocess
import sys
import tarfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from fiduciary import signed
from fiduciary.proof.bundle import Bundle, Check

PHASES: Final = ("before", "after")


class RunError(RuntimeError):
    """Something the runner could not do, such as export a commit."""


@dataclass(frozen=True)
class Run:
    """One run of one command on one side of the change."""

    outcome: str
    """``pass`` (exit 0), ``fail`` (any other exit), ``timeout`` or ``error`` (could not start)."""
    exit_code: int | None
    log: str
    """The log file, relative to the logs folder."""
    log_sha256: str


@dataclass(frozen=True)
class Observation:
    """Everything the runner saw for one bundle."""

    environment_digest: str
    runs: dict[str, dict[str, list[Run]]]
    """For each check id, the runs on each side (``before`` may be empty when skipped)."""


def git(repo: Path, *args: str) -> bytes:
    result = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, check=False, timeout=120
    )
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", "replace").strip()
        raise RunError(f"git {' '.join(args)}: {message}")
    return result.stdout


def export(repo: Path, commit: str, destination: Path) -> None:
    """A clean copy of ``commit`` in ``destination``, straight from git's object store."""
    git(repo, "cat-file", "-e", f"{commit}^{{commit}}")
    archive = git(repo, "archive", "--format=tar", commit)
    destination.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(destination, filter="data")


def overlay(source: Path, destination: Path, paths: Sequence[str]) -> None:
    """Copy ``paths`` (files or folders) from ``source`` over ``destination``."""
    for relative in paths:
        origin = source / relative
        target = destination / relative
        if origin.is_dir():
            shutil.copytree(origin, target, dirs_exist_ok=True)
        elif origin.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(origin, target)


def environment_digest(tree: Path, files: Sequence[str]) -> str:
    """SHA-256 over each environment file's name and content hash (null when absent)."""
    entries = []
    for name in sorted(files):
        path = tree / name
        entries.append([name, signed.file_digest(path) if path.is_file() else None])
    return signed.digest(entries)


def _environment(home: Path) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TZ": "UTC",
        "PYTHONHASHSEED": "0",
        "PYTHONDONTWRITEBYTECODE": "1",
        "NO_COLOR": "1",
    }


def argv_of(check: Check) -> list[str]:
    """The command to run, with ``{python}`` replaced by the runner's own Python."""
    return [sys.executable if arg == "{python}" else arg for arg in check.argv]


def run_once(check: Check, tree: Path, home: Path, logs: Path, name: str) -> Run:
    log_path = logs / name
    try:
        result = subprocess.run(
            argv_of(check),
            cwd=tree,
            env=_environment(home),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=check.timeout_seconds,
            check=False,
        )
        output = result.stdout
        outcome = "pass" if result.returncode == 0 else "fail"
        code: int | None = result.returncode
    except subprocess.TimeoutExpired as exc:
        output = (
            exc.stdout or b""
        ) + f"\n[stopped after {check.timeout_seconds} seconds]\n".encode()
        outcome, code = "timeout", None
    except OSError as exc:
        output = f"[could not start: {exc}]\n".encode()
        outcome, code = "error", None
    log_path.write_bytes(output)
    return Run(outcome, code, name, hashlib.sha256(output).hexdigest())


def observe(bundle: Bundle, repo: Path, work: Path, logs: Path, repeat: int = 1) -> Observation:
    """Rebuild both sides of the change in ``work`` and run every check ``repeat`` times."""
    if repeat < 1:
        raise ValueError("repeat at least once")
    head_tree = work / "head"
    before_tree = work / "before"
    export(repo, bundle.head, head_tree)
    export(repo, bundle.base, before_tree)
    overlay(head_tree, before_tree, bundle.test_paths)
    digest = environment_digest(head_tree, bundle.environment_files)
    logs.mkdir(parents=True, exist_ok=True)
    runs: dict[str, dict[str, list[Run]]] = {}
    for check in bundle.checks:
        runs[check.id] = {"before": [], "after": []}
        for phase, tree in (("before", before_tree), ("after", head_tree)):
            if phase == "before" and check.before == "skip":
                continue
            for attempt in range(1, repeat + 1):
                home = work / "home" / f"{check.id}-{phase}-{attempt}"
                home.mkdir(parents=True)
                name = f"{check.id}.{phase}.{attempt}.log"
                runs[check.id][phase].append(run_once(check, tree, home, logs, name))
    return Observation(environment_digest=digest, runs=runs)
