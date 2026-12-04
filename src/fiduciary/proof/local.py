"""Proof on a real repository (0.2.0): resolving revisions, checking it is safe to export and
run them, and writing a bundle from the command line.

Nothing here runs a bundle's commands. :func:`preflight` says what would be exported and
refuses what should not be:

- a path that is not a git repository;
- a revision that is not a commit, or that starts with ``-`` (git would read it as an option);
- a base that is the head, or that is not an ancestor of the head;
- a range with more commits than the limit;
- a commit whose tree is larger than the limit (every file is extracted for each side).

It also warns about what a clean export leaves out: submodules (``git archive`` writes none of
their files), Git LFS files (the export holds their pointers, not their content), and
uncommitted work in the working tree (neither side includes it).

The repository is only read: every command here is ``git rev-parse``, ``rev-list``,
``merge-base``, ``ls-tree``, ``show``, ``status`` or ``archive``.
"""

from __future__ import annotations

import shlex
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from fiduciary.proof import bundle as bundles
from fiduciary.proof.runner import RunError, environment_digest, export, git

MAX_COMMITS: Final = 50
MAX_TREE_MB: Final = 500


class LocalError(RunError):
    """A repository, revision or range the runner refuses, and why."""


@dataclass(frozen=True)
class Preflight:
    """What a run on a real repository would export, and what to know first."""

    repo: Path
    base: str
    head: str
    commits: int
    """Commits from the base to the head, along first parents."""
    tree_bytes: int
    warnings: tuple[str, ...]


def open_repo(path: Path) -> Path:
    """The repository at ``path``: its top level, or the repository itself when bare."""
    if not path.exists():
        raise LocalError(f"{path} does not exist")
    try:
        bare = git(path, "rev-parse", "--is-bare-repository").decode().strip() == "true"
        if bare:
            return path.resolve()
        return Path(git(path, "rev-parse", "--show-toplevel").decode().strip())
    except RunError as exc:
        raise LocalError(f"{path} is not a git repository") from exc


def resolve(repo: Path, revision: str) -> str:
    """The full commit id ``revision`` names in ``repo``."""
    if not revision or revision.startswith("-") or any(c.isspace() for c in revision):
        raise LocalError(f"{revision!r} is not a revision the runner accepts")
    try:
        found = git(repo, "rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}")
    except RunError as exc:
        raise LocalError(f"{revision!r} is not a commit in {repo}") from exc
    return found.decode().strip()


def is_ancestor(repo: Path, older: str, newer: str) -> bool:
    result = subprocess.run(
        ["git", "-C", str(repo), "merge-base", "--is-ancestor", older, newer],
        capture_output=True,
        check=False,
        timeout=120,
    )
    if result.returncode not in (0, 1):
        raise LocalError(f"git merge-base: {result.stderr.decode('utf-8', 'replace').strip()}")
    return result.returncode == 0


def first_parent_path(repo: Path, base: str, head: str) -> list[str]:
    """The commits after ``base`` up to ``head``, oldest first, along first parents."""
    listed = git(repo, "rev-list", "--reverse", "--first-parent", f"{base}..{head}")
    return listed.decode().split()


def tree_bytes(repo: Path, commit: str) -> int:
    """The size of every file in ``commit``'s tree."""
    total = 0
    for entry in git(repo, "ls-tree", "-r", "-l", "-z", commit).split(b"\0"):
        if not entry:
            continue
        size = entry.split(b"\t", 1)[0].split()[-1]
        if size.isdigit():
            total += int(size)
    return total


def _file_at(repo: Path, commit: str, path: str) -> bytes | None:
    try:
        return git(repo, "show", f"{commit}:{path}")
    except RunError:
        return None


def preflight(
    repo: Path,
    base: str,
    head: str,
    *,
    max_commits: int = MAX_COMMITS,
    max_tree_mb: int = MAX_TREE_MB,
) -> Preflight:
    """Check that ``base`` to ``head`` in ``repo`` can be exported and run.

    :raises LocalError: on anything the runner refuses.
    """
    repo = open_repo(repo)
    base, head = resolve(repo, base), resolve(repo, head)
    if base == head:
        raise LocalError("the base and the head are the same commit")
    if not is_ancestor(repo, base, head):
        raise LocalError(
            f"{base[:12]} is not an ancestor of {head[:12]}; a change runs from an older "
            "commit to a newer one on the same history"
        )
    commits = len(first_parent_path(repo, base, head))
    if commits > max_commits:
        raise LocalError(
            f"{commits} commits from {base[:12]} to {head[:12]}, more than the limit of "
            f"{max_commits}; pass --max-commits to raise it"
        )
    size = max(tree_bytes(repo, base), tree_bytes(repo, head))
    if size > max_tree_mb * 1024 * 1024:
        raise LocalError(
            f"a tree holds {size / 1024 / 1024:.0f} MB, more than the limit of {max_tree_mb} "
            "MB; pass --max-tree-mb to raise it"
        )
    warnings = []
    if _file_at(repo, head, ".gitmodules") is not None:
        warnings.append(
            "The head has submodules. A clean export holds none of their files, so a check "
            "that needs them will fail."
        )
    attributes = _file_at(repo, head, ".gitattributes") or b""
    if b"filter=lfs" in attributes:
        warnings.append(
            "The head stores files in Git LFS. A clean export holds their pointers, not "
            "their content."
        )
    if git(repo, "rev-parse", "--is-bare-repository").decode().strip() != "true":
        status = git(repo, "status", "--porcelain", "--untracked-files=no")
        if status.strip():
            warnings.append(
                "The working tree has uncommitted changes. Neither side includes them: only "
                "committed files are exported."
            )
    return Preflight(repo, base, head, commits, size, tuple(warnings))


# -- writing a bundle from the command line --------------------------------------------------


@dataclass(frozen=True)
class CheckSpec:
    """A check as given on the command line: ``ID=COMMAND``, with its expectations."""

    id: str
    argv: tuple[str, ...]
    before: str = "skip"
    after: str = "pass"
    timeout_seconds: int = 120


def parse_checks(
    checks: Sequence[str],
    expectations: Sequence[str] = (),
    timeouts: Sequence[str] = (),
) -> list[CheckSpec]:
    """``--check ID=COMMAND``, ``--expect ID=BEFORE,AFTER`` and ``--timeout ID=SECONDS``.

    A command is split as a shell would split it, then run without a shell.
    """
    found: dict[str, CheckSpec] = {}
    for text in checks:
        cid, sep, command = text.partition("=")
        if not sep or not cid or not command.strip():
            raise LocalError(f"--check {text!r}: write it as ID=COMMAND")
        if cid in found:
            raise LocalError(f"--check: {cid} is given twice")
        try:
            argv = tuple(shlex.split(command))
        except ValueError as exc:
            raise LocalError(f"--check {cid}: {exc}") from exc
        found[cid] = CheckSpec(cid, argv)
    for text in expectations:
        cid, sep, pair = text.partition("=")
        before, comma, after = pair.partition(",")
        if not sep or not comma or cid not in found:
            raise LocalError(f"--expect {text!r}: write it as ID=BEFORE,AFTER for a check given")
        found[cid] = CheckSpec(cid, found[cid].argv, before, after, found[cid].timeout_seconds)
    for text in timeouts:
        cid, sep, seconds = text.partition("=")
        if not sep or cid not in found or not seconds.isdigit():
            raise LocalError(f"--timeout {text!r}: write it as ID=SECONDS for a check given")
        spec = found[cid]
        found[cid] = CheckSpec(cid, spec.argv, spec.before, spec.after, int(seconds))
    if not found:
        raise LocalError("give at least one --check ID=COMMAND")
    return list(found.values())


def make_bundle(
    repo: Path,
    base: str,
    head: str,
    checks: Sequence[CheckSpec],
    *,
    test_paths: Sequence[str] = (),
    environment_files: Sequence[str] = (),
    claim: str | None = None,
    author: dict[str, str] | None = None,
) -> dict[str, Any]:
    """A bundle for ``base`` to ``head``, checked by :func:`fiduciary.proof.bundle.parse`.

    The environment digest is taken from a clean export of the head. Nothing is run.
    """
    if claim is not None:
        claims = [{"id": "claim", "text": claim, "checks": [c.id for c in checks]}]
    else:
        claims = [
            {"id": c.id, "text": f"{c.id} passes after the change", "checks": [c.id]}
            for c in checks
        ]
    with tempfile.TemporaryDirectory(prefix="fidproof-env-") as scratch:
        tree = Path(scratch) / "head"
        export(repo, head, tree)
        digest = environment_digest(tree, environment_files)
    document: dict[str, Any] = {
        "schema": bundles.SCHEMA,
        "change": {"base": base, "head": head},
        "claims": claims,
        "checks": [
            {
                "id": c.id,
                "argv": list(c.argv),
                "before": c.before,
                "after": c.after,
                "timeout_seconds": c.timeout_seconds,
            }
            for c in checks
        ],
        "test_paths": list(test_paths),
        "environment": {"files": list(environment_files), "digest": digest},
        "author": author or {"kind": "person"},
    }
    try:
        bundles.parse(document)
    except bundles.BundleError as exc:
        raise LocalError(f"the bundle would not be valid: {exc}") from exc
    return document
