"""``fiduciary proof`` (1.23.0): re-run a change's proof and sign what happened.

Commands:

- ``fiduciary proof keygen --out KEY``: make a signing key, the file ``fiduciary keygen`` writes.
- ``fiduciary proof bundle --repo REPO --base REV --head REV --check ID=COMMAND --out FILE``: write
  a bundle for a change in a real repository (0.2.0). Nothing runs.
- ``fiduciary proof verify BUNDLE --repo REPO --key KEY --out OUT --allow-run``: rebuild both sides
  of the change from git, run every check, and write a signed verdict and the logs.
- ``fiduciary proof range --repo REPO --range BASE..HEAD --check ID=COMMAND --key KEY --out OUT
  --allow-run``: verify each commit in a range against its parent (0.2.0).
- ``fiduciary proof check VERDICT``: check a verdict's signature; add ``--bundle`` to tie it to a
  bundle, and ``--replay --repo --allow-run`` to run the bundle again and compare.
- ``fiduciary proof demo --out OUT``: build a small repository with one honest change and two
  dishonest ones, and verify all three.

The commands in a bundle run on your machine. This is not a sandbox, so every command that
runs a bundle's commands on a repository you name asks for ``--allow-run`` first, and says
what it will run when it is missing. The demo runs only its own small repository.
"""

from __future__ import annotations

import argparse
import sys
import tempfile
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fiduciary import signed
from fiduciary.proof import bundle as bundles
from fiduciary.proof import demo, summary, verdict
from fiduciary.proof.local import Preflight, first_parent_path, make_bundle, parse_checks, preflight
from fiduciary.proof.runner import RunError, git, observe


def _empty_folder(path: Path) -> None:
    if path.exists() and any(path.iterdir()):
        raise SystemExit(f"fiduciary proof: {path} is not empty; choose a new folder")
    path.mkdir(parents=True, exist_ok=True)


def _print_verdict(document: Mapping[str, Any]) -> None:
    change = document["change"]
    environment = document["environment"]
    print(f"Change: {change['base'][:12]} to {change['head'][:12]}")
    files = ", ".join(environment["files"]) or "none listed"
    if environment["match"]:
        print(f"Environment: matches the bundle ({files})")
    else:
        print(f"Environment: differs from the bundle ({files})")
    for item in document["checks"]:
        before = item["before"]
        after = item["after"]
        seen_before = "/".join(before["observed"]) or "skipped"
        seen_after = "/".join(after["observed"])
        print(
            f"  {item['id']:<10} before: {seen_before} (expected {before['expected']})   "
            f"after: {seen_after} (expected {after['expected']})   {item['status']}"
        )
        for detail in item["details"]:
            print(f"             {detail}")
    print("Claims:")
    for claim in document["claims"]:
        print(f"  {claim['id']:<28} {claim['status']}")
    print(f"Verdict: {document['verdict']}")


def _preflight(bundle: bundles.Bundle, repo: Path, args: argparse.Namespace) -> Preflight:
    found = preflight(
        repo, bundle.base, bundle.head, max_commits=args.max_commits, max_tree_mb=args.max_tree_mb
    )
    for warning in found.warnings:
        print(f"Warning: {warning}")
    return found


def _consent(bundle: bundles.Bundle, allowed: bool) -> bool:
    """Whether to run, saying what would run when ``--allow-run`` is missing."""
    if allowed:
        return True
    print(
        "fiduciary proof: these commands would run on this machine, with your permissions, in "
        "clean copies of the two commits:",
        file=sys.stderr,
    )
    for line in verdict.commands(bundle):
        print(f"  {line}", file=sys.stderr)
    print(
        "This is not a sandbox. Read the commands, then add --allow-run to run them.",
        file=sys.stderr,
    )
    return False


def _verify(
    bundle_path: Path,
    repo: Path,
    key_path: Path | None,
    out: Path,
    repeat: int,
    quiet: bool = False,
) -> dict[str, Any]:
    bundle = bundles.load(bundle_path)
    return _run(bundle, repo, signed.read_key(key_path) if key_path else None, out, repeat, quiet)


def _run(
    bundle: bundles.Bundle,
    repo: Path,
    key: Any,
    out: Path,
    repeat: int,
    quiet: bool = False,
    *,
    warnings: Sequence[str] = (),
    subject: str | None = None,
    replay: str | None = None,
) -> dict[str, Any]:
    key = key or signed.generate_key()
    _empty_folder(out)
    if not quiet:
        print(f"Change: {bundle.base[:12]} to {bundle.head[:12]}")
        print("Running, each in a clean copy of the commit:")
        for line in verdict.commands(bundle):
            print(f"  {line}")
    with tempfile.TemporaryDirectory(prefix="fiduciary-proof-") as tmp:
        observation = observe(bundle, repo, Path(tmp) / "work", out / "logs", repeat)
    document = verdict.build(bundle, observation, key, datetime.now(UTC))
    verdict.write(out / "verdict.json", document)
    found = summary.verdict_summary(document, warnings=warnings, subject=subject)
    summary.write(out, found, summary.verdict_markdown(found, replay=replay))
    return document


def _subject(repo: Path, commit: str) -> str:
    return git(repo, "log", "-1", "--format=%s", commit).decode("utf-8", "replace").strip()


def _check_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--check", action="append", default=[], metavar="ID=COMMAND", help="a check to run"
    )
    parser.add_argument(
        "--expect",
        action="append",
        default=[],
        metavar="ID=BEFORE,AFTER",
        help="what a check should do before and after (default skip,pass)",
    )
    parser.add_argument(
        "--timeout", action="append", default=[], metavar="ID=SECONDS", help="a check's limit"
    )
    parser.add_argument(
        "--test-path", action="append", default=[], help="laid over the base for its run"
    )
    parser.add_argument(
        "--env-file", action="append", default=[], help="a file the environment digest covers"
    )


def _safety_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--allow-run",
        action="store_true",
        help="run the commands on this machine (they are not sandboxed)",
    )
    parser.add_argument("--max-commits", type=int, default=50, help="refuse longer ranges")
    parser.add_argument("--max-tree-mb", type=int, default=500, help="refuse larger trees")


HELP = (
    "re-run an agent's change in clean copies of both commits, run every check itself, and "
    "sign the verdict"
)
DESCRIPTION = (
    "Agent changes that carry their own proof: what the change claims, the commands that show "
    "it, and what each should do before and after. No model; the commands run on this machine."
)


def add(commands: Any) -> None:
    """``fiduciary proof``, added to the package's command line."""
    proof = commands.add_parser("proof", help=HELP, description=DESCRIPTION)
    _commands(proof.add_subparsers(dest="proof_command", required=True, metavar="COMMAND"))
    proof.set_defaults(handler=handle)


def main(argv: Sequence[str] | None = None) -> int:
    """``fiduciary proof`` on its own: the same commands, for a test or a script."""
    parser = argparse.ArgumentParser(prog="fiduciary proof", description=DESCRIPTION)
    _commands(parser.add_subparsers(dest="proof_command", required=True, metavar="COMMAND"))
    return handle(parser.parse_args(argv))


def _commands(commands: Any) -> None:

    keygen = commands.add_parser("keygen", help="make a signing key")
    keygen.add_argument("--out", type=Path, required=True)

    make = commands.add_parser("bundle", help="write a bundle for a change in a repository")
    make.add_argument("--repo", type=Path, required=True)
    make.add_argument("--base", required=True, help="the commit before the change")
    make.add_argument("--head", required=True, help="the commit with the change")
    _check_options(make)
    make.add_argument("--claim", help="what the change claims, covering every check")
    make.add_argument("--out", type=Path, required=True, help="the bundle file to write")
    make.add_argument("--max-commits", type=int, default=50, help="refuse longer ranges")
    make.add_argument("--max-tree-mb", type=int, default=500, help="refuse larger trees")

    run = commands.add_parser("verify", help="re-run a bundle and sign a verdict")
    run.add_argument("bundle", type=Path)
    run.add_argument("--repo", type=Path, required=True, help="the git repository")
    run.add_argument("--key", type=Path, required=True, help="the signing key")
    run.add_argument(
        "--out", type=Path, required=True, help="a new folder for the verdict and logs"
    )
    run.add_argument("--repeat", type=int, default=1, help="run each check this many times")
    _safety_options(run)

    span = commands.add_parser("range", help="verify each commit in a range against its parent")
    span.add_argument("--repo", type=Path, required=True)
    span.add_argument("--range", required=True, metavar="BASE..HEAD", dest="span")
    _check_options(span)
    span.add_argument("--key", type=Path, required=True)
    span.add_argument("--out", type=Path, required=True, help="a new folder")
    _safety_options(span)

    check = commands.add_parser("check", help="check a verdict")
    check.add_argument("verdict", type=Path)
    check.add_argument("--key", help="require this signer, written ed25519:<64 hex>")
    check.add_argument("--bundle", type=Path, help="the bundle the verdict should be for")
    check.add_argument("--replay", action="store_true", help="run the bundle again and compare")
    check.add_argument("--repo", type=Path, help="the git repository, for --replay")
    check.add_argument("--allow-run", action="store_true", help="needed with --replay")

    show = commands.add_parser("demo", help="verify one honest and two dishonest changes")
    show.add_argument("--out", type=Path, required=True)


def handle(args: argparse.Namespace) -> int:
    """Run the ``fiduciary proof`` command ``args`` holds."""
    try:
        if args.proof_command == "keygen":
            key = signed.new_key(args.out)
            print(f"Wrote {args.out} (readable only by you).")
            print(f"Public key: {signed.key_spec(key)}")
            return 0

        if args.proof_command == "bundle":
            if args.out.exists():
                raise SystemExit(f"fiduciary proof: {args.out} exists; choose a new file")
            found = preflight(
                args.repo,
                args.base,
                args.head,
                max_commits=args.max_commits,
                max_tree_mb=args.max_tree_mb,
            )
            for warning in found.warnings:
                print(f"Warning: {warning}")
            document = make_bundle(
                found.repo,
                found.base,
                found.head,
                parse_checks(args.check, args.expect, args.timeout),
                test_paths=args.test_path,
                environment_files=args.env_file,
                claim=args.claim,
            )
            args.out.write_bytes(signed.canonical(document) + b"\n")
            written = bundles.parse(document)
            print(
                f"Wrote {args.out}: {found.base[:12]} to {found.head[:12]}, "
                f"{found.commits} commits. It would run:"
            )
            for line in verdict.commands(written):
                print(f"  {line}")
            print("Nothing ran. fiduciary proof verify runs it, with --allow-run.")
            return 0

        if args.proof_command == "verify":
            bundle = bundles.load(args.bundle)
            found = _preflight(bundle, args.repo, args)
            if not _consent(bundle, args.allow_run):
                return 2
            print(
                f"Bundle: {args.bundle} ({len(bundle.claims)} claims, {len(bundle.checks)} checks)"
            )
            key = signed.read_key(args.key)
            replay = (
                f"fiduciary proof check {args.out / 'verdict.json'} --key "
                f"{signed.key_spec(key)} --bundle {args.bundle} --replay "
                f"--repo {found.repo} --allow-run"
            )
            document = _run(
                bundle,
                found.repo,
                key,
                args.out,
                args.repeat,
                warnings=found.warnings,
                subject=_subject(found.repo, found.head),
                replay=replay,
            )
            _print_verdict(document)
            print(f"Signed verdict: {args.out / 'verdict.json'} (logs in {args.out / 'logs'})")
            print(f"Summary: {args.out / 'summary.md'} (and summary.json)")
            return 0 if document["verdict"] == "verified" else 1

        if args.proof_command == "range":
            base_rev, dots, head_rev = args.span.partition("..")
            if not dots or not base_rev or not head_rev or head_rev.startswith("."):
                raise SystemExit("fiduciary proof: write --range as BASE..HEAD")
            found = preflight(
                args.repo,
                base_rev,
                head_rev,
                max_commits=args.max_commits,
                max_tree_mb=args.max_tree_mb,
            )
            for warning in found.warnings:
                print(f"Warning: {warning}")
            specs = parse_checks(args.check, args.expect, args.timeout)
            commits = first_parent_path(found.repo, found.base, found.head)
            parents = [found.base, *commits[:-1]]
            first = bundles.parse(
                make_bundle(
                    found.repo,
                    parents[0],
                    commits[0],
                    specs,
                    test_paths=args.test_path,
                    environment_files=args.env_file,
                )
            )
            if not _consent(first, args.allow_run):
                print(f"(once for each of the {len(commits)} commits)", file=sys.stderr)
                return 2
            key = signed.read_key(args.key)
            _empty_folder(args.out)
            entries: list[tuple[str, str, dict[str, Any]]] = []
            for number, (parent, commit) in enumerate(zip(parents, commits, strict=True), 1):
                document = make_bundle(
                    found.repo,
                    parent,
                    commit,
                    specs,
                    test_paths=args.test_path,
                    environment_files=args.env_file,
                )
                folder = args.out / f"{number:02d}-{commit[:12]}"
                folder.mkdir()
                (folder / "bundle.json").write_bytes(signed.canonical(document) + b"\n")
                subject = _subject(found.repo, commit)
                made = _run(
                    bundles.parse(document),
                    found.repo,
                    key,
                    folder / "run",
                    1,
                    quiet=True,
                    warnings=found.warnings,
                    subject=subject,
                    replay=(
                        f"fiduciary proof check run/verdict.json --bundle bundle.json --replay "
                        f"--repo {found.repo} --allow-run"
                    ),
                )
                entries.append((folder.name, subject, made))
                failing = [c["id"] for c in made["checks"] if c["status"] != "verified"]
                note = f"  (failing: {', '.join(failing)})" if failing else ""
                print(f"{number:>3}  {commit[:12]}  {made['verdict']:<12}  {subject}{note}")
            found_range = summary.range_summary(
                entries, base=found.base, head=found.head, warnings=found.warnings
            )
            summary.write(args.out, found_range, summary.range_markdown(found_range))
            counts = found_range["counts"]
            print(
                f"{counts['verified']} of {len(entries)} commits verified. Bundles, verdicts, "
                f"logs and a summary for each are in {args.out}."
            )
            if found_range["first_not_verified"]:
                print(f"First commit not verified: {found_range['first_not_verified'][:12]}")
            print(f"Summary: {args.out / 'summary.md'} (and summary.json)")
            return 0 if counts["verified"] == len(entries) else 1

        if args.proof_command == "check":
            if args.replay and (args.repo is None or args.bundle is None):
                raise SystemExit("fiduciary proof: --replay needs --repo and --bundle")
            loaded = bundles.load(args.bundle) if args.bundle else None
            if args.replay and loaded is not None and not _consent(loaded, args.allow_run):
                return 2
            result = verdict.check(
                verdict.read(args.verdict), args.key, loaded, args.repo if args.replay else None
            )
            if result.passed:
                print(f"Verified {args.verdict}: signature good, made by {result.key}")
                if loaded is not None:
                    print("  it was made for this bundle")
                if args.replay:
                    print("  running the bundle again gives the same outcomes and verdict")
                return 0
            print(f"Not verified: {args.verdict}")
            for problem in result.problems:
                print(f"  {problem}")
            return 1

        if args.proof_command == "demo":
            _empty_folder(args.out)
            repo, paths = demo.build(args.out)
            key_path = args.out / "demo.key"
            signed.new_key(key_path)
            expected = {"honest": "verified", "overclaim": "contradicted", "broken": "contradicted"}
            ok = True
            for name, path in paths.items():
                print(f"== {name} ==")
                document = _verify(
                    path, repo, key_path, args.out / f"{name}-verdict", 1, quiet=True
                )
                _print_verdict(document)
                print()
                ok = ok and document["verdict"] == expected[name]
            print(f"Demo repository, bundles and signed verdicts are in {args.out}.")
            if ok:
                print("Each verdict came out as expected: one verified, two contradicted.")
                return 0
            print("A verdict did not come out as expected.")
            return 1
    except (bundles.BundleError, signed.FormatError, RunError, FileExistsError, OSError) as exc:
        print(f"fiduciary proof: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
