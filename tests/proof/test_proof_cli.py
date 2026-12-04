"""The command line, end to end."""

from __future__ import annotations

from pathlib import Path

import pytest

from fiduciary import signed
from fiduciary.proof.cli import main


def test_the_demo_runs_and_each_verdict_is_as_expected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "demo"
    assert main(["demo", "--out", str(out)]) == 0
    printed = capsys.readouterr().out
    assert "one verified, two contradicted" in printed
    for name in ("honest", "overclaim", "broken"):
        assert (out / f"{name}-verdict" / "verdict.json").is_file()
        assert (out / f"{name}-verdict" / "logs" / "repro.after.1.log").is_file()


def test_verify_then_check_with_replay(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    demo = tmp_path / "demo"
    assert main(["demo", "--out", str(demo)]) == 0
    key = tmp_path / "key.key"
    assert main(["keygen", "--out", str(key)]) == 0
    spec = signed.key_spec(signed.read_key(key))
    repo = demo / "repo"

    out = tmp_path / "honest"
    args = ["verify", str(demo / "honest.json"), "--repo", str(repo), "--key", str(key)]
    # 0.2.0: nothing runs on a named repository without --allow-run, and it says what would
    assert main([*args, "--out", str(out)]) == 2
    assert "add --allow-run" in capsys.readouterr().err and not out.exists()
    assert main([*args, "--out", str(out), "--allow-run"]) == 0
    capsys.readouterr()
    replay = ["--bundle", str(demo / "honest.json"), "--replay", "--repo", str(repo)]
    assert main(["check", str(out / "verdict.json"), "--key", spec, *replay]) == 2
    assert main(["check", str(out / "verdict.json"), "--key", spec, *replay, "--allow-run"]) == 0
    assert "same outcomes and verdict" in capsys.readouterr().out

    broken = tmp_path / "broken"
    args = ["verify", str(demo / "broken.json"), "--repo", str(repo), "--key", str(key)]
    assert main([*args, "--out", str(broken), "--allow-run"]) == 1


def test_check_needs_a_repo_and_bundle_to_replay(tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match="needs --repo and --bundle"):
        main(["check", str(tmp_path / "verdict.json"), "--replay"])


def test_a_bad_bundle_exits_with_a_plain_message(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    key = tmp_path / "key.key"
    main(["keygen", "--out", str(key)])
    code = main(
        [
            "verify",
            str(bad),
            "--repo",
            str(tmp_path),
            "--key",
            str(key),
            "--out",
            str(tmp_path / "o"),
            "--allow-run",
        ]
    )
    assert code == 2
    assert "missing" in capsys.readouterr().err
