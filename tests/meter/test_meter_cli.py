"""The command line, end to end on synthetic records."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from fiduciary import signed
from fiduciary.meter.cli import main


def test_the_demo_writes_everything_and_verifies(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "demo"
    assert main(["demo", "--out", str(out)]) == 0
    for name in ("statement.json", "statement.md", "lines.csv", "sample.csv", "demo.key"):
        assert (out / name).is_file()
    printed = capsys.readouterr().out
    assert "no real customer data" in printed
    assert "every line and total rebuilds the same" in printed


def test_run_then_verify_and_a_tampered_statement_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    demo = tmp_path / "demo"
    assert main(["demo", "--out", str(demo)]) == 0
    key = tmp_path / "key.key"
    assert main(["keygen", "--out", str(key)]) == 0
    spec = signed.key_spec(signed.read_key(key))
    out = tmp_path / "run"
    inputs = demo / "inputs"
    args = ["run", str(inputs), "--key", str(key), "--out", str(out)]
    assert main([*args, "--issued-at", "2026-11-02T00:00:00Z"]) == 0
    statement_path = out / "statement.json"
    assert main(["verify", str(statement_path), "--inputs", str(inputs), "--key", spec]) == 0

    document = json.loads(statement_path.read_text(encoding="utf-8"))
    document["totals"]["disputed_cents"] = 0
    statement_path.write_text(json.dumps(document), encoding="utf-8")
    capsys.readouterr()
    assert main(["verify", str(statement_path), "--inputs", str(inputs)]) == 1
    assert "Not verified" in capsys.readouterr().out


def test_run_refuses_a_folder_that_is_not_empty(tmp_path: Path) -> None:
    demo = tmp_path / "demo"
    assert main(["demo", "--out", str(demo)]) == 0
    with pytest.raises(SystemExit, match="not empty"):
        main(["run", str(demo / "inputs"), "--key", str(demo / "demo.key"), "--out", str(demo)])


def test_keygen_never_overwrites(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    key = tmp_path / "key.key"
    assert main(["keygen", "--out", str(key)]) == 0
    assert main(["keygen", "--out", str(key)]) == 2
    assert "fiduciary meter:" in capsys.readouterr().err


def test_bad_inputs_exit_with_a_plain_message(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key = tmp_path / "key.key"
    main(["keygen", "--out", str(key)])
    empty = tmp_path / "empty"
    empty.mkdir()
    assert main(["run", str(empty), "--key", str(key), "--out", str(tmp_path / "o")]) == 2
    assert "missing contract.json" in capsys.readouterr().err
