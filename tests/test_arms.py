"""The meter and proof as arms of the package (1.23.0): reached through ``fiduciary``'s own
command line, importable as a Python API, signing through :mod:`fiduciary.signed`, and sharing
nothing else with the agent proxy.

Each arm's own behavior is tested in ``tests/meter`` and ``tests/proof``; the files the
standalone prototypes made are held in ``tests/test_arm_vectors.py``."""

from __future__ import annotations

import ast
import json
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

import fiduciary.meter
import fiduciary.proof
from fiduciary import cli, signed
from fiduciary.meter import statement
from fiduciary.proof import verdict

ROOT = Path(__file__).resolve().parent.parent
PACKAGES = {
    "meter": ROOT / "src" / "fiduciary" / "meter",
    "proof": ROOT / "src" / "fiduciary" / "proof",
}
ALLOWED = (
    "fiduciary.meter",
    "fiduciary.proof",
    "fiduciary.signed",
    "fiduciary.fidu1",
    "fiduciary.exceptions",
    "agentgov.receipts",
)


@pytest.mark.parametrize("arm", sorted(PACKAGES))
def test_the_arm_imports_none_of_the_agent_proxy(arm: str) -> None:
    """Each arm shares signatures and nothing else: no bridge, no protect, no store, no
    Interlock, no AgentGov ledger. Each could become a package of its own unchanged."""
    for path in sorted(PACKAGES[arm].rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                names = [f"{node.module}.{a.name}" for a in node.names]
            elif isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            else:
                continue
            for name in names:
                top = name.split(".")[0]
                if top in ("fiduciary", "agentgov", "interlock"):
                    assert name.startswith(ALLOWED), f"{path.name} imports {name}"
                else:
                    assert top in sys.stdlib_module_names, f"{path.name} imports {name}"
    script = (
        f"import sys, fiduciary.{arm}, fiduciary.{arm}.cli;"
        "bad = [m for m in sys.modules if m.startswith(('interlock', 'agentgov.ledger',"
        "'fiduciary.bridge', 'fiduciary.protect', 'fiduciary.store', 'fiduciary.authority'))];"
        "print(bad)"
    )
    done = subprocess.run(  # noqa: S603 - this interpreter, a fixed script
        [sys.executable, "-c", script], capture_output=True, text=True, check=True
    )
    assert done.stdout.strip() == "[]"


def test_the_python_api_is_what_each_arm_exports() -> None:
    for module in (fiduciary.meter, fiduciary.proof):
        assert len(set(module.__all__)) == len(module.__all__)
        for name in module.__all__:
            assert getattr(module, name) is not None, f"{module.__name__}.{name}"
    assert fiduciary.meter.build_statement is statement.build
    assert fiduciary.proof.check_verdict is verdict.check


def test_both_are_listed_where_people_look(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    shown = capsys.readouterr().out
    assert "    meter  " in shown and "    proof  " in shown
    for arm, commands in (
        ("meter", ("preset", "check", "run", "countersign", "verify", "packet", "demo", "ui")),
        ("proof", ("bundle", "verify", "range", "check", "demo")),
    ):
        with pytest.raises(SystemExit):
            cli.main([arm, "--help"])
        listed = capsys.readouterr().out
        assert f"usage: fiduciary {arm} " in listed
        for command in commands:
            assert f"    {command}" in listed, (arm, command)


def _no_network(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """Every attempt to open a network connection, refused and recorded."""
    tried: list[Any] = []

    def refuse(self: socket.socket, address: Any) -> None:
        tried.append(address)
        raise OSError("this test allows no network connection")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: refuse(None, a))  # type: ignore[arg-type]
    return tried


def test_the_meter_runs_and_verifies_with_no_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    tried = _no_network(monkeypatch)
    out = tmp_path / "demo"
    assert cli.main(["meter", "demo", "--zendesk", "--out", str(out)]) == 0
    key = signed.key_spec(signed.read_key(out / "demo.key"))
    args = ["meter", "verify", str(out / "statement.json"), "--inputs", str(out / "inputs")]
    assert cli.main([*args, "--key", key]) == 0
    auditor = tmp_path / "auditor.key"
    assert cli.main(["meter", "keygen", "--out", str(auditor)]) == 0
    sign = ["meter", "countersign", str(out / "statement.json"), "--key", str(auditor)]
    assert cli.main([*sign, "--role", "auditor"]) == 0
    spec = signed.key_spec(signed.read_key(auditor))
    assert cli.main([*args, "--key", key, "--cosigner", f"auditor={spec}"]) == 0
    packet = tmp_path / "packet.zip"
    assert cli.main(["meter", "packet", *args[2:], "--out", str(packet)]) == 0
    assert packet.stat().st_size > 0 and tried == []
    assert "every line and total rebuilds the same" in capsys.readouterr().out


def test_a_key_from_fiduciary_keygen_signs_a_statement(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "demo"
    assert cli.main(["meter", "demo", "--out", str(out)]) == 0
    key = tmp_path / "approver.key"
    assert cli.main(["keygen", str(key)]) == 0
    public = capsys.readouterr().out.strip().split()[-1]
    statement_out = tmp_path / "run"
    run = ["meter", "run", str(out / "inputs"), "--key", str(key), "--out", str(statement_out)]
    assert cli.main(run) == 0
    document = statement.read(statement_out / "statement.json")
    assert document["issuer"] == {"key": public}
    assert signed.verify(document, statement.TYPE, public) == public


def test_proof_checks_a_verdict_with_no_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The demo runs git and Python in child processes, which a test cannot watch; the
    signature and bundle checks run here, in this process, and open no connection."""
    out = tmp_path / "demo"
    assert cli.main(["proof", "demo", "--out", str(out)]) == 0
    tried = _no_network(monkeypatch)
    found = out / "honest-verdict" / "verdict.json"
    key = signed.key_spec(signed.read_key(out / "demo.key"))
    check = ["proof", "check", str(found), "--key", key, "--bundle", str(out / "honest.json")]
    assert cli.main(check) == 0
    assert tried == []
    document = json.loads(found.read_text(encoding="utf-8"))
    assert document["type"] == "proof-verdict" and document["verdict"] == "verified"
    assert "it was made for this bundle" in capsys.readouterr().out


def test_proof_runs_nothing_on_a_named_repository_without_allow_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "demo"
    assert cli.main(["proof", "demo", "--out", str(out)]) == 0
    capsys.readouterr()
    key = tmp_path / "runner.key"
    signed.new_key(key)
    args = ["proof", "verify", str(out / "honest.json"), "--repo", str(out / "repo")]
    assert cli.main([*args, "--key", str(key), "--out", str(tmp_path / "v")]) == 2
    assert "This is not a sandbox" in capsys.readouterr().err
    assert not (tmp_path / "v").exists()
