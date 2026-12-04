"""Counter-signatures: a second party signs a statement's digest in a sidecar (0.4.0)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from agentgov.receipts.signing import Ed25519Signer

from fiduciary import signed
from fiduciary.meter import cli, cosign, statement
from fiduciary.meter.records import load
from tests.meter.conftest import Folder, conversation, line

ISSUED = datetime(2026, 11, 19, 12, tzinfo=UTC)
LATER = datetime(2026, 11, 19, 15, tzinfo=UTC)


def made(folder: Folder) -> tuple[Path, dict[str, Any]]:
    path = folder([conversation("C1"), conversation("C2")], [line("L1", "C1"), line("L2", "C3")])
    return path, statement.build(load(path), signed.generate_key(), ISSUED)


def spec(key: Any) -> str:
    return signed.key_spec(key)


def test_a_countersignature_checks_out_and_names_its_signer(folder: Folder) -> None:
    _, document = made(folder)
    auditor = signed.generate_key()
    sidecar = cosign.add(None, document, cosign.countersign(document, auditor, "auditor", LATER))
    good, problems = cosign.verify(sidecar, document, {"auditor": spec(auditor)})
    assert problems == []
    assert good == [cosign.Cosigner("auditor", spec(auditor), "2026-11-19T15:00:00.000000Z")]
    entry = sidecar["countersignatures"][0]
    assert entry["statement"] == signed.digest(document)
    assert signed.signing_input(entry, cosign.TYPE).startswith(b"FIDU1/countersignature/v1\n")


def test_signing_order_does_not_change_the_sidecar(folder: Folder) -> None:
    _, document = made(folder)
    auditor, vendor = signed.generate_key(), signed.generate_key()
    a = cosign.countersign(document, auditor, "auditor", LATER)
    v = cosign.countersign(document, vendor, "vendor", LATER)
    one = cosign.add(cosign.add(None, document, a), document, v)
    two = cosign.add(cosign.add(None, document, v), document, a)
    assert signed.canonical(one) == signed.canonical(two)
    assert [c.role for c in cosign.verify(one, document)[0]] == ["auditor", "vendor"]


def test_editing_the_statement_breaks_every_countersignature(folder: Folder) -> None:
    _, document = made(folder)
    keys = [signed.generate_key() for _ in range(2)]
    sidecar = cosign.add(None, document, cosign.countersign(document, keys[0], "auditor", LATER))
    sidecar = cosign.add(sidecar, document, cosign.countersign(document, keys[1], "vendor", LATER))
    edited = dict(document)
    edited["totals"] = {**document["totals"], "disputed_cents": 0}
    resigned = signed.sign(edited, statement.TYPE, signed.generate_key())
    good, problems = cosign.verify(sidecar, resigned)
    assert good == []
    assert sum("signed a different statement" in p for p in problems) == 2
    assert any("the sidecar was made for a statement" in p for p in problems)


def test_an_unknown_role_is_refused(folder: Folder) -> None:
    _, document = made(folder)
    key = signed.generate_key()
    with pytest.raises(cosign.CosignError, match="'notary' is not one of auditor"):
        cosign.countersign(document, key, "notary", LATER)
    entry = cosign.countersign(document, key, "auditor", LATER)
    entry["role"] = "notary"
    forged = {**cosign.add(None, document, cosign.countersign(document, key, "buyer", LATER))}
    forged["countersignatures"] = [*forged["countersignatures"], entry]
    good, problems = cosign.verify(forged, document)
    assert [c.role for c in good] == ["buyer"]
    assert any("signed in role 'notary'" in p for p in problems)
    with pytest.raises(cosign.CosignError, match="ROLE=ed25519"):
        cosign.parse_expected(["notary=" + spec(key)])


def test_a_wrong_key_is_named(folder: Folder) -> None:
    _, document = made(folder)
    real, expected, other = (signed.generate_key() for _ in range(3))
    sidecar = cosign.add(None, document, cosign.countersign(document, real, "auditor", LATER))
    _, problems = cosign.verify(sidecar, document, {"auditor": spec(expected)})
    assert problems == [
        f"countersignatures: the auditor counter-signature is by {spec(real)}, not by the "
        f"expected {spec(expected)}"
    ]
    # an entry that claims one key but was signed by another fails, and says whose name it bore
    entry = cosign.countersign(document, other, "vendor", LATER)
    entry["issuer"] = {"key": spec(expected)}
    entry["sig"] = {**entry["sig"], "key_id": signed.key_id(expected)}
    forged = {**sidecar, "countersignatures": [*sidecar["countersignatures"], entry]}
    good, problems = cosign.verify(forged, document)
    assert [c.role for c in good] == ["auditor"]
    assert any(f"the signature naming {spec(expected)} as vendor fails" in p for p in problems)
    _, problems = cosign.verify(sidecar, document, {"vendor": spec(other)})
    assert problems == ["countersignatures: no good vendor counter-signature"]


def test_the_same_key_cannot_sign_twice_in_one_role(folder: Folder) -> None:
    _, document = made(folder)
    key = signed.generate_key()
    sidecar = cosign.add(None, document, cosign.countersign(document, key, "auditor", LATER))
    with pytest.raises(cosign.CosignError, match="has already countersigned"):
        cosign.add(sidecar, document, cosign.countersign(document, key, "auditor", ISSUED))
    both = cosign.add(sidecar, document, cosign.countersign(document, key, "vendor", LATER))
    assert len(both["countersignatures"]) == 2


def test_the_statement_and_its_replay_are_untouched(
    folder: Folder, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    inputs, document = made(folder)
    path = tmp_path / "statement.json"
    statement.write(path, document)
    before = path.read_bytes()
    auditor = tmp_path / "auditor.key"
    signed.new_key(auditor)
    args = ["countersign", str(path), "--key", str(auditor), "--role", "auditor"]
    assert cli.main([*args, "--signed-at", "2026-11-19T15:00:00Z"]) == 0
    assert path.read_bytes() == before
    assert (tmp_path / "statement.cosign.json").is_file()
    assert statement.check(statement.read(path), inputs).passed
    capsys.readouterr()

    key = spec(signed.read_key(auditor))
    assert (
        cli.main(["verify", str(path), "--inputs", str(inputs), "--cosigner", f"auditor={key}"])
        == 0
    )
    assert f"countersigned by {key} as auditor on 2026-11-19" in capsys.readouterr().out
    other = spec(signed.generate_key())
    assert (
        cli.main(["verify", str(path), "--inputs", str(inputs), "--cosigner", f"auditor={other}"])
        == 1
    )
    assert f"not by the expected {other}" in capsys.readouterr().out
    assert cli.main([*args]) == 1  # the same key and role again
    with pytest.raises(SystemExit):
        cli.main(["countersign", str(path), "--key", str(auditor), "--role", "notary"])


def test_a_fiduciary_approver_key_countersigns_under_its_registered_key(
    folder: Folder, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    inputs, document = made(folder)
    path = tmp_path / "statement.json"
    statement.write(path, document)
    seed = bytes(range(1, 33))
    key_file = tmp_path / "approver.key"
    key_file.write_text(seed.hex() + "\n", encoding="ascii")
    registered = Ed25519Signer(seed).public_key().spec()  # AgentGov's own rule
    args = ["countersign", str(path), "--key", str(key_file), "--role", "auditor"]
    assert cli.main([*args, "--signed-at", "2026-11-19T15:00:00Z"]) == 0
    capsys.readouterr()
    check = ["verify", str(path), "--inputs", str(inputs), "--cosigner", f"auditor={registered}"]
    assert cli.main(check) == 0
    assert f"countersigned by {registered} as auditor" in capsys.readouterr().out


def test_an_expected_cosigner_without_a_sidecar_fails(
    folder: Folder, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    inputs, document = made(folder)
    path = tmp_path / "statement.json"
    statement.write(path, document)
    key = spec(signed.generate_key())
    args = ["verify", str(path), "--inputs", str(inputs), "--cosigner", f"auditor={key}"]
    assert cli.main(args) == 1
    assert "no auditor counter-signature" in capsys.readouterr().out
