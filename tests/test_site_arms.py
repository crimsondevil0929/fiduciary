"""The meter and proof on the site (1.23.0): their guides, their check pages, and the browser
checks those pages run (``report/signed.js``, ``meter.js``, ``proof.js``), held to the Python
verifiers over the frozen sample files, clean and tampered.

The browser checks run under Node's Web Crypto through ``tests/js/arms_check.cjs``. They do
not rebuild a statement's lines from the records or run a bundle's commands again; a case
those would catch and the browser cannot is not tested here as a browser failure."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from fiduciary import signed
from fiduciary.meter import cosign, statement
from fiduciary.proof import bundle, verdict
from fiduciary.report import guides, site

ROOT = Path(__file__).resolve().parent.parent
HARNESS = ROOT / "tests" / "js" / "arms_check.cjs"
METER = ROOT / "vectors" / "meter"
PROOF = ROOT / "vectors" / "proof"
BUYER = "ed25519:8aabda89b833aaa1f2562e6734d6a785e9c850259f5b4f95c0d6ea0da66b8a81"
AUDITOR = "ed25519:fa98f98f52c4fd97a0dcf39b14c89f476d91be9ebe549c332f909af4a6c87bce"
RUNNER = "ed25519:cb5dbed38d1a63e0d880f03fa8195c0986237a90c7823d303d70033cfea047f7"


def _node() -> str:
    found = shutil.which("node")
    if found is None:
        if os.environ.get("FIDUCIARY_REQUIRE_NODE") == "1":
            pytest.fail("FIDUCIARY_REQUIRE_NODE=1 and node is not on PATH")
        pytest.skip("node is not installed: the browser's check runs under Node's Web Crypto")
    return found


def _browser(*args: str) -> dict[str, str]:
    """Each check's status, as the page's script reports it."""
    done = subprocess.run(  # noqa: S603 - node and the repository's own harness
        [_node(), str(HARNESS), *args], capture_output=True, text=True, check=True, timeout=120
    )
    result: dict[str, Any] = json.loads(done.stdout)
    return {c["id"]: c["status"] for c in result["checks"]}


def _meter_copy(tmp_path: Path) -> Path:
    shutil.copytree(METER, tmp_path / "meter")
    return tmp_path / "meter"


def _meter_args(folder: Path, *extra: str) -> list[str]:
    return [
        "meter",
        str(folder / "statement.json"),
        *("--cosign", str(folder / "statement.cosign.json")),
        *("--inputs", str(folder / "inputs")),
        *extra,
    ]


def _python_meter(folder: Path, key: str | None = BUYER, auditor: str = AUDITOR) -> list[str]:
    document = statement.read(folder / "statement.json")
    found = statement.check(document, folder / "inputs", key)
    _, problems = cosign.verify(
        cosign.read(folder / "statement.cosign.json"), document, {"auditor": auditor}
    )
    return [*found.problems, *problems]


def test_the_sample_statement_passes_every_check_a_browser_can_run(tmp_path: Path) -> None:
    folder = _meter_copy(tmp_path)
    shown = _browser(*_meter_args(folder, "--pin", BUYER, "--cosigner", f"auditor={AUDITOR}"))
    assert shown == {
        "format": "pass",
        "canonical": "pass",
        "signature": "pass",
        "inputs": "pass",
        "lines": "pass",
        "totals": "pass",
        "invoice": "pass",
        "countersignatures": "pass",
        "replay": "open",
    }
    assert _python_meter(folder) == []


def test_a_line_edited_to_confirmed_fails_in_the_browser_and_in_python(tmp_path: Path) -> None:
    folder = _meter_copy(tmp_path)
    document = json.loads((folder / "statement.json").read_text(encoding="utf-8"))
    line = next(line for line in document["lines"] if line["verdict"] == "contradicted")
    line["verdict"], line["supported_cents"] = "confirmed", line["amount_cents"]
    (folder / "statement.json").write_bytes(signed.canonical(document) + b"\n")
    shown = _browser(*_meter_args(folder, "--pin", BUYER, "--cosigner", f"auditor={AUDITOR}"))
    assert shown["canonical"] == "pass"  # re-spelled, so only the content changed
    assert shown["signature"] == shown["lines"] == shown["totals"] == "fail"
    assert shown["countersignatures"] == "fail"  # the auditor signed the old digest
    problems = _python_meter(folder)
    assert any(p.startswith("signature:") for p in problems)
    assert any(p.startswith("replay:") for p in problems)


def test_a_line_re_signed_by_another_key_fails_where_the_key_is_pinned(tmp_path: Path) -> None:
    """Edit a line, fix the totals and sign again with a new key: every sum adds up, and only
    the pinned key, the counter-signature and the rebuild from the records catch it."""
    folder = _meter_copy(tmp_path)
    document = statement.read(folder / "statement.json")
    line = next(line for line in document["lines"] if line["verdict"] == "unmatched")
    line["verdict"] = line["meter_verdict"] = "confirmed"
    line["findings"], line["supported_cents"] = [], line["amount_cents"]
    body = {k: v for k, v in document.items() if k not in ("issuer", "sig")}
    lines = body["lines"]
    stated = body["totals"]
    stated["by_verdict"]["unmatched"]["lines"] -= 1
    stated["by_verdict"]["unmatched"]["cents"] -= line["amount_cents"]
    stated["by_verdict"]["confirmed"]["lines"] += 1
    stated["by_verdict"]["confirmed"]["cents"] += line["amount_cents"]
    stated["by_rule"]["unmatched"] -= 1
    stated["supported_cents"] = sum(x["supported_cents"] for x in lines)
    stated["disputed_cents"] = stated["billed_cents"] - stated["supported_cents"]
    stated["disputed_share_bp"] = statement.share_bp(
        stated["disputed_cents"], stated["billed_cents"]
    )
    forged = signed.sign(body, statement.TYPE, signed.generate_key())
    (folder / "statement.json").write_bytes(signed.canonical(forged) + b"\n")
    unpinned = _browser(*_meter_args(folder))
    assert unpinned["signature"] == unpinned["lines"] == unpinned["totals"] == "pass"
    assert unpinned["countersignatures"] == "fail"
    pinned = _browser(*_meter_args(folder, "--pin", BUYER))
    assert pinned["signature"] == "fail"
    problems = _python_meter(folder)
    assert any("not by the expected key" in p for p in problems)
    assert any(p.startswith("replay:") for p in problems)


def test_a_changed_input_file_fails_in_the_browser_and_in_python(tmp_path: Path) -> None:
    folder = _meter_copy(tmp_path)
    path = folder / "inputs" / "contract.json"
    path.write_bytes(path.read_bytes().replace(b"72", b"24", 1))
    shown = _browser(*_meter_args(folder, "--pin", BUYER))
    assert shown["inputs"] == "fail" and shown["signature"] == "pass"
    assert any(p.startswith("inputs:") for p in _python_meter(folder))


def test_the_wrong_auditor_fails_in_the_browser_and_in_python(tmp_path: Path) -> None:
    folder = _meter_copy(tmp_path)
    shown = _browser(*_meter_args(folder, "--pin", BUYER, "--cosigner", f"auditor={BUYER}"))
    assert shown["countersignatures"] == "fail"
    assert any("not by the expected" in p for p in _python_meter(folder, auditor=BUYER))


def test_without_inputs_or_sidecar_those_checks_stay_open() -> None:
    shown = _browser("meter", str(METER / "statement.json"))
    assert shown["inputs"] == shown["countersignatures"] == shown["replay"] == "open"
    assert "fail" not in shown.values()


def _proof_args(name: str, verdict_path: Path | None = None, *extra: str) -> list[str]:
    return [
        "proof",
        str(verdict_path or PROOF / f"{name}.verdict.json"),
        *("--bundle", str(PROOF / f"{name}.bundle.json")),
        *extra,
    ]


@pytest.mark.parametrize("name", ["honest", "overclaim"])
def test_the_sample_verdicts_pass_every_check_a_browser_can_run(name: str) -> None:
    shown = _browser(*_proof_args(name, None, "--pin", RUNNER))
    assert shown == {
        "format": "pass",
        "canonical": "pass",
        "signature": "pass",
        "bundle": "pass",
        "checks": "pass",
        "claims": "pass",
        "logs": "open",
        "replay": "open",
    }
    found = verdict.check(
        verdict.read(PROOF / f"{name}.verdict.json"),
        RUNNER,
        bundle.load(PROOF / f"{name}.bundle.json"),
    )
    assert found.passed


def test_a_verdict_edited_to_say_verified_fails_in_the_browser_and_in_python(
    tmp_path: Path,
) -> None:
    """Edited everywhere it gives a status, so the claims agree with the checks: the
    signature fails, and so does judging the checks again from the recorded outcomes."""
    document = json.loads((PROOF / "overclaim.verdict.json").read_text(encoding="utf-8"))
    document["verdict"], document["reasons"] = "verified", []
    for item in document["claims"]:
        item["status"] = "verified"
    for item in document["checks"]:
        item["status"], item["details"] = "verified", []
    path = tmp_path / "verdict.json"
    path.write_bytes(signed.canonical(document) + b"\n")
    shown = _browser(*_proof_args("overclaim", path, "--pin", RUNNER))
    assert shown["signature"] == shown["checks"] == "fail"
    assert shown["claims"] == "pass" and shown["bundle"] == "pass"
    found = verdict.check(document, RUNNER, bundle.load(PROOF / "overclaim.bundle.json"))
    assert any(p.startswith("signature:") for p in found.problems)


def test_a_verdict_checked_against_another_bundle_fails_in_both() -> None:
    args = ["proof", str(PROOF / "overclaim.verdict.json")]
    shown = _browser(*args, "--bundle", str(PROOF / "honest.bundle.json"), "--pin", RUNNER)
    assert shown["bundle"] == "fail"
    found = verdict.check(
        verdict.read(PROOF / "overclaim.verdict.json"),
        RUNNER,
        bundle.load(PROOF / "honest.bundle.json"),
    )
    assert "bundle: the verdict was made for a different bundle" in found.problems


def test_run_logs_are_checked_by_digest(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "repro.before.1.log").write_text("not the log the runner wrote\n", encoding="utf-8")
    shown = _browser(*_proof_args("honest", None, "--logs", str(logs)))
    assert shown["logs"] == "fail"


def test_the_guides_show_the_sample_files_numbers() -> None:
    spec = importlib.util.spec_from_file_location("record_arms", ROOT / "scripts/record_arms.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    shipped = json.loads((ROOT / "src/fiduciary/report/arms.json").read_text(encoding="utf-8"))
    assert module.summary() == shipped, "run scripts/record_arms.py"
    meter = next(g for g in guides.GUIDES if g["slug"] == "meter")
    page = guides.page(meter)
    assert "<script src" not in page and 'href="check.html"' in page
    assert "USD 162.50" in page and "USD 36.50" in page and "22.46%" in page
    assert "SYN-D000" in page and "Reopened 11 hours after the outcome" in page
    assert BUYER in page and AUDITOR in page
    proof = next(g for g in guides.GUIDES if g["slug"] == "proof")
    page = guides.page(proof)
    assert "<script src" not in page and 'href="check.html"' in page
    assert "does not show the problem the change claims to fix" in page
    assert RUNNER in page and "--allow-run" in page


def test_the_check_pages_load_their_scripts_and_stay_out_of_the_index() -> None:
    for page, scripts in (
        (guides.meter_check_page(), ("signed.js", "meter.js", "armcheck.js")),
        (guides.proof_check_page(), ("signed.js", "proof.js", "armcheck.js")),
    ):
        assert "noindex" in page
        found = [line for line in page.splitlines() if line.startswith("<script src=")]
        assert found == [f'<script src="../{name}"></script>' for name in scripts]
        config = json.loads(page.split('id="arm-config">')[1].split("</script>")[0])
        assert config["arm"] in ("meter", "proof")
    meter = json.loads(guides.meter_check_page().split('id="arm-config">')[1].split("</script>")[0])
    assert meter["keys"] == {"buyer": BUYER, "auditor": AUDITOR}
    assert all((METER / name).is_file() for name in meter["files"])


def test_the_front_page_says_the_sample_months_numbers() -> None:
    shipped = json.loads((ROOT / "src/fiduciary/report/arms.json").read_text(encoding="utf-8"))
    totals = shipped["meter"]["totals"]
    text = site.COPY["arms"]["items"][0]["text"]
    assert f"USD {totals['disputed_cents'] / 100:.2f}" in text
    assert f"USD {totals['billed_cents'] / 100:.2f}" in text
    assert [x["guide"] for x in site.COPY["arms"]["items"]] == ["meter/", "proof/"]
