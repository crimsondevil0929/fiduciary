"""Record what the /meter/ and /proof/ guides show, from the frozen sample files.

    python scripts/record_arms.py

Reads ``vectors/meter`` (an outcome statement for a synthetic month of a Zendesk AI agent's
bill, and an auditor's counter-signature) and ``vectors/proof`` (two change bundles and their
signed verdicts), checks each with the package's own verifiers, and writes
``src/fiduciary/report/arms.json``. No model runs and nothing is signed: the files were made
once, so this writes the same bytes every time. ``scripts/build_site.py`` copies the sample
files themselves beside the two check pages.
"""

from __future__ import annotations

import json
import shlex
import sys
from pathlib import Path
from typing import Any

from fiduciary import signed
from fiduciary.meter import cosign, statement
from fiduciary.proof import bundle, verdict

ROOT = Path(__file__).resolve().parent.parent
METER = ROOT / "vectors" / "meter"
PROOF = ROOT / "vectors" / "proof"
GUIDE = ROOT / "src" / "fiduciary" / "report" / "arms.json"
KEYS = {
    "buyer": "ed25519:8aabda89b833aaa1f2562e6734d6a785e9c850259f5b4f95c0d6ea0da66b8a81",
    "auditor": "ed25519:fa98f98f52c4fd97a0dcf39b14c89f476d91be9ebe549c332f909af4a6c87bce",
    "runner": "ed25519:cb5dbed38d1a63e0d880f03fa8195c0986237a90c7823d303d70033cfea047f7",
}
"""The sample files' public keys (vectors/meter/README.md, vectors/proof/README.md)."""
METER_FILES = ("statement.json", "statement.cosign.json")
PROOF_FILES = (
    "honest.bundle.json",
    "honest.verdict.json",
    "overclaim.bundle.json",
    "overclaim.verdict.json",
)


def meter() -> dict[str, Any]:
    document = statement.read(METER / "statement.json")
    found = statement.check(document, METER / "inputs", KEYS["buyer"])
    if not found.passed:
        raise SystemExit(f"vectors/meter/statement.json does not verify: {found.problems}")
    cosigners, problems = cosign.verify(
        cosign.read(METER / "statement.cosign.json"), document, {"auditor": KEYS["auditor"]}
    )
    if problems:
        raise SystemExit(f"vectors/meter/statement.cosign.json does not verify: {problems}")
    disputed = [
        {
            "line": line["line"],
            "billed": line["billed"],
            "amount_cents": line["amount_cents"],
            "verdict": line["verdict"],
            "why": next(
                (f["detail"] for f in line["findings"] if f["effect"] == line["verdict"]),
                line["findings"][0]["detail"] if line["findings"] else "",
            ),
        }
        for line in document["lines"]
        if line["verdict"] != "confirmed"
    ]
    priced = [
        {"line": line["line"], "detail": f["detail"]}
        for line in document["lines"]
        for f in line["findings"]
        if f["rule"] == "price" and line["verdict"] == "confirmed"
    ]
    return {
        "keys": {"buyer": KEYS["buyer"], "auditor": KEYS["auditor"]},
        "meter": document["meter"],
        "contract": document["contract"],
        "issued_at": document["issued_at"],
        "digest": signed.digest(document),
        "inputs": document["inputs"],
        "coverage": document["coverage"],
        "invoice_total": document["invoice_total"],
        "totals": document["totals"],
        "disputed": disputed,
        "priced": priced,
        "cosigners": [{"role": c.role, "key": c.key, "signed_at": c.signed_at} for c in cosigners],
        "files": [
            *METER_FILES,
            *(f"inputs/{name}" for name in sorted(document["inputs"]) if document["inputs"][name]),
        ],
    }


def proof() -> dict[str, Any]:
    shown = []
    for name in ("honest", "overclaim"):
        document = verdict.read(PROOF / f"{name}.verdict.json")
        change = bundle.load(PROOF / f"{name}.bundle.json")
        found = verdict.check(document, KEYS["runner"], change)
        if not found.passed:
            raise SystemExit(f"vectors/proof/{name}.verdict.json does not verify: {found.problems}")
        shown.append(
            {
                "name": name,
                "author": document["bundle"]["author"],
                "change": document["change"],
                "verdict": document["verdict"],
                "reasons": document["reasons"],
                "claims": [
                    {"id": c["id"], "text": c["text"], "status": c["status"]}
                    for c in document["claims"]
                ],
                "checks": [
                    {
                        "id": c["id"],
                        "command": shlex.join(c["argv"]),
                        "before": [c["before"]["expected"], c["before"]["observed"]],
                        "after": [c["after"]["expected"], c["after"]["observed"]],
                        "reported": change.reported.get(c["id"], {}),
                        "status": c["status"],
                        "details": c["details"],
                    }
                    for c in document["checks"]
                ],
            }
        )
    return {"keys": {"runner": KEYS["runner"]}, "runs": shown, "files": list(PROOF_FILES)}


def summary() -> dict[str, Any]:
    """What the two guides show: the same every time, from the frozen files."""
    return {"meter": meter(), "proof": proof()}


def main() -> int:
    GUIDE.write_text(
        json.dumps(summary(), indent=1, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"guide data in {GUIDE.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
