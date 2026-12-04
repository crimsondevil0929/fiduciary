"""Counter-signatures (0.4.0): a second party signs a statement without changing it.

The buyer's meter builds and signs a statement. An auditor, a neutral verification service or
the vendor can then sign the same statement's digest, each under its own key, in a sidecar
file beside it (``statement.cosign.json``). The statement's bytes never change, so its own
signature and its replay stay exactly as they were.

Each counter-signature is a small FIDU1 document of type ``countersignature``::

    {"v": "FIDU1", "type": "countersignature",
     "statement": "<SHA-256 of the statement's canonical bytes>",
     "role": "auditor" | "vendor" | "buyer",
     "signed_at": "<UTC, microseconds, Z>",
     "issuer": {"key": "ed25519:<64 hex>"},
     "sig": {"alg": "ed25519", "key_id": "<16 hex>", "signature": "<128 hex>"}}

signed under the domain ``FIDU1/countersignature/v1\\n``. The sidecar holds them sorted by
role and key, so the file is the same whatever order the parties signed in. A role says what
the signer vouches for: an auditor that it checked the statement, a vendor that it received
it, a buyer that it stands behind it. A signature says who signed, not that they agree with
every line.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Final

from agentgov.receipts.signing import Signer

from fiduciary import fidu1, signed

TYPE: Final = "countersignature"
DOMAIN: Final = fidu1.DOMAINS[TYPE]
SIDECAR_TYPE: Final = "countersignatures"
ROLES: Final = ("auditor", "vendor", "buyer")
FIELDS: Final = frozenset({"v", "type", "statement", "role", "signed_at", "issuer", "sig"})


class CosignError(ValueError):
    """A sidecar or counter-signature the meter refuses, and why."""


@dataclass(frozen=True)
class Cosigner:
    """One party that signed a statement's digest."""

    role: str
    key: str
    signed_at: str


def sidecar_path(statement_path: Path) -> Path:
    """Where a statement's counter-signatures live: ``statement.json`` gives
    ``statement.cosign.json``."""
    return statement_path.with_name(statement_path.stem + ".cosign.json")


def countersign(
    statement: Mapping[str, Any], key: Signer, role: str, signed_at: datetime
) -> dict[str, Any]:
    """One counter-signature over ``statement``'s digest."""
    if role not in ROLES:
        raise CosignError(f"role {role!r} is not one of {', '.join(ROLES)}")
    document = {
        "v": signed.VERSION,
        "type": TYPE,
        "statement": signed.digest(statement),
        "role": role,
        "signed_at": signed.instant(signed_at),
    }
    return signed.sign(document, TYPE, key)


def _order(entry: Mapping[str, Any]) -> tuple[str, str]:
    issuer = entry.get("issuer")
    key = issuer.get("key", "") if isinstance(issuer, Mapping) else ""
    return str(entry.get("role", "")), str(key)


def add(
    sidecar: Mapping[str, Any] | None, statement: Mapping[str, Any], entry: Mapping[str, Any]
) -> dict[str, Any]:
    """``sidecar`` with ``entry`` added, sorted by role and key.

    :raises CosignError: if the sidecar or the entry is for another statement, or the same key
        already signed in the same role.
    """
    digest = signed.digest(statement)
    if entry.get("statement") != digest:
        raise CosignError("this counter-signature is for another statement")
    entries: list[Mapping[str, Any]] = []
    if sidecar is not None:
        if sidecar.get("statement") != digest:
            raise CosignError("the sidecar holds counter-signatures for another statement")
        entries = list(sidecar.get("countersignatures") or [])
    if any(_order(old) == _order(entry) for old in entries):
        role, key = _order(entry)
        raise CosignError(f"{key} has already countersigned this statement as {role}")
    return {
        "v": signed.VERSION,
        "type": SIDECAR_TYPE,
        "statement": digest,
        "countersignatures": sorted([*entries, entry], key=_order),
    }


def verify(
    sidecar: Mapping[str, Any],
    statement: Mapping[str, Any],
    expected: Mapping[str, str] | None = None,
) -> tuple[list[Cosigner], list[str]]:
    """Every good counter-signature in ``sidecar``, and every problem found.

    :param expected: Roles that must have countersigned, each with the key that must have
        signed in it, written ``ed25519:<64 hex>``.
    """
    problems: list[str] = []
    digest = signed.digest(statement)
    if sidecar.get("v") != signed.VERSION or sidecar.get("type") != SIDECAR_TYPE:
        return [], ["countersignatures: the sidecar is not a FIDU1 countersignatures file"]
    if sidecar.get("statement") != digest:
        problems.append(
            "countersignatures: the sidecar was made for a statement with digest "
            f"{str(sidecar.get('statement'))[:16]}, not this one ({digest[:16]})"
        )
    entries = sidecar.get("countersignatures")
    if not isinstance(entries, list) or not entries:
        return [], [*problems, "countersignatures: the sidecar holds none"]
    good: list[Cosigner] = []
    for entry in entries:
        if not isinstance(entry, Mapping):
            problems.append("countersignatures: an entry is not an object")
            continue
        role, key = _order(entry)
        who = f"{key or 'an unnamed key'} as {role or 'no role'}"
        if set(entry) != FIELDS or entry.get("v") != signed.VERSION or entry.get("type") != TYPE:
            problems.append(f"countersignatures: the entry for {who} is malformed")
            continue
        if role not in ROLES:
            problems.append(
                f"countersignatures: {key} signed in role {role!r}, which is not one of "
                f"{', '.join(ROLES)}"
            )
            continue
        if entry.get("statement") != digest:
            problems.append(
                f"countersignatures: {who} signed a different statement "
                f"(digest {str(entry.get('statement'))[:16]}); this one is {digest[:16]}"
            )
            continue
        try:
            signed.verify(entry, TYPE)
        except (signed.SignatureError, signed.FormatError) as exc:
            problems.append(f"countersignatures: the signature naming {who} fails: {exc}")
            continue
        good.append(Cosigner(role, key, str(entry.get("signed_at"))))
    for role, key in (expected or {}).items():
        mine = [c for c in good if c.role == role]
        if not mine:
            problems.append(f"countersignatures: no good {role} counter-signature")
        elif all(c.key != key for c in mine):
            found = ", ".join(c.key for c in mine)
            problems.append(
                f"countersignatures: the {role} counter-signature is by {found}, not by the "
                f"expected {key}"
            )
    return good, problems


def parse_expected(items: Sequence[str]) -> dict[str, str]:
    """``--cosigner ROLE=KEY`` options, as a mapping."""
    found: dict[str, str] = {}
    for item in items:
        role, sep, key = item.partition("=")
        if not sep or role not in ROLES or not key.startswith("ed25519:"):
            raise CosignError(
                f"--cosigner {item!r}: write it as ROLE=ed25519:<64 hex>, with a role from "
                f"{', '.join(ROLES)}"
            )
        try:
            signed.public_key(key)
        except signed.FormatError as exc:
            raise CosignError(f"--cosigner {item!r}: {exc}") from exc
        if role in found:
            raise CosignError(f"--cosigner: {role} is given twice")
        found[role] = key
    return found


def read(path: Path) -> dict[str, Any]:
    document = signed.parse(path.read_bytes())
    if not isinstance(document, dict):
        raise signed.FormatError(f"{path}: not a JSON object")
    return document


def write(path: Path, sidecar: Mapping[str, Any]) -> None:
    path.write_bytes(signed.canonical(sidecar) + b"\n")
