"""FIDU1 documents that carry their own signer (1.23.0): the meter's statements and
counter-signatures, and proof's verdicts.

A charter, a mandate or a record is checked against a key pinned for its signer, which the
charter or the deployment holds. A statement or a verdict travels on its own, to a vendor, an
auditor or a reviewer who has no charter, so it says who signed it::

    {"v": "FIDU1", "type": "outcome-statement", ..., "issuer": {"key": "ed25519:<64 hex>"},
     "sig": {"alg": "ed25519", "key_id": "<16 hex>", "signature": "<128 hex>"}}

Everything else is :mod:`fiduciary.fidu1`'s: the canonical bytes, the signing input (the
type's domain, then the SHA-512 of the document with ``sig`` cut down to ``{"alg",
"key_id"}``), the key id rule, and the check that a signature verifies before it is returned.
The three types are registered in :data:`fiduciary.fidu1.DOMAINS`. Whoever checks one should
still pin the key from somewhere other than the document: ``issuer`` says which key signed, not
whether that key is the one they expected.

Key files are the ones Interlock and ``fiduciary keygen`` write: an Ed25519 seed in hex,
readable by its owner only. :func:`read_key` also reads the PKCS #8 PEM files the standalone
meter and proof prototypes wrote, so a key made there signs here under the same key id.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import Any, Final

from agentgov.receipts.signing import Ed25519PublicKey, Ed25519Signer, Signer, verifier_of

from fiduciary import exceptions, fidu1

__all__ = [
    "ALG",
    "KINDS",
    "VERSION",
    "FormatError",
    "SignatureError",
    "canonical",
    "digest",
    "file_digest",
    "generate_key",
    "instant",
    "key_id",
    "key_spec",
    "new_key",
    "parse",
    "public_key",
    "read_key",
    "sign",
    "signing_input",
    "verify",
]

VERSION: Final = fidu1.VERSION
ALG: Final = fidu1.ALG
KINDS: Final = ("outcome-statement", "countersignature", "proof-verdict")
"""The types this module signs, each with its domain in :data:`fiduciary.fidu1.DOMAINS`."""

MAX_SAFE_INTEGER: Final = fidu1.MAX_SAFE_INTEGER
_SEED: Final = re.compile(rb"[0-9a-fA-F]{64}")
_SIGNATURE: Final = re.compile(r"[0-9a-f]{128}")


class FormatError(exceptions.FiduciaryError, ValueError):
    """A value outside the FIDU1 domain, JSON that does not parse strictly, or a file that is
    not a key."""


class SignatureError(exceptions.SignatureError, ValueError):
    """A signature that does not check out, or one made by a key other than the one expected.

    :ivar code: ``"signature"`` (it does not verify), ``"key"`` (another key made it) or
        ``"alg"`` (not Ed25519), as :class:`fiduciary.exceptions.SignatureError`'s.
    """

    def __init__(self, message: str, code: str = "signature") -> None:
        super().__init__(code, message)


def canonical(value: object) -> bytes:
    """The canonical bytes of ``value``: :func:`fiduciary.fidu1.canonical`.

    :raises FormatError: on a float, an integer beyond 2**53 - 1, a non-string key or a
        string that is not valid Unicode.
    """
    try:
        return fidu1.canonical(value)
    except exceptions.MalformedError as exc:
        raise FormatError(str(exc)) from exc


def parse(data: str | bytes) -> Any:
    """Decode JSON strictly: no duplicate key, no float, no NaN or Infinity. It refuses what
    :func:`fiduciary.fidu1.parse` refuses, with messages written for whoever edits the file.

    :raises FormatError: on anything else.
    """

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, item in items:
            if key in result:
                raise FormatError(f"duplicate key {key!r}")
            result[key] = item
        return result

    def no_float(text: str) -> Any:
        raise FormatError(f"floats are not allowed: {text}")

    def no_constant(text: str) -> Any:
        raise FormatError(f"{text} is not JSON")

    try:
        return json.loads(
            data, object_pairs_hook=pairs, parse_float=no_float, parse_constant=no_constant
        )
    except json.JSONDecodeError as exc:
        raise FormatError(f"not JSON: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise FormatError(f"not UTF-8: {exc}") from exc


def digest(value: object) -> str:
    """SHA-256 of the canonical bytes of ``value``, as 64 hex characters."""
    return hashlib.sha256(canonical(value)).hexdigest()


def file_digest(path: Path) -> str:
    """SHA-256 of a file's bytes, as 64 hex characters."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def instant(moment: datetime) -> str:
    """``moment`` as FIDU1 writes an instant: UTC, microseconds, ``Z``.

    :raises ValueError: on a moment with no time zone.
    """
    if moment.tzinfo is None:
        raise ValueError("an instant needs a time zone")
    return fidu1.format_instant(moment)


# -- keys --------------------------------------------------------------------------------


def generate_key() -> Ed25519Signer:
    """A fresh Ed25519 key, held in memory only."""
    return Ed25519Signer(secrets.token_bytes(32))


def new_key(path: Path) -> Ed25519Signer:
    """A fresh Ed25519 key, its seed written to ``path`` in hex, readable by its owner only:
    the file ``fiduciary keygen`` (Interlock's ``operators.generate_key``) writes, made here
    without importing Interlock.

    :raises FileExistsError: if ``path`` exists; a key is never overwritten.
    """
    seed = secrets.token_bytes(32)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="ascii") as handle:
        handle.write(seed.hex() + "\n")
    return Ed25519Signer(seed)


def read_key(path: Path) -> Ed25519Signer:
    """The Ed25519 key in a key file: an Ed25519 seed in hex, as Interlock and ``fiduciary
    keygen`` write it, or an unencrypted PKCS #8 PEM file, as the standalone prototypes wrote.

    :raises FormatError: if the file holds anything else.
    """
    data = path.read_bytes()
    seed = data.strip()
    if _SEED.fullmatch(seed):
        return Ed25519Signer(bytes.fromhex(seed.decode("ascii")))
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    try:
        key = serialization.load_pem_private_key(data, password=None)
    except (ValueError, TypeError) as exc:
        raise FormatError(
            f"{path}: neither an Ed25519 seed in hex nor an unencrypted PEM private key"
        ) from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise FormatError(f"{path}: not an Ed25519 key")
    raw = key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    return Ed25519Signer(raw)


def _public(key: Signer | Ed25519PublicKey) -> Ed25519PublicKey:
    found = key if isinstance(key, Ed25519PublicKey) else verifier_of(key)
    if not isinstance(found, Ed25519PublicKey):
        raise SignatureError(f"a {found.alg} key signs no FIDU1 document", "alg")
    return found


def key_spec(key: Signer | Ed25519PublicKey) -> str:
    """A key's public half, written ``ed25519:<64 hex>``."""
    return _public(key).spec()


def key_id(key: Signer | Ed25519PublicKey) -> str:
    """The 16 hex characters that identify a key in a signature: the first 16 of
    SHA-256("ARC1/ed25519/v1\\n" + the raw public key), AgentGov's rule."""
    return _public(key).key_id


def public_key(spec: str) -> Ed25519PublicKey:
    """The public key written ``ed25519:<64 hex>``.

    :raises FormatError: on anything else.
    """
    try:
        return fidu1.key_of(spec)
    except exceptions.MalformedError as exc:
        raise FormatError("a key is written ed25519:<64 lowercase hex>") from exc


# -- signatures --------------------------------------------------------------------------


def _kind(kind: str) -> str:
    if kind not in KINDS:
        raise FormatError(f"{kind!r} is not a type this module signs")
    return kind


def signing_input(document: Mapping[str, Any], kind: str) -> bytes:
    """The exact bytes ``document``'s signer signed as a ``kind``: the type's domain, then the
    SHA-512 of the document with ``sig`` cut down to ``{"alg", "key_id"}``
    (:func:`fiduciary.fidu1.signing_input`).

    :raises FormatError: if the document has no ``sig`` with ``alg`` and ``key_id``.
    """
    sig = document.get("sig")
    if not isinstance(sig, Mapping) or "alg" not in sig or "key_id" not in sig:
        raise FormatError("the document has no sig object with alg and key_id")
    body = {name: value for name, value in document.items() if name != "sig"}
    header = {"alg": str(sig["alg"]), "key_id": str(sig["key_id"])}
    return fidu1.signing_input(_kind(kind), body, header)


def sign(document: Mapping[str, Any], kind: str, key: Signer) -> dict[str, Any]:
    """``document`` with ``issuer`` and ``sig`` set, signed by ``key`` as a ``kind``.

    :func:`fiduciary.fidu1.sign` makes the signature and checks it under the key's own public
    half before it is returned.
    """
    body = {name: value for name, value in document.items() if name not in ("issuer", "sig")}
    body["issuer"] = {"key": key_spec(key)}
    signature = fidu1.sign(_kind(kind), body, key)
    return {**body, "sig": signature.to_json()}


def verify(document: Mapping[str, Any], kind: str, expected_key: str | None = None) -> str:
    """Check ``document``'s signature as a ``kind`` and return the key that made it.

    :param expected_key: When given, the signature must also be by this key.
    :raises SignatureError: if the signature fails, or was made by another key.
    :raises FormatError: if the document has no well-formed ``issuer`` or ``sig``.
    """
    issuer = document.get("issuer")
    sig = document.get("sig")
    if not isinstance(issuer, Mapping) or not isinstance(sig, Mapping):
        raise FormatError("the document has no issuer or no sig")
    spec = issuer.get("key")
    public = public_key(spec if isinstance(spec, str) else "")
    if expected_key is not None and spec != expected_key:
        raise SignatureError(f"signed by {spec}, not by the expected key {expected_key}", "key")
    if sig.get("alg") != ALG:
        raise SignatureError(f"the signature algorithm is {sig.get('alg')!r}, not {ALG!r}", "alg")
    if sig.get("key_id") != public.key_id:
        raise SignatureError("the key id does not belong to the issuer's key", "key")
    value = sig.get("signature")
    if not isinstance(value, str) or not _SIGNATURE.fullmatch(value):
        raise SignatureError("the signature is not 128 lowercase hex characters")
    body = {name: item for name, item in document.items() if name != "sig"}
    try:
        fidu1.verify(_kind(kind), body, fidu1.Signature.from_json(dict(sig)), public)
    except exceptions.MalformedError as exc:
        raise FormatError(str(exc)) from exc
    except exceptions.SignatureError as exc:
        raise SignatureError("the signature does not match the document") from exc
    return str(spec)
