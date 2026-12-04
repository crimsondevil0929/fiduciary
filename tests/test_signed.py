"""FIDU1 documents that carry their signer (1.23.0): ``fiduciary.signed``, which the meter's
statements and counter-signatures and proof's verdicts are signed and checked with.

The tests the two standalone prototypes held their own signing module to, run against the one
they now share, and the checks that it is :mod:`fiduciary.fidu1`'s construction, not a copy."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from agentgov.receipts import canonical_bytes, loads_strict
from agentgov.receipts.signing import Ed25519Signer
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from fiduciary import exceptions, fidu1, signed

KIND = "outcome-statement"


def test_the_three_types_have_domains_beside_every_other() -> None:
    assert signed.KINDS == ("outcome-statement", "countersignature", "proof-verdict")
    for kind in signed.KINDS:
        assert fidu1.DOMAINS[kind] == f"FIDU1/{kind}/v1\n".encode("ascii")
    with pytest.raises(signed.FormatError, match="not a type this module signs"):
        signed.sign({"n": 1}, "charter", signed.generate_key())


def test_canonical_bytes_sort_keys_by_utf16_and_drop_whitespace() -> None:
    value = {"b": 1, "a": [True, None, "x"], "\U0001f600": 0, "｡": 0}
    text = signed.canonical(value).decode("utf-8")
    assert text == '{"a":[true,null,"x"],"b":1,"\U0001f600":0,"｡":0}'
    assert signed.canonical(value) == canonical_bytes(value)


def test_strings_escape_only_what_json_must() -> None:
    assert signed.canonical('é\n\u0001"') == '"é\\n\\u0001\\""'.encode()


@pytest.mark.parametrize("value", [1.5, 2**53, {1: "a"}, object(), "\ud800"])
def test_values_outside_the_domain_are_refused(value: object) -> None:
    with pytest.raises(signed.FormatError):
        signed.canonical(value)


@pytest.mark.parametrize(
    "text", ['{"a":1,"a":2}', '{"a":1.0}', '{"a":NaN}', "{", '{"a":1e5}', '﻿{"a":1}']
)
def test_parsing_is_strict_and_refuses_what_fidu1_refuses(text: str) -> None:
    with pytest.raises(signed.FormatError):
        signed.parse(text)
    with pytest.raises(exceptions.MalformedError):
        fidu1.parse(text)


@pytest.mark.parametrize("text", ['{"a":[1,-2,true,null]}', '{"b":"\\u00e9","a":{}}', "[]"])
def test_parsing_reads_what_fidu1_reads(text: str) -> None:
    assert signed.parse(text) == loads_strict(text)


def test_a_float_is_refused_in_words_whoever_edits_the_file_reads() -> None:
    with pytest.raises(signed.FormatError, match=r"floats are not allowed: 9\.9"):
        signed.parse('{"price": 9.9}')


def test_a_signed_document_verifies_and_any_change_breaks_it() -> None:
    key = signed.generate_key()
    document = signed.sign({"v": "FIDU1", "type": KIND, "n": 1}, KIND, key)
    spec = signed.key_spec(key)
    assert document["issuer"] == {"key": spec}
    assert signed.verify(document, KIND) == spec
    assert signed.verify(document, KIND, spec) == spec
    with pytest.raises(signed.SignatureError, match="does not match"):
        signed.verify({**document, "n": 2}, KIND)
    with pytest.raises(signed.SignatureError):
        signed.verify(document, "proof-verdict")  # another type's domain
    other = signed.key_spec(signed.generate_key())
    with pytest.raises(signed.SignatureError, match="not by the expected key") as caught:
        signed.verify(document, KIND, other)
    assert caught.value.code == "key"
    assert isinstance(caught.value, exceptions.SignatureError)


def test_the_signature_is_fidu1s_own_construction() -> None:
    """The signing input is fidu1's, the key id AgentGov's: a statement verifies under
    :func:`fiduciary.fidu1.verify` with the issuer's key, as a charter or a record does."""
    key = Ed25519Signer(bytes(range(32)))
    document = signed.sign({"v": "FIDU1", "type": KIND, "n": 1}, KIND, key)
    body = {k: v for k, v in document.items() if k != "sig"}
    header = {"alg": "ed25519", "key_id": key.key_id}
    message = signed.signing_input(document, KIND)
    assert message == fidu1.signing_input(KIND, body, header)
    assert (
        message
        == b"FIDU1/outcome-statement/v1\n"
        + hashlib.sha512(canonical_bytes({**body, "sig": header})).digest()
    )
    assert len(message) == 27 + 64 <= fidu1.MAX_SIGNING_INPUT
    fidu1.verify(KIND, body, fidu1.Signature.from_json(document["sig"]), key.public_key())


def test_a_swapped_issuer_key_is_caught() -> None:
    document = signed.sign({"n": 1}, KIND, signed.generate_key())
    impostor = signed.key_spec(signed.generate_key())
    with pytest.raises(signed.SignatureError, match="key id"):
        signed.verify({**document, "issuer": {"key": impostor}}, KIND)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"sig": {"alg": "hmac-sha256", "key_id": "0" * 16, "signature": "0" * 128}}, "algorithm"),
        ({"issuer": {"key": "ed25519:zz"}}, "a key is written"),
        ({"issuer": None}, "no issuer"),
    ],
)
def test_a_malformed_signature_or_issuer_is_refused(
    change: dict[str, object], message: str
) -> None:
    document = signed.sign({"n": 1}, KIND, signed.generate_key())
    with pytest.raises((signed.SignatureError, signed.FormatError), match=message):
        signed.verify({**document, **change}, KIND)


def test_the_key_id_follows_the_agentgov_rule() -> None:
    key = signed.generate_key()
    raw = bytes.fromhex(signed.key_spec(key).removeprefix("ed25519:"))
    assert signed.key_id(key) == hashlib.sha256(b"ARC1/ed25519/v1\n" + raw).hexdigest()[:16]


def test_a_key_file_is_the_one_fiduciary_keygen_writes(tmp_path: Path) -> None:
    path = tmp_path / "buyer.key"
    key = signed.new_key(path)
    assert path.stat().st_mode & 0o777 == 0o600
    assert len(path.read_text(encoding="ascii").strip()) == 64
    assert signed.key_spec(signed.read_key(path)) == signed.key_spec(key)
    with pytest.raises(FileExistsError):
        signed.new_key(path)


def test_a_prototype_pem_key_signs_under_the_same_key_id(tmp_path: Path) -> None:
    """The standalone meter and proof wrote PKCS #8 PEM files; a key made there still signs."""
    seed = bytes(range(1, 33))
    pem = Ed25519PrivateKey.from_private_bytes(seed).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    path = tmp_path / "key.pem"
    path.write_bytes(pem)
    assert signed.key_spec(signed.read_key(path)) == Ed25519Signer(seed).public_key().spec()


@pytest.mark.parametrize(
    "text",
    ["", "00" * 31 + "\n", "00" * 33 + "\n", "zz" * 32 + "\n", "-----BEGIN NOTHING-----\n"],
)
def test_a_key_file_that_is_neither_form_is_refused(tmp_path: Path, text: str) -> None:
    path = tmp_path / "key"
    path.write_text(text, encoding="ascii")
    with pytest.raises(signed.FormatError, match="neither an Ed25519 seed in hex"):
        signed.read_key(path)


def test_a_pem_key_that_is_not_ed25519_is_refused(tmp_path: Path) -> None:
    from cryptography.hazmat.primitives.asymmetric import ec

    path = tmp_path / "p256.pem"
    path.write_bytes(
        ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    with pytest.raises(signed.FormatError, match="not an Ed25519 key"):
        signed.read_key(path)


def test_an_instant_needs_a_time_zone() -> None:
    from datetime import UTC, datetime

    assert signed.instant(datetime(2026, 11, 25, 12, tzinfo=UTC)) == "2026-11-25T12:00:00.000000Z"
    with pytest.raises(ValueError, match="time zone"):
        signed.instant(datetime(2026, 11, 25, 12))
