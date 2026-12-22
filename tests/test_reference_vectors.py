"""Reference vectors from outside this library.

* RFC 8032 §7.1 (Ed25519) TEST 1-3, through ``Identity`` and ``pubkey_from_did``.
* RFC 8785 Appendix B (number serialization), through the canonicalizer that
  produces every signed and hashed byte of a receipt.
* ``tests/vectors/vrp_merkle_root.json``: ``behavioral_merkle_root`` computed by an
  independent implementation of the documented algorithm (see the file's
  ``source``).
* ``tests/vectors/ed25519_rejected_keys.json``: every encoding of a small-order
  edwards25519 point and every non-canonical encoding (y >= p), derived
  independently (see the file's ``source``).
"""

from __future__ import annotations

import json
import struct
from pathlib import Path

import base58
import jcs
import pytest
from cryptography.exceptions import InvalidSignature

from sm_arp import Identity, canonical_bytes, pubkey_from_did
from sm_arp.bounded_json import MAX_SAFE_INTEGER
from sm_arp.vrp import behavioral_merkle_root

VECTORS = Path(__file__).parent / "vectors"

# RFC 8032 §7.1: (secret key, public key, message, signature), hex.
RFC8032 = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e3970"
        "1cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613"
        "d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760"
        "984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]

# RFC 8785 Appendix B: IEEE 754 double (hex) -> its JSON serialization.
RFC8785_NUMBERS = [
    ("0000000000000000", "0"),
    ("8000000000000000", "0"),
    ("0000000000000001", "5e-324"),
    ("8000000000000001", "-5e-324"),
    ("7fefffffffffffff", "1.7976931348623157e+308"),
    ("ffefffffffffffff", "-1.7976931348623157e+308"),
    ("4340000000000000", "9007199254740992"),
    ("c340000000000000", "-9007199254740992"),
    ("4430000000000000", "295147905179352830000"),
    ("44b52d02c7e14af5", "9.999999999999997e+22"),
    ("44b52d02c7e14af6", "1e+23"),
    ("44b52d02c7e14af7", "1.0000000000000001e+23"),
    ("444b1ae4d6e2ef4e", "999999999999999700000"),
    ("444b1ae4d6e2ef4f", "999999999999999900000"),
    ("444b1ae4d6e2ef50", "1e+21"),
    ("3eb0c6f7a0b5ed8c", "9.999999999999997e-7"),
    ("3eb0c6f7a0b5ed8d", "0.000001"),
    ("41b3de4355555553", "333333333.3333332"),
    ("41b3de4355555554", "333333333.33333325"),
    ("41b3de4355555555", "333333333.3333333"),
    ("41b3de4355555556", "333333333.3333334"),
    ("41b3de4355555557", "333333333.33333343"),
    ("becbf647612f3696", "-0.0000033333333333333333"),
    ("43143ff3c1cb0959", "1424953923781206.2"),
]


@pytest.mark.parametrize(("sk", "pk", "msg", "sig"), RFC8032)
def test_rfc8032_vectors(sk: str, pk: str, msg: str, sig: str) -> None:
    ident = Identity.from_seed(bytes.fromhex(sk))
    assert ident.sign(bytes.fromhex(msg)).hex() == sig
    key = pubkey_from_did(ident.did)
    assert key.public_bytes_raw().hex() == pk
    key.verify(bytes.fromhex(sig), bytes.fromhex(msg))
    tampered = bytearray(bytes.fromhex(sig))
    tampered[0] ^= 1
    with pytest.raises(InvalidSignature):
        key.verify(bytes(tampered), bytes.fromhex(msg))


def test_rfc8032_s_plus_l_is_rejected() -> None:
    """A signature whose S is not reduced (S + L) is the same signature to a lax
    verifier; RFC 8032 §5.1.7 requires rejecting it."""
    sk, _, msg, sig = RFC8032[0]
    order = 2**252 + 27742317777372353535851937790883648493
    raw = bytes.fromhex(sig)
    s = int.from_bytes(raw[32:], "little") + order
    key = pubkey_from_did(Identity.from_seed(bytes.fromhex(sk)).did)
    with pytest.raises(InvalidSignature):
        key.verify(raw[:32] + s.to_bytes(32, "little"), bytes.fromhex(msg))


@pytest.mark.parametrize(("hex64", "expected"), RFC8785_NUMBERS)
def test_rfc8785_appendix_b_numbers(hex64: str, expected: str) -> None:
    value = struct.unpack(">d", bytes.fromhex(hex64))[0]
    expected_body = b'{"n":' + expected.encode() + b"}"
    if value.is_integer() and abs(value) > MAX_SAFE_INTEGER:
        # A receipt keeps to the I-JSON range (spec §6.1), so canonical_bytes
        # refuses these; the JCS writer underneath still matches RFC 8785.
        with pytest.raises(ValueError, match="unsafe_integer"):
            canonical_bytes({"n": value}, include_signature=False)
        assert jcs.canonicalize({"n": value}) == expected_body
        return
    assert canonical_bytes({"n": value}, include_signature=False) == expected_body


def test_rfc8785_key_order_is_by_utf16_code_units() -> None:
    """RFC 8785 §3.2.3 example: keys sort by their UTF-16 code units, so U+1F600
    (surrogates D83D DE00) sorts before U+FB33."""
    obj = {
        "€": "Euro Sign",
        "\r": "Carriage Return",
        "דּ": "Hebrew Letter Dalet With Dagesh",
        "1": "One",
        "\U0001f600": "Emoji: Grinning Face",
        "\u0080": "Control",
        "ö": "Latin Small Letter O With Diaeresis",
    }
    expected = (
        '{"\\r":"Carriage Return","1":"One","\u0080":"Control",'
        '"ö":"Latin Small Letter O With Diaeresis","€":"Euro Sign",'
        '"\U0001f600":"Emoji: Grinning Face","דּ":"Hebrew Letter Dalet With Dagesh"}'
    )
    assert canonical_bytes(obj, include_signature=False) == expected.encode("utf-8")


def _merkle_cases() -> list[dict[str, object]]:
    return list(json.loads((VECTORS / "vrp_merkle_root.json").read_text("utf-8"))["cases"])


@pytest.mark.parametrize("case", _merkle_cases(), ids=lambda c: f"n={c['n']}")
def test_behavioral_merkle_root_reference(case: dict[str, object]) -> None:
    receipts = case["receipts"]
    assert isinstance(receipts, list)
    assert behavioral_merkle_root(receipts) == case["root"]
    assert behavioral_merkle_root(list(reversed(receipts))) == case["root"]


def _rejected_keys() -> dict[str, list[str]]:
    return dict(json.loads((VECTORS / "ed25519_rejected_keys.json").read_text("utf-8")))


@pytest.mark.parametrize(
    "key_hex", _rejected_keys()["small_order"] + _rejected_keys()["non_canonical"]
)
def test_rejected_ed25519_keys_name_nobody(key_hex: str) -> None:
    did = "did:key:z" + base58.b58encode(b"\xed\x01" + bytes.fromhex(key_hex)).decode()
    with pytest.raises(ValueError, match=r"small-order|not canonically encoded"):
        pubkey_from_did(did)


def test_rejected_key_list_has_the_expected_size() -> None:
    keys = _rejected_keys()
    assert len(keys["small_order"]) == 14
    assert len(keys["non_canonical"]) == 38
