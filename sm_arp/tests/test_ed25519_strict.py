"""One Ed25519 rule for every verifier (spec §6.3, issue #58).

The key and R decode to points of edwards25519 and are not of small order, S is
below L, and the equation is the cofactorless one. Libraries differ on each of
these, so without them a receipt verifies in one implementation and not another.
"""

from __future__ import annotations

import hashlib
import os

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from conformance.arp import _ed25519_point_problem as harness_point_problem
from sm_arp.identity import (
    _GROUP_ORDER,
    _point_problem,
    ed25519_key_problem,
    ed25519_signature_problem,
    verify_ed25519,
)

SEED = b"\x07" * 32
KEY = Ed25519PrivateKey.from_private_bytes(SEED)
PUB = KEY.public_key()
MESSAGE = b"a receipt's canonical bytes"


def _scalar(seed: bytes) -> int:
    h = bytearray(hashlib.sha512(seed).digest()[:32])
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    return int.from_bytes(h, "little")


def _zero_nonce(message: bytes) -> bytes:
    r_point = bytes([1]) + bytes(31)
    k = int.from_bytes(
        hashlib.sha512(r_point + PUB.public_bytes_raw() + message).digest(), "little"
    )
    return r_point + ((k % _GROUP_ORDER) * _scalar(SEED) % _GROUP_ORDER).to_bytes(32, "little")


def test_an_ordinary_signature_verifies() -> None:
    for i in range(200):
        message = MESSAGE + bytes([i])
        verify_ed25519(PUB, KEY.sign(message), message)


def test_a_zero_nonce_signature_is_refused_though_the_library_accepts_it() -> None:
    signature = _zero_nonce(MESSAGE)
    PUB.verify(signature, MESSAGE)  # the equation holds: OpenSSL alone accepts
    assert ed25519_signature_problem(signature) == "Ed25519 signature R is a small-order point"
    with pytest.raises(InvalidSignature):
        verify_ed25519(PUB, signature, MESSAGE)


def test_an_s_that_is_not_reduced_is_refused() -> None:
    signature = KEY.sign(MESSAGE)
    s = int.from_bytes(signature[32:], "little")
    for bad in (s + _GROUP_ORDER, _GROUP_ORDER, _GROUP_ORDER + 1, 2**256 - 1):
        forged = signature[:32] + bad.to_bytes(32, "little")
        assert ed25519_signature_problem(forged) is not None
        with pytest.raises(InvalidSignature):
            verify_ed25519(PUB, forged, MESSAGE)


def test_an_r_that_is_not_a_point_is_refused() -> None:
    signature = KEY.sign(MESSAGE)
    off_curve = (2).to_bytes(32, "little")
    assert ed25519_signature_problem(off_curve + signature[32:]) == (
        "Ed25519 signature R is not a point of the curve"
    )


def test_a_key_that_is_not_a_point_names_nobody() -> None:
    assert ed25519_key_problem((2).to_bytes(32, "little")) == (
        "Ed25519 public key is not a point of the curve"
    )
    # x = 0 has one encoding, with a clear sign bit: y = 1 is small order, so take
    # y = -1 (order 2) with the sign bit set, which is not an encoding at all.
    assert _point_problem(bytes([1]) + bytes(30) + bytes([0x80])) is not None


def test_the_library_and_the_harness_decode_alike() -> None:
    for _ in range(3000):
        encoded = os.urandom(32)
        assert (_point_problem(encoded) is None) == (harness_point_problem(encoded) is None)
    for _ in range(300):
        public = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        assert _point_problem(public) is None
        assert harness_point_problem(public) is None
