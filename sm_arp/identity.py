"""Ed25519 sovereign identity + did:key — the signing primitive for ARP.

An ``Identity`` wraps a 32-byte Ed25519 seed. ``did`` is the W3C did:key
(base58btc over multicodec ``0xed01`` || pubkey). ``sign`` signs raw bytes.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

import base58
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

_PREFIX = b"\xed\x01"

#: The y-coordinates (bit 255, the sign of x, cleared) of the eight edwards25519
#: points of order 1, 2, 4 or 8, including the non-canonical encodings ``p`` and
#: ``p + 1``. With the sign bit set or clear these are the 14 encodings of a
#: small-order point. No private key exists for such a point, and one constant
#: signature verifies every message under it.
_SMALL_ORDER_Y = frozenset(
    bytes.fromhex(encoded)
    for encoded in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    )
)
_FIELD_PRIME = 2**255 - 19
#: The order of the edwards25519 base point (RFC 8032 §5.1).
_GROUP_ORDER = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, -1, _FIELD_PRIME) % _FIELD_PRIME
_SQRT_MINUS_ONE = pow(2, (_FIELD_PRIME - 1) // 4, _FIELD_PRIME)


def _point_problem(encoded: bytes) -> str | None:
    """Why the 32 bytes do not encode an edwards25519 point usable in a signature
    or a key, or ``None`` (RFC 8032 §5.1.3, spec §6.3): y below p, an x that
    exists for it (with x = 0 only for a clear sign bit), and not of small order."""
    if bytes(encoded[:31]) + bytes([encoded[31] & 0x7F]) in _SMALL_ORDER_Y:
        return "is a small-order point"
    y = int.from_bytes(encoded, "little") & ((1 << 255) - 1)
    if y >= _FIELD_PRIME:
        return "is not canonically encoded (y >= p)"
    p = _FIELD_PRIME
    x2 = (y * y - 1) * pow(_D * y * y + 1, p - 2, p) % p
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p:
        x = x * _SQRT_MINUS_ONE % p
    if (x * x - x2) % p or (x == 0 and encoded[31] >> 7):
        return "is not a point of the curve"
    return None


def ed25519_key_problem(public_key: bytes) -> str | None:
    """Why ``public_key`` is refused as an Ed25519 verification key, or ``None``.

    Refused: anything but 32 bytes; an encoding of a small-order point (it
    identifies nobody, and a constant signature verifies every message under
    it); a y-coordinate that is not below the field prime (RFC 8032 §5.1.3 makes
    decoding fail; some libraries reduce it instead, so verifiers would disagree);
    a y-coordinate with no point on the curve (it names nobody either).
    """
    if len(public_key) != 32:
        return f"an Ed25519 public key is 32 bytes, got {len(public_key)}"
    problem = _point_problem(public_key)
    if problem == "is a small-order point":
        return "Ed25519 public key is a small-order point; it identifies nobody"
    if problem is not None:
        return f"Ed25519 public key {problem}"
    return None


def ed25519_signature_problem(signature: bytes) -> str | None:
    """Why a 64-byte Ed25519 signature is refused before the equation is checked,
    or ``None`` (spec §6.3 step 5): its R must be a point of the curve and not of
    small order, and its S must be below the group order L. Libraries differ on
    each of these, so without them one receipt verifies in one implementation and
    not in another; an R of order 1 also reveals the signer's key."""
    if len(signature) != 64:
        return f"an Ed25519 signature is 64 bytes, got {len(signature)}"
    if int.from_bytes(signature[32:], "little") >= _GROUP_ORDER:
        return "Ed25519 signature S is not below the group order"
    problem = _point_problem(signature[:32])
    if problem is not None:
        return f"Ed25519 signature R {problem}"
    return None


def verify_ed25519(key: Ed25519PublicKey, signature: bytes, data: bytes) -> None:
    """Verify ``signature`` over ``data`` under ``key`` by the one rule of spec
    §6.3: the key and R are points of the curve and not of small order, S < L,
    and [S]B = R + [k]A (cofactorless, as RFC 8032 §5.1.7 computes it). Raises
    ``cryptography.exceptions.InvalidSignature`` otherwise."""
    if (
        ed25519_key_problem(key.public_bytes_raw()) is not None
        or ed25519_signature_problem(signature) is not None
    ):
        raise InvalidSignature
    key.verify(signature, data)


def gen_key() -> bytes:
    """A fresh 32-byte Ed25519 private seed."""
    return Ed25519PrivateKey.generate().private_bytes_raw()


def did_from_sk(sk_bytes: bytes) -> str:
    pk = Ed25519PrivateKey.from_private_bytes(sk_bytes).public_key().public_bytes_raw()
    return "did:key:z" + base58.b58encode(_PREFIX + pk).decode()


#: Longest ``did:key`` text that is decoded at all. An Ed25519 ``did:key`` is 56
#: characters; anything longer is refused before base58 decoding, whose cost grows
#: with the square of the length. The value is a sender-controlled field of every
#: receipt, so the bound is what keeps one hostile receipt cheap to reject.
MAX_DID_KEY_CHARS = 64


def pubkey_from_did(did: str) -> Ed25519PublicKey:
    """Resolve a did:key to its Ed25519 public key (inverse of ``did_from_sk``).

    Only the one canonical spelling of an Ed25519 ``did:key`` is accepted: the
    string ``did_from_sk`` produces for the key. A value that is not a string, is
    longer than :data:`MAX_DID_KEY_CHARS` (checked before anything is decoded), or
    decodes to the key but is spelled differently (trailing whitespace, for one)
    raises ``ValueError``. One key therefore has one name. So does a key that
    :func:`ed25519_key_problem` refuses: a small-order point or a non-canonical
    encoding names nobody, and a signature under it proves nothing.
    """
    if not isinstance(did, str):
        raise ValueError(f"did:key must be a string, got {type(did).__name__}")
    if len(did) > MAX_DID_KEY_CHARS:
        raise ValueError(
            f"did:key is {len(did)} characters; the limit is {MAX_DID_KEY_CHARS} "
            "(an Ed25519 did:key has 56)"
        )
    if not did.startswith("did:key:z"):
        raise ValueError(f"not a did:key: {did!r}")
    raw = base58.b58decode(did[len("did:key:z") :])
    if not raw.startswith(_PREFIX):
        raise ValueError("did:key does not encode an Ed25519 key")
    pk = raw[len(_PREFIX) :]
    if len(pk) != 32:
        raise ValueError(f"decoded key has wrong length: {len(pk)}")
    if did != "did:key:z" + base58.b58encode(raw).decode("ascii"):
        raise ValueError("did:key is not in canonical form")
    problem = ed25519_key_problem(pk)
    if problem is not None:
        raise ValueError(problem)
    return Ed25519PublicKey.from_public_bytes(pk)


@dataclass
class Identity:
    """An Ed25519 signing identity backed by a 32-byte seed."""

    sk_bytes: bytes

    @classmethod
    def generate(cls) -> Identity:
        return cls(gen_key())

    @classmethod
    def from_seed(cls, sk_bytes: bytes) -> Identity:
        if len(sk_bytes) != 32:
            raise ValueError(f"Ed25519 seed must be 32 bytes, got {len(sk_bytes)}")
        return cls(sk_bytes)

    @property
    def did(self) -> str:
        return did_from_sk(self.sk_bytes)

    def sign(self, data: bytes) -> bytes:
        return Ed25519PrivateKey.from_private_bytes(self.sk_bytes).sign(data)


class Signer(Protocol):
    @property
    def did(self) -> str: ...

    def sign(self, data: bytes) -> bytes: ...
