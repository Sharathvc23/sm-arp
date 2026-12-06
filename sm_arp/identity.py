"""Ed25519 sovereign identity + did:key — the signing primitive for ARP.

An ``Identity`` wraps a 32-byte Ed25519 seed. ``did`` is the W3C did:key
(base58btc over multicodec ``0xed01`` || pubkey). ``sign`` signs raw bytes.
"""

from __future__ import annotations

from dataclasses import dataclass

import base58
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

_PREFIX = b"\xed\x01"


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
    raises ``ValueError``. One key therefore has one name.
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
