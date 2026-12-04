"""Support for the post-quantum signature tests.

The hybrid tests need the ``pq`` extra (``pip install -e '.[pq]'``): a working
ML-DSA backend. Where it is missing they are skipped, which is the same
convention as the ``conformance`` extra. A skip must never be how CI goes green,
so CI sets ``SM_ARP_REQUIRE_PQ=1``, and then a missing or unusable extra is an
error instead of a skip (:func:`require_pq`).

Nothing in this module imports the extra at import time, so the test modules
that use it can be collected in an environment without it.
"""

from __future__ import annotations

import base64
import copy
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import pytest

from sm_arp import PQ_EXTENSION_KEY, Identity, canonical_bytes

if TYPE_CHECKING:
    from sm_signing import BindingStore, Signer

REQUIRE_PQ_ENV = "SM_ARP_REQUIRE_PQ"

REPO_ROOT = Path(__file__).resolve().parents[2]
PLAIN_VECTORS_DIR = REPO_ROOT / "vectors" / "arp" / "0.1"
PQ_VECTORS_DIR = REPO_ROOT / "vectors" / "arp" / "0.1-pq-signatures"
PQ_VECTOR_PATHS = sorted(PQ_VECTORS_DIR.glob("*.json"))

NON_CLASSICAL_POLICIES = ("auto", "pq-required")


def pq_usable() -> Exception | None:
    """``None`` when ML-DSA signing works here, else the reason it does not."""
    try:
        from sm_signing import SigAlg, load_signer

        load_signer(SigAlg.ML_DSA_65, bytes(32)).sign(b"probe")
    except Exception as exc:
        return exc
    return None


def require_pq() -> None:
    """Skip the calling test without the ``pq`` extra; fail it when
    ``SM_ARP_REQUIRE_PQ=1`` says the extra must be there."""
    problem = pq_usable()
    if problem is None:
        return
    if os.environ.get(REQUIRE_PQ_ENV) == "1":
        raise RuntimeError(
            f"{REQUIRE_PQ_ENV}=1 but ML-DSA is not usable here; install the 'pq' extra"
        ) from problem
    pytest.skip("needs the 'pq' extra (pip install -e '.[pq]')")


def load_vector(path: Path) -> dict[str, Any]:
    return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))


def pq_signer(alg: str = "ml-dsa-65", seed: bytes | None = None) -> Signer:
    """A fresh ML-DSA signer, or the one derived from ``seed``."""
    from sm_signing import SigAlg, generate_secret, load_signer

    suite = SigAlg(alg)
    return load_signer(suite, seed if seed is not None else generate_secret(suite))


def kid_of(signer: Signer) -> str:
    from sm_signing import key_id

    return str(key_id(signer.public_key_bytes()))


def pub_of(signer: Signer) -> str:
    """The ``pub`` member for ``signer``: multibase(multicodec || raw public key)."""
    from sm_signing import multikey_encode

    return str(multikey_encode(signer.alg, signer.public_key_bytes()))


def container(receipt: dict[str, Any]) -> dict[str, Any]:
    return cast(dict[str, Any], receipt["extensions"][PQ_EXTENSION_KEY])


def entry(receipt: dict[str, Any], index: int = 0) -> dict[str, Any]:
    return cast(dict[str, Any], container(receipt)["signatures"][index])


def resign(receipt: dict[str, Any], issuer: Identity) -> dict[str, Any]:
    """(Re)compute the Ed25519 signature the way every issuer does, in place."""
    receipt.pop("signature", None)
    sig = issuer.sign(canonical_bytes(receipt, include_signature=False))
    receipt["signature"] = base64.b64encode(sig).decode("ascii")
    return receipt


def forge(
    receipt: dict[str, Any], issuer: Identity, mutate: Callable[[dict[str, Any]], None]
) -> dict[str, Any]:
    """Model an attacker who holds (or can break) the Ed25519 key only: change a
    copy of ``receipt`` with ``mutate`` and re-sign it classically, so that the
    post-quantum check is all that stands between the forgery and acceptance."""
    forged = copy.deepcopy(receipt)
    mutate(forged)
    return resign(forged, issuer)


def flip_pq_signature(receipt: dict[str, Any]) -> None:
    """Flip one byte of the first entry's ML-DSA signature, keeping valid base64."""
    target = entry(receipt)
    sig = bytearray(base64.b64decode(target["sig"]))
    sig[0] ^= 0xFF
    target["sig"] = base64.b64encode(bytes(sig)).decode("ascii")


def resolver_for(*signers: Signer) -> Callable[[str, str], bytes | None]:
    """A key resolver that knows the public keys of ``signers`` by ``kid``."""
    keys = {kid_of(s): s.public_key_bytes() for s in signers}

    def resolve(alg: str, kid: str) -> bytes | None:
        return keys.get(kid)

    return resolve


def vector_configurations(vector: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """``(name, configuration)`` for a profile vector: its base configuration,
    then each of its ``pq_variants`` (``conformance.md`` §2.1). A configuration
    holds ``expected_pq`` and whichever of ``pq_public_keys``, ``pq_pinned_keys``
    and ``pq_trust_inline_pub`` it sets."""
    base: dict[str, Any] = {"expected_pq": vector["expected_pq"]}
    if "pq_public_keys" in vector:
        base["pq_public_keys"] = vector["pq_public_keys"]
    return [("base", base), *vector.get("pq_variants", {}).items()]


def vector_cases() -> list[Any]:
    """One pytest case per (vector, configuration)."""
    return [
        pytest.param(path, name, id=f"{path.stem}/{name}")
        for path in PQ_VECTOR_PATHS
        for name, _ in vector_configurations(load_vector(path))
    ]


def vector_resolver(config: dict[str, Any]) -> Callable[[str, str], bytes | None] | None:
    """The key resolver a vector configuration prescribes (``pq_public_keys``),
    or ``None``."""
    published = config.get("pq_public_keys")
    if not published:
        return None
    from sm_signing import multikey_decode

    keys = {kid: multikey_decode(encoded)[1] for kid, encoded in published.items()}

    def resolve(alg: str, kid: str) -> bytes | None:
        return keys.get(kid)

    return resolve


def vector_store(config: dict[str, Any]) -> BindingStore | None:
    """The binding store a vector configuration prescribes: one that holds exactly
    its ``pq_pinned_keys``, or ``None``."""
    pinned = config.get("pq_pinned_keys")
    if not pinned:
        return None
    from sm_signing import InMemoryBindingStore, SigAlg

    store = InMemoryBindingStore()
    for subject, key in pinned.items():
        store.pin(subject, SigAlg(key["alg"]), key["kid"], pub=key.get("pub"))
    return cast("BindingStore", store)


def pin(store: BindingStore, issuer: Identity, signer: Signer) -> None:
    """Record ``signer``'s key as the pin for ``issuer``, as an administrator
    (or an earlier enrolment) would have."""
    store.pin(issuer.did, signer.alg, kid_of(signer), pub=pub_of(signer))
