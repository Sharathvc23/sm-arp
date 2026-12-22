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

import jcs
import pytest

from sm_arp import (
    PQ_EXTENSION_KEY,
    PQ_ISSUER_AWARE_MARKER,
    Identity,
    PQKeyResolver,
    pq_available,
)
from sm_arp.receipts import detach_witnesses

if TYPE_CHECKING:
    from sm_signing import BindingStore, Signer

REQUIRE_PQ_ENV = "SM_ARP_REQUIRE_PQ"

REPO_ROOT = Path(__file__).resolve().parents[2]
PLAIN_VECTORS_DIR = REPO_ROOT / "vectors" / "arp" / "0.1"
PQ_VECTORS_DIR = REPO_ROOT / "vectors" / "arp" / "0.1-pq-signatures"
PQ_VECTOR_PATHS = sorted(PQ_VECTORS_DIR.glob("*.json"))

NON_CLASSICAL_POLICIES = ("auto", "pq-required")


def _raw_signing_bytes(receipt: dict[str, Any]) -> bytes:
    """The §6.1 bytes, from the JCS writer itself: unlike ``canonical_bytes`` it
    does not refuse a body outside the limits of §6.1, so that a test can put one
    on the wire validly signed."""
    body = detach_witnesses(receipt)
    body.pop("signature", None)
    # An integer beyond 2^53 - 1 is written as its nearest double, as every JCS
    # writer that keeps to RFC 8785 without refusing it does.
    return cast(bytes, jcs.canonicalize(_as_doubles(body)))


def _as_doubles(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _as_doubles(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_as_doubles(v) for v in value]
    if isinstance(value, int) and not isinstance(value, bool) and abs(value) > 2**53 - 1:
        return float(value)
    return value


def pq_usable() -> Exception | None:
    """``None`` when hybrid receipts can be issued and checked here, else the
    reason they cannot. It asks the library first (:func:`sm_arp.pq_available`),
    so an installed profile implementation that the library treats as absent (one
    older than the ``pq`` extra requires) skips these tests instead of failing
    them, and then that ML-DSA itself works."""
    if not pq_available():
        return RuntimeError("sm_arp.pq_available() is False: the 'pq' extra is missing or too old")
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
    sig = issuer.sign(_raw_signing_bytes(receipt))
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


def did_of(issuer: Identity | str) -> str:
    return issuer if isinstance(issuer, str) else issuer.did


def keys_resolver(keys: dict[str, dict[str, bytes]], *, exact: bool = False) -> PQKeyResolver:
    """The reference key resolver over ``{issuer_did: {kid: raw public key}}``
    (``conformance.md`` §2.1).

    A key is trusted for the issuer it is listed under and for nobody else:

    * an issuer that is not listed: no key (``None``);
    * a listed issuer and one of its ``kid`` values: that key;
    * a listed issuer and any other ``kid``: the verifier knows this issuer's
      keys and the entry names none of them, so it answers with the issuer's
      (first) key. The entry then fails with ``kid-mismatch``, under ``auto`` as
      well as ``pq-required``.

    ``exact=True`` gives the other legitimate resolver: a bare lookup that
    answers ``None`` in the third case, leaving such an entry to the receipt's
    own ``pub``.

    The reference form never answers ``None`` for an issuer it lists, so it is
    marked issuer-aware (``__sm_pq_issuer_aware__``) and may be combined with
    ``pq_trust_inline_pub``. The bare lookup is not marked: with
    ``pq_trust_inline_pub=True`` verification refuses it (``ValueError``).
    """

    def resolve(issuer_did: str, alg: str, kid: str) -> bytes | None:
        held = keys.get(issuer_did)
        if not held:
            return None
        if kid in held or exact:
            return held.get(kid)
        return next(iter(held.values()))

    if not exact:
        setattr(resolve, PQ_ISSUER_AWARE_MARKER, True)
    return resolve


def resolver_for(*trusted: tuple[Identity | str, Signer], exact: bool = False) -> PQKeyResolver:
    """A key resolver that trusts each ``(issuer, signer)`` pair: the signer's
    public key **for that issuer only**. See :func:`keys_resolver`."""
    keys: dict[str, dict[str, bytes]] = {}
    for issuer, signer in trusted:
        keys.setdefault(did_of(issuer), {})[kid_of(signer)] = bytes(signer.public_key_bytes())
    return keys_resolver(keys, exact=exact)


def vector_configurations(vector: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """``(name, configuration)`` for a profile vector: its base configuration,
    then each of its ``pq_variants`` (``conformance.md`` §2.1). A configuration
    holds ``expected_pq`` and whichever of ``pq_trusted_keys``, ``pq_pinned_keys``
    and ``pq_trust_inline_pub`` it sets."""
    base: dict[str, Any] = {"expected_pq": vector["expected_pq"]}
    if "pq_trusted_keys" in vector:
        base["pq_trusted_keys"] = vector["pq_trusted_keys"]
    return [("base", base), *vector.get("pq_variants", {}).items()]


def vector_cases() -> list[Any]:
    """One pytest case per (vector, configuration)."""
    return [
        pytest.param(path, name, id=f"{path.stem}/{name}")
        for path in PQ_VECTOR_PATHS
        for name, _ in vector_configurations(load_vector(path))
    ]


def vector_resolver(config: dict[str, Any]) -> PQKeyResolver | None:
    """The key resolver a vector configuration prescribes (``pq_trusted_keys``:
    ``{issuer_did: {kid: multibase}}``), or ``None``."""
    trusted = config.get("pq_trusted_keys")
    if not trusted:
        return None
    from sm_signing import multikey_decode

    return keys_resolver(
        {
            issuer_did: {kid: bytes(multikey_decode(encoded)[1]) for kid, encoded in held.items()}
            for issuer_did, held in trusted.items()
        }
    )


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
