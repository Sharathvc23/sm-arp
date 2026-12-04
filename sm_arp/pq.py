"""Optional post-quantum signatures on receipts — ``spec/arp/0.1/pq-signatures.md``.

A receipt keeps its Ed25519 ``signature`` and MAY carry one or more ML-DSA
(FIPS 204) signatures next to it, in a container stored under one key of the
receipt's ``extensions`` object::

    "extensions": {
      "stellarminds.ai.hybrid_signatures": {
        "v": 1,
        "signatures": [
          {"alg": "ml-dsa-65", "kid": "sha256:<64 hex>", "sig": "<base64>", "pub": "<multibase>"}
        ]
      }
    }

``extensions`` is inside the signed body (spec §12.1), so the Ed25519 signature
covers the whole container. The receipt stays a valid ``arp/0.1`` receipt for a
verifier that has never heard of the container.

This module is the only place ``sm_arp`` touches the hybrid profile. The profile
itself (container layout, signing input, policies, key binding) is implemented by
the ``sm-signing`` package, installed by the ``pq`` extra
(``pip install 'sm-arp[pq]'``). It is imported lazily, inside the functions that
need it: importing ``sm_arp``, and issuing or verifying a receipt that has no
container, never imports it. Without it a container cannot be checked, which is
reported as ``not-checked`` / ``backend-unavailable``, never as verified.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from sm_signing import BindingStore, Signer

#: The ``extensions`` key that holds the hybrid container.
PQ_EXTENSION_KEY = "stellarminds.ai.hybrid_signatures"

#: Identifier of the hybrid profile the container follows. The post-quantum
#: signing input is this identifier, one zero byte, then the receipt's canonical
#: bytes (see :func:`sm_arp.pq_signing_input`).
PQ_PROFILE = "sm-signing/hybrid/v1"

#: Verification policies. ``auto`` is the default.
PQ_POLICIES = ("classical", "auto", "pq-required")

#: ``VerifyResult.pq_status`` values. ``not-checked`` is never ``verified``.
PQ_VERIFIED = "verified"
PQ_FAILED = "failed"
PQ_NOT_CHECKED = "not-checked"
PQ_STATUSES = (PQ_VERIFIED, PQ_FAILED, PQ_NOT_CHECKED)

#: ``VerifyResult.pq_reason`` when the post-quantum check did not run at all:
#: verification stopped before it, or the function does not evaluate it.
PQ_NOT_EVALUATED = "not-evaluated"

#: Looks up a raw ML-DSA public key by ``(alg, kid)``, for a container entry that
#: has no ``pub``. Returns ``None`` when it has no key for that ``kid``. The key
#: it returns is checked against ``kid``.
PQKeyResolver = Callable[[str, str], bytes | None]

_INSTALL_HINT = "install the 'pq' extra: pip install 'sm-arp[pq]'"


class PQUnavailableError(RuntimeError):
    """A post-quantum operation was requested but the ``pq`` extra is not installed."""


@dataclass(frozen=True)
class PQCheck:
    """What the container establishes for a receipt whose Ed25519 signature verified."""

    #: The decision under the policy (the Ed25519 signature is already known good).
    accepted: bool
    #: The receipt carries the container.
    present: bool
    #: ``verified`` / ``failed`` / ``not-checked``.
    status: str
    #: Why ``status`` is what it is.
    reason: str
    #: One sentence for a human.
    detail: str


def check_policy(policy: str) -> str:
    """Return ``policy`` if it names a policy; raise ``ValueError`` otherwise.

    A policy is the verifier's choice, never the receipt's, and an unknown name is
    a programming error: it must not silently select a weaker policy.
    """
    if not isinstance(policy, str) or policy not in PQ_POLICIES:
        raise ValueError(f"unknown pq_policy {policy!r}; expected one of {PQ_POLICIES}")
    return policy


def pq_available() -> bool:
    """Whether the hybrid profile implementation (the ``pq`` extra) can be imported.

    ``True`` does not promise that ML-DSA itself is usable: that also needs a
    ``cryptography`` build with ML-DSA support, which the extra requires. A
    container whose signature cannot be computed for that reason is reported as
    ``not-checked`` / ``backend-unavailable``.
    """
    try:
        from sm_signing import verify_hybrid  # noqa: F401
    except ImportError:
        return False
    return True


def find_container(receipt: object) -> tuple[bool, Any]:
    """``(present, value)`` for the hybrid container of ``receipt``.

    ``present`` is true when ``extensions`` is an object that has the
    :data:`PQ_EXTENSION_KEY` member, whatever its value. Never raises.
    """
    if not isinstance(receipt, dict):
        return False, None
    extensions = receipt.get("extensions")
    if not isinstance(extensions, dict) or PQ_EXTENSION_KEY not in extensions:
        return False, None
    return True, extensions[PQ_EXTENSION_KEY]


def sign_container(
    signers: Signer | Sequence[Signer],
    canonical_for: Callable[[dict[str, Any]], bytes],
    *,
    include_pub: bool,
) -> dict[str, Any]:
    """Build the signed container for a receipt.

    ``canonical_for(container)`` returns the receipt's canonical bytes with
    ``container`` embedded and without the Ed25519 ``signature``. It is called
    once, with the container whose entries have no ``sig`` yet.
    """
    try:
        from sm_signing import complete_container, prepare_container
    except ImportError as exc:
        raise PQUnavailableError(
            f"issuing a hybrid receipt needs the hybrid profile implementation; {_INSTALL_HINT}"
        ) from exc
    prepared: dict[str, Any] = prepare_container(signers, include_pub=include_pub)
    completed: dict[str, Any] = complete_container(prepared, signers, canonical_for(prepared))
    return completed


def signing_input(container: Any, canonical_for: Callable[[dict[str, Any]], bytes]) -> bytes:
    """The exact bytes an ML-DSA key signs for a receipt that carries ``container``."""
    try:
        from sm_signing import hybrid_signing_input, strip_signatures
    except ImportError as exc:
        raise PQUnavailableError(
            f"computing the post-quantum signing input needs the hybrid profile "
            f"implementation; {_INSTALL_HINT}"
        ) from exc
    message: bytes = hybrid_signing_input(canonical_for(strip_signatures(container)))
    return message


def check(
    present: bool,
    container: Any,
    canonical_for: Callable[[dict[str, Any]], bytes],
    *,
    policy: str,
    resolver: PQKeyResolver | None,
    binding_store: BindingStore | None,
    subject: str,
) -> PQCheck:
    """Decide what the container adds, under ``policy``, for a receipt whose
    Ed25519 signature has already verified.

    Never raises for a bad receipt. With the ``pq`` extra missing, a container is
    not examined at all: ``auto`` accepts on the Ed25519 signature and says so
    (``not-checked`` / ``backend-unavailable``); ``pq-required`` rejects.
    """
    if policy == "classical":
        return PQCheck(
            True,
            present,
            PQ_NOT_CHECKED,
            "policy-classical",
            "policy 'classical' ignores the post-quantum container",
        )
    required = policy == "pq-required"
    if not present:
        return PQCheck(
            not required,
            False,
            PQ_NOT_CHECKED,
            "no-container",
            "the receipt carries no post-quantum container",
        )
    try:
        from sm_signing import verify_hybrid
    except ImportError:
        return PQCheck(
            not required,
            True,
            PQ_NOT_CHECKED,
            "backend-unavailable",
            f"the post-quantum container was not checked; {_INSTALL_HINT}",
        )
    if container is None:
        return PQCheck(
            False, True, PQ_FAILED, "malformed-container", "container must be a JSON object"
        )
    try:
        result = verify_hybrid(
            container,
            canonical_for,
            classical_ok=True,
            policy=policy,
            resolver=resolver,
            binding_store=binding_store,
            subject=subject if binding_store is not None else None,
        )
    except RecursionError:
        return PQCheck(
            False,
            True,
            PQ_FAILED,
            "malformed-container",
            "container is nested too deeply to process",
        )
    return PQCheck(
        bool(result.accepted),
        True,
        str(result.pq_status),
        str(result.reason),
        str(result.detail),
    )
