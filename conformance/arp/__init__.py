"""ARP v0.1 conformance harness.

Public entry points:

    verify_receipt(receipt: dict, *, mode: str = "strict", prior_receipts=None,
                   originals=None, now=None, max_skew_seconds=None,
                   pq_policy="auto", pq_key_resolver=None, pq_binding_store=None,
                   pq_trust_inline_pub=False, pq_pin_new=False) -> VerificationResult

Loads JSON Schemas with $ref resolution, validates the receipt envelope,
verifies the Ed25519 signature against canonicalized bytes, and then, each only
when the caller supplies the context it needs: ``issued_at`` freshness against a
reference instant (``now``, spec §3.3), a reversal's issuer against the original
it reverses (``originals``, spec §4.2), and the hash chain (``prior_receipts``,
spec §6.4; ``compute_chain_link(prior_receipt)`` gives the link).

A receipt that carries post-quantum signatures (the optional profile in
``spec/arp/0.1/pq-signatures.md``) has them checked after the Ed25519 signature,
under ``pq_policy``. ``pq-required`` counts only a key the verifier trusts (its
``pq_key_resolver``, or a pin in ``pq_binding_store``), not the key a receipt
carries itself. The plain ``arp/0.1`` corpus carries no post-quantum signature,
so its run is the same under every policy. The profile's own vectors live in
``vectors/arp/0.1-pq-signatures/`` and are run by ``test_arp_v01_pq.py``.

The harness is intentionally framework-agnostic: nothing in this package
imports any runtime-specific modules. Any ARP implementation can
run these vectors against its own emit pipeline by importing
``verify_receipt`` from here.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any

import jcs
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

SCHEMA_DIR = Path(__file__).resolve().parent.parent.parent / "schema" / "arp" / "0.1"


# ── public types ───────────────────────────────────────────────────


@dataclass
class VerificationResult:
    """Outcome of verifying one receipt.

    The ``stage`` field names the stage at which verification reached a
    decision — useful for asserting against negative-vector expectations
    (e.g., expect ``schema`` failure for a malformed receipt rather than
    a ``signature`` failure).
    """

    ok: bool
    # one of: schema, signature, pq_signature, freshness, reversal, hash_chain, accepted
    stage: str
    detail: str
    # The post-quantum signature report (pq-signatures.md §6), separate from the
    # verdict: `ok=True` with `pq_status="not-checked"` means the receipt rests on
    # its Ed25519 signature only.
    pq_present: bool = False
    pq_status: str = "not-checked"  # verified | failed | not-checked
    pq_reason: str = "not-evaluated"
    # Where the key behind `pq_status` came from: resolver | pinned | inline, or
    # None when no key was used. "inline" means only the receipt's own `pub`
    # vouches for the key.
    pq_key_source: str | None = None

    @classmethod
    def accepted(cls) -> VerificationResult:
        return cls(ok=True, stage="accepted", detail="receipt verifies")


# ── schema loading + ref resolution ────────────────────────────────


def _load_registry() -> Registry:
    """Build a referencing.Registry that resolves the ARP schema $refs.

    Schemas reference each other by relative filename (action.schema.json,
    common.schema.json, etc.). The registry maps each filename onto its
    canonical $id so cross-file $refs resolve cleanly.
    """
    registry: Registry = Registry()
    for path in sorted(SCHEMA_DIR.glob("*.schema.json")):
        schema = json.loads(path.read_text())
        # The $id is the canonical IRI; we also alias the bare filename so
        # in-file $refs like {"$ref": "action.schema.json"} resolve.
        resource = Resource.from_contents(schema, default_specification=DRAFT202012)
        registry = registry.with_resource(uri=schema["$id"], resource=resource)
        registry = registry.with_resource(uri=path.name, resource=resource)
    return registry


_REGISTRY = _load_registry()
_RECEIPT_SCHEMA = json.loads((SCHEMA_DIR / "receipt.schema.json").read_text())
_VALIDATOR = Draft202012Validator(_RECEIPT_SCHEMA, registry=_REGISTRY)


# ── core verification ──────────────────────────────────────────────


VERIFIER_MODES = ("strict", "tolerant")
DEFAULT_MAX_SKEW_SECONDS = 300  # spec §3.3 default accept window


def _detach_witnesses(receipt: dict[str, Any]) -> dict[str, Any]:
    """The receipt without ``evidence.witness_signatures`` (spec §5, §6.1), dropping
    an ``evidence`` object the removal leaves empty. Witness co-signatures are
    detached evidence appended by third parties after issuance: they are outside
    the issuer's signature and outside the hash chain. Never mutates its input."""
    body = dict(receipt)
    evidence = body.get("evidence")
    if isinstance(evidence, dict) and "witness_signatures" in evidence:
        evidence = {k: v for k, v in evidence.items() if k != "witness_signatures"}
        if evidence:
            body["evidence"] = evidence
        else:
            del body["evidence"]
    return body


def _canonical_bytes_for_signing(receipt: dict[str, Any]) -> bytes:
    """JCS-canonical bytes of the receipt with the signature field removed and the
    witness evidence detached (spec §6.1)."""
    body = _detach_witnesses(receipt)
    body.pop("signature", None)
    return jcs.canonicalize(body)


def _pubkey_from_did(did_key: str) -> Ed25519PublicKey:
    """Decode a did:key string into an Ed25519PublicKey.

    Expects the multibase-z-base58btc form over multicodec 0xed01 || pubkey32.
    """
    import base58

    if not did_key.startswith("did:key:z"):
        raise ValueError(f"Unsupported DID method: {did_key!r}")
    body = did_key[len("did:key:z") :]
    decoded = base58.b58decode(body)
    if len(decoded) != 34 or decoded[:2] != b"\xed\x01":
        raise ValueError("Not a did:key Ed25519 record")
    pubkey32 = decoded[2:]
    return Ed25519PublicKey.from_public_bytes(pubkey32)


def verify_signature(receipt: dict[str, Any]) -> VerificationResult:
    """Verify the Ed25519 signature over canonical bytes (no schema check)."""
    sig_b64 = receipt.get("signature", "")
    issuer_did = receipt.get("issuer_did", "")
    if not sig_b64 or not issuer_did:
        return VerificationResult(False, "signature", "missing signature or issuer_did")
    try:
        pubkey = _pubkey_from_did(issuer_did)
    except Exception as e:
        return VerificationResult(False, "signature", f"invalid issuer_did: {e}")

    try:
        sig_bytes = base64.b64decode(sig_b64, validate=True)
    except Exception as e:
        return VerificationResult(False, "signature", f"signature base64 decode failed: {e}")

    if len(sig_bytes) != 64:
        return VerificationResult(False, "signature", f"signature length {len(sig_bytes)} ≠ 64")

    canonical = _canonical_bytes_for_signing(receipt)
    try:
        pubkey.verify(sig_bytes, canonical)
    except InvalidSignature:
        return VerificationResult(False, "signature", "Ed25519 verification failed")
    return VerificationResult.accepted()


# ── post-quantum signatures (optional profile, pq-signatures.md) ───

PQ_EXTENSION_KEY = "stellarminds.ai.hybrid_signatures"
PQ_POLICIES = ("classical", "auto", "pq-required")


def _pq_container(receipt: dict[str, Any]) -> tuple[bool, Any]:
    """``(present, value)`` of the hybrid container in ``receipt['extensions']``."""
    extensions = receipt.get("extensions") if isinstance(receipt, dict) else None
    if not isinstance(extensions, dict) or PQ_EXTENSION_KEY not in extensions:
        return False, None
    return True, extensions[PQ_EXTENSION_KEY]


def verify_pq_signatures(
    receipt: dict[str, Any],
    *,
    policy: str = "auto",
    key_resolver: Callable[[str, str], bytes | None] | None = None,
    binding_store: Any = None,
    trust_inline_pub: bool = False,
    pin_new: bool = False,
) -> VerificationResult:
    """Check the post-quantum container of a receipt whose Ed25519 signature has
    already verified (pq-signatures.md §5, §6.3).

    The container layout, the signing input and the policies are those of the
    hybrid profile, implemented by the ``sm-signing`` package (the ``pq`` extra).
    This function supplies what is ARP's own: where the container lives, how the
    receipt is canonicalized (§6.1, with every entry's ``sig`` removed), and that
    the identity a key is pinned to is the receipt's ``issuer_did``.

    ``key_resolver(alg, kid)`` is the verifier's source of trusted keys. It is
    asked for every entry and its answer wins over the entry's ``pub``.
    ``binding_store`` holds pinned keys per ``issuer_did``; it is read, and
    written only with ``pin_new``. Under ``pq-required`` a signature counts only
    under a key from the resolver or the pin, unless ``trust_inline_pub`` is set;
    for a pinned issuer ``auto`` is as strict.

    Without the ``pq`` extra a container is not examined: ``auto`` accepts and
    reports ``not-checked`` / ``backend-unavailable``; ``pq-required`` rejects. A
    binding store cannot be honoured then, so passing one rejects under both.
    """
    if policy not in PQ_POLICIES:
        raise ValueError(f"unknown pq_policy {policy!r}; expected one of {PQ_POLICIES}")
    for name, value in (("trust_inline_pub", trust_inline_pub), ("pin_new", pin_new)):
        if not isinstance(value, bool):
            raise TypeError(f"{name} must be a bool, got {type(value).__name__}")
    if pin_new and binding_store is None:
        raise ValueError("pin_new needs a binding store")
    present, container = _pq_container(receipt)

    def done(
        ok: bool, status: str, reason: str, detail: str, key_source: str | None = None
    ) -> VerificationResult:
        return VerificationResult(
            ok,
            "accepted" if ok else "pq_signature",
            detail,
            pq_present=present,
            pq_status=status,
            pq_reason=reason,
            pq_key_source=key_source,
        )

    required = policy == "pq-required"
    if policy == "classical":
        return done(True, "not-checked", "policy-classical", "container ignored by policy")
    if not present and binding_store is None:
        return done(not required, "not-checked", "no-container", "no post-quantum container")
    try:
        # KeySource marks a release that applies the trusted-key rule; an older
        # install is treated as absent instead of being asked to enforce it.
        from sm_signing import KeySource, verify_hybrid  # noqa: F401
    except ImportError:
        return done(
            not required and binding_store is None,
            "not-checked",
            "backend-unavailable" if present else "no-container",
            "post-quantum container not checked: the 'pq' extra is not installed",
        )
    if present and container is None:
        return done(False, "failed", "malformed-container", "container must be a JSON object")

    def canonical_without_sigs(stripped: dict[str, Any]) -> bytes:
        body = dict(receipt)
        body["extensions"] = {**receipt["extensions"], PQ_EXTENSION_KEY: stripped}
        return _canonical_bytes_for_signing(body)

    try:
        result = verify_hybrid(
            container if present else None,
            canonical_without_sigs,
            classical_ok=True,
            policy=policy,
            resolver=key_resolver,
            binding_store=binding_store,
            subject=receipt["issuer_did"] if binding_store is not None else None,
            trust_inline_pub=trust_inline_pub,
            pin_new=pin_new,
        )
    except RecursionError:
        return done(False, "failed", "malformed-container", "container nested too deeply")
    return done(
        bool(result.accepted),
        str(result.pq_status),
        str(result.reason),
        str(result.detail),
        None if result.key_source is None else str(result.key_source),
    )


def _with_pq(result: VerificationResult, pq: VerificationResult) -> VerificationResult:
    """``result`` carrying the post-quantum report of ``pq``."""
    return replace(
        result,
        pq_present=pq.pq_present,
        pq_status=pq.pq_status,
        pq_reason=pq.pq_reason,
        pq_key_source=pq.pq_key_source,
    )


def validate_schema(receipt: dict[str, Any]) -> VerificationResult:
    """Run the receipt against the JSON Schema. Returns failure on first error."""
    errors = list(_VALIDATOR.iter_errors(receipt))
    if errors:
        first = errors[0]
        detail = f"{first.message} at {list(first.absolute_path)}"
        return VerificationResult(False, "schema", detail)
    return VerificationResult.accepted()


def _check_window_args(now: datetime, max_skew_seconds: int) -> None:
    """A naive ``now`` or a negative/non-int window is a caller bug: raise rather
    than return a verdict that means nothing."""
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise ValueError("now must be a timezone-aware datetime")
    if (
        isinstance(max_skew_seconds, bool)
        or not isinstance(max_skew_seconds, int)
        or max_skew_seconds < 0
    ):
        raise ValueError(f"max_skew_seconds must be a non-negative int, got {max_skew_seconds!r}")


def verify_freshness(
    receipt: dict[str, Any],
    *,
    now: datetime,
    max_skew_seconds: int = DEFAULT_MAX_SKEW_SECONDS,
) -> VerificationResult:
    """Spec §3.3 / §6.3 step 6: ``issued_at`` within ``max_skew_seconds`` of the
    verifier's reference instant ``now`` (inclusive; rejects stale and
    forward-dated receipts). ``now`` is the current time for live acceptance, or
    an independently evidenced instant for after-the-fact checks."""
    _check_window_args(now, max_skew_seconds)
    raw = receipt.get("issued_at")
    try:
        issued = datetime.fromisoformat(raw) if isinstance(raw, str) and raw else None
    except ValueError:
        issued = None
    if issued is None or issued.utcoffset() is None:
        return VerificationResult(
            False, "freshness", "issued_at is not an RFC 3339 timestamp with a UTC offset"
        )
    skew = (issued - now).total_seconds()
    if abs(skew) > max_skew_seconds:
        direction = "forward-dated" if skew > 0 else "stale"
        return VerificationResult(
            False,
            "freshness",
            f"issued_at is {abs(skew):.0f}s from the reference instant "
            f"({direction}; window ±{max_skew_seconds}s)",
        )
    return VerificationResult.accepted()


def verify_reversal(
    receipt: dict[str, Any], originals: Mapping[str, dict[str, Any]]
) -> VerificationResult:
    """Spec §4.2: a reversal's issuer must be the original receipt's issuer.

    ``originals`` holds the receipts the verifier has, keyed by ``receipt_id``. A
    receipt that is not a reversal passes, and so does a reversal whose original
    is not held (the rule cannot be evaluated). A held original must sit under
    its own ``receipt_id`` and carry a valid signature before its ``issuer_did``
    is compared. A receipt that names itself as the one it reverses fails.
    """
    action = receipt.get("action")
    if not isinstance(action, dict) or "reversal_of_receipt_id" not in action:
        return VerificationResult.accepted()
    target = action["reversal_of_receipt_id"]
    if not isinstance(target, str) or not target:
        return VerificationResult(
            False, "reversal", "reversal_of_receipt_id is not a non-empty string"
        )
    if target == receipt.get("receipt_id"):
        return VerificationResult(
            False, "reversal", "receipt names itself as the receipt it reverses"
        )
    if target not in originals:
        return VerificationResult.accepted()
    original = originals[target]
    if not isinstance(original, dict):
        return VerificationResult(False, "reversal", f"original {target} is not a receipt object")
    if original.get("receipt_id") != target:
        return VerificationResult(
            False, "reversal", f"originals index key {target} does not match its receipt_id"
        )
    authentic = verify_signature(original)
    if not authentic.ok:
        return VerificationResult(
            False, "reversal", f"original {target} signature: {authentic.detail}"
        )
    if original.get("issuer_did") != receipt.get("issuer_did"):
        return VerificationResult(
            False, "reversal", f"reversal issuer is not the issuer of original {target}"
        )
    return VerificationResult.accepted()


def verify_receipt(
    receipt: dict[str, Any],
    *,
    mode: str = "strict",
    prior_receipts: dict[str, dict[str, Any]] | None = None,
    originals: Mapping[str, dict[str, Any]] | None = None,
    now: datetime | None = None,
    max_skew_seconds: int | None = None,
    pq_policy: str = "auto",
    pq_key_resolver: Callable[[str, str], bytes | None] | None = None,
    pq_binding_store: Any = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> VerificationResult:
    """Top-level verification pipeline.

    Order:
      1. Schema validation
      2. Signature verification (Ed25519)
      3. Post-quantum signatures (pq-signatures.md), under ``pq_policy``:
         ``"auto"`` (default) checks a container when it can and otherwise
         accepts on the Ed25519 signature; ``"pq-required"`` requires a
         post-quantum signature that verifies under a key the verifier trusts;
         ``"classical"`` ignores the container. A receipt without a container
         passes this step under ``"classical"``, and under ``"auto"`` unless its
         issuer is pinned. ``pq_key_resolver(alg, kid)`` is the verifier's source
         of trusted keys; ``pq_binding_store`` holds pinned keys per
         ``issuer_did`` and is written only with ``pq_pin_new``;
         ``pq_trust_inline_pub`` lets the receipt's own ``pub`` satisfy
         ``"pq-required"``. See :func:`verify_pq_signatures`.
      4. Freshness (only when ``now`` is supplied): ``issued_at`` within
         ``max_skew_seconds`` (default 300) of ``now``. Vectors that carry a
         ``verifier_now`` are run with it. Without ``now`` the receipt is being
         verified after the fact and no window applies (spec §3.3).
      5. Reversal issuer (only when ``originals`` is supplied, keyed by
         ``receipt_id``): see :func:`verify_reversal`.
      6. Hash chain verification (if previous_receipt_hash present AND
         a matching prior receipt is supplied via ``prior_receipts`` keyed
         by hash)

    ``prior_receipts`` is an optional mapping from previous_receipt_hash
    value to the prior canonicalized receipt. If the receipt declares a
    previous_receipt_hash but no matching prior is provided, this is
    treated as ``hash_chain`` failure in ``strict`` mode and as
    ``accepted`` in ``tolerant`` mode (the verifier acknowledges the
    chain claim cannot be evaluated without the prior).

    ``mode`` must be ``"strict"`` or ``"tolerant"``; anything else raises
    ``ValueError`` instead of silently behaving as tolerant. A naive ``now``, a
    negative or non-int ``max_skew_seconds``, ``max_skew_seconds`` without
    ``now``, or an unknown ``pq_policy`` also raise.
    """
    if mode not in VERIFIER_MODES:
        raise ValueError(f"unknown verifier mode {mode!r}; expected one of {VERIFIER_MODES}")
    if pq_policy not in PQ_POLICIES:
        raise ValueError(f"unknown pq_policy {pq_policy!r}; expected one of {PQ_POLICIES}")
    window = DEFAULT_MAX_SKEW_SECONDS if max_skew_seconds is None else max_skew_seconds
    if now is None:
        if max_skew_seconds is not None:
            raise ValueError("max_skew_seconds has no effect without now")
    else:
        _check_window_args(now, window)
    schema_res = validate_schema(receipt)
    if not schema_res.ok:
        return schema_res

    sig_res = verify_signature(receipt)
    if not sig_res.ok:
        return replace(sig_res, pq_present=_pq_container(receipt)[0])

    pq_res = verify_pq_signatures(
        receipt,
        policy=pq_policy,
        key_resolver=pq_key_resolver,
        binding_store=pq_binding_store,
        trust_inline_pub=pq_trust_inline_pub,
        pin_new=pq_pin_new,
    )
    if not pq_res.ok:
        return pq_res

    if now is not None:
        fresh_res = verify_freshness(receipt, now=now, max_skew_seconds=window)
        if not fresh_res.ok:
            return _with_pq(fresh_res, pq_res)

    if originals is not None:
        reversal_res = verify_reversal(receipt, originals)
        if not reversal_res.ok:
            return _with_pq(reversal_res, pq_res)

    prev_hash = receipt.get("previous_receipt_hash")
    if prev_hash:
        if prior_receipts is None or prev_hash not in prior_receipts:
            if mode == "strict":
                return _with_pq(
                    VerificationResult(
                        False,
                        "hash_chain",
                        f"previous_receipt_hash {prev_hash} not satisfied by any provided prior",
                    ),
                    pq_res,
                )
            return _with_pq(
                VerificationResult(
                    True,
                    "accepted",
                    "chain claim recorded; prior not provided (tolerant mode)",
                ),
                pq_res,
            )
        prior = prior_receipts[prev_hash]
        recomputed = compute_chain_link(prior)
        if recomputed != prev_hash:
            return _with_pq(
                VerificationResult(
                    False,
                    "hash_chain",
                    f"declared {prev_hash} does not match recomputed {recomputed}",
                ),
                pq_res,
            )

    return _with_pq(VerificationResult.accepted(), pq_res)


def compute_chain_link(prior_receipt: dict[str, Any]) -> str:
    """sha256: hash of the canonical receipt INCLUDING its signature and
    EXCLUDING the detached ``evidence.witness_signatures`` (spec §6.4).

    This is the value the next receipt's ``previous_receipt_hash`` MUST
    equal to form a valid chain. Because witnesses are detached, a co-signature
    appended to the prior after the successor was issued does not break the link.
    """
    canonical = jcs.canonicalize(_detach_witnesses(prior_receipt))
    digest = hashlib.sha256(canonical).hexdigest()
    return f"sha256:{digest}"


# ── module exports ─────────────────────────────────────────────────


__all__ = [
    "DEFAULT_MAX_SKEW_SECONDS",
    "PQ_EXTENSION_KEY",
    "PQ_POLICIES",
    "VERIFIER_MODES",
    "VerificationResult",
    "compute_chain_link",
    "validate_schema",
    "verify_freshness",
    "verify_pq_signatures",
    "verify_receipt",
    "verify_reversal",
    "verify_signature",
]
