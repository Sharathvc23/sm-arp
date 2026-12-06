"""The sm-arp 0.4.0 verifier, frozen — the verification path that existed before
post-quantum signatures.

These are verbatim copies of the functions the 0.4.0 release shipped in
``sm_arp/receipts.py`` (``detach_witnesses``, ``canonical_bytes``,
``VerifyResult``, ``_check_structure``, ``verify_signature``,
``verify_hash_chain``, ``chain_link``) and of its ``pubkey_from_did``, with the
constants they read. Nothing here imports the current ``sm_arp`` code, so a
change to the library cannot change what this module accepts.

The post-quantum tests run hybrid receipts through :func:`verify_receipt_0_4_0`
to prove the compatibility claim of ``spec/arp/0.1/pq-signatures.md`` §2: a
hybrid receipt is a valid ``arp/0.1`` receipt for a verifier that predates the
extension. Do not "fix" or modernise this file; it is a recording.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from typing import Any, cast

import base58
import jcs
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ARP_VERSION = "arp/0.1"

KNOWN_CATEGORIES = {
    "purchase", "payment_sent", "payment_received", "message_sent",
    "message_received", "decision_made", "data_shared", "appointment_booked",
    "appointment_cancelled", "subscription_changed", "record_filed",
    "account_created", "account_closed", "attestation_issued",
    "attestation_received", "commitment_entered", "commitment_fulfilled",
    "commitment_breached", "vote_cast", "authority_granted",
    "authority_revoked", "other",
}  # fmt: skip
OUTCOMES = {"completed", "failed", "partial", "reversed", "pending"}

_REQUIRED_TOP = (
    "version",
    "receipt_id",
    "issuer_did",
    "principal_did",
    "issued_at",
    "action",
    "signature",
)
_OPTIONAL_TOP = (
    "authority_chain",
    "evidence",
    "previous_receipt_hash",
    "jurisdiction",
    "accessibility",
    "extensions",
)
KNOWN_TOP_LEVEL_MEMBERS = frozenset(_REQUIRED_TOP + _OPTIONAL_TOP)

_PREFIX = b"\xed\x01"


def pubkey_from_did(did: str) -> Ed25519PublicKey:
    """Resolve a did:key to its Ed25519 public key (inverse of ``did_from_sk``)."""
    if not did.startswith("did:key:z"):
        raise ValueError(f"not a did:key: {did!r}")
    raw = base58.b58decode(did[len("did:key:z") :])
    if not raw.startswith(_PREFIX):
        raise ValueError("did:key does not encode an Ed25519 key")
    pk = raw[len(_PREFIX) :]
    if len(pk) != 32:
        raise ValueError(f"decoded key has wrong length: {len(pk)}")
    return Ed25519PublicKey.from_public_bytes(pk)


def detach_witnesses(receipt: dict[str, Any]) -> dict[str, Any]:
    """A shallow-enough copy of ``receipt`` with ``evidence.witness_signatures``
    removed (§5, §6.1). An ``evidence`` object left empty by the removal is dropped
    too, so a receipt that carried *only* witnesses canonicalises to the same
    bytes as one that never had an ``evidence`` member.

    Witness co-signatures are *detached evidence*: third parties append them
    after the issuer signed, so they are outside the issuer's signature and
    outside the hash chain. This is the single rule every ARP byte-commitment
    shares — the issuer signature, the chain link, and the VRP corroboration
    payload — so a witness appended later never invalidates the issuer or moves
    the chain. The input is never mutated.
    """
    body = dict(receipt)
    evidence = body.get("evidence")
    if isinstance(evidence, dict) and "witness_signatures" in evidence:
        evidence = {k: v for k, v in evidence.items() if k != "witness_signatures"}
        if evidence:
            body["evidence"] = evidence
        else:
            del body["evidence"]
    return body


def canonical_bytes(receipt: dict[str, Any], *, include_signature: bool) -> bytes:
    """JCS-canonical bytes of a receipt, with or without the ``signature`` field.

    ``evidence.witness_signatures`` is always detached (see :func:`detach_witnesses`):
    ``include_signature=False`` yields the bytes the issuer signs (§6.1) and
    ``include_signature=True`` the bytes the hash chain links (§6.4).
    """
    body = detach_witnesses(receipt)
    if not include_signature:
        body.pop("signature", None)
    # jcs is untyped (no py.typed); canonicalize returns bytes at runtime.
    return cast(bytes, jcs.canonicalize(body))


@dataclass
class VerifyResult:
    ok: bool
    stage: str  # structure | signature | authority_chain | hash_chain | accepted
    detail: str

    @classmethod
    def accepted(cls) -> VerifyResult:
        return cls(True, "accepted", "receipt verifies")


def _check_structure(r: dict[str, Any], *, strict: bool) -> VerifyResult | None:
    if not isinstance(r, dict):
        return VerifyResult(False, "structure", "receipt is not an object")
    for field in _REQUIRED_TOP:
        if field not in r:
            return VerifyResult(False, "structure", f"missing required field {field!r}")
    if strict:
        unknown = sorted(k for k in r if k not in KNOWN_TOP_LEVEL_MEMBERS)
        if unknown:
            return VerifyResult(False, "structure", f"unknown top-level member(s) {unknown}")
    if r["version"] != ARP_VERSION:
        return VerifyResult(False, "structure", f"unexpected version {r['version']!r}")
    action = r["action"]
    if not isinstance(action, dict):
        return VerifyResult(False, "structure", "action is not an object")
    for field in ("category", "human_summary", "outcome"):
        if field not in action:
            return VerifyResult(False, "structure", f"action missing {field!r}")
    if len(action["human_summary"]) > 280:
        return VerifyResult(False, "structure", "human_summary exceeds 280 code points")
    if action["outcome"] not in OUTCOMES:
        return VerifyResult(False, "structure", f"bad outcome {action['outcome']!r}")
    if strict and action["category"] not in KNOWN_CATEGORIES:
        return VerifyResult(False, "structure", f"unknown category {action['category']!r}")
    return None


def verify_signature(r: dict[str, Any]) -> VerifyResult:
    """Resolve issuer_did and check the Ed25519 signature over canonical bytes."""
    try:
        pubkey = pubkey_from_did(r["issuer_did"])
    except Exception as e:
        return VerifyResult(False, "signature", f"unresolvable issuer_did: {e}")
    try:
        sig = base64.b64decode(r["signature"], validate=True)
    except Exception as e:
        return VerifyResult(False, "signature", f"signature not base64: {e}")
    try:
        pubkey.verify(sig, canonical_bytes(r, include_signature=False))
    except InvalidSignature:
        return VerifyResult(False, "signature", "Ed25519 signature does not verify")
    return VerifyResult.accepted()


def verify_hash_chain(r: dict[str, Any], prior: dict[str, Any] | None) -> VerifyResult:
    """Check the per-issuer hash chain link (§6.4)."""
    declared = r.get("previous_receipt_hash")
    if prior is None:
        if declared:
            return VerifyResult(
                False, "hash_chain", "genesis receipt declares a previous_receipt_hash"
            )
        return VerifyResult.accepted()
    if not declared:
        return VerifyResult(
            False, "hash_chain", "missing previous_receipt_hash on a non-genesis receipt"
        )
    if declared != chain_link(prior):
        return VerifyResult(False, "hash_chain", "previous_receipt_hash does not match predecessor")
    return VerifyResult.accepted()


def chain_link(receipt: dict[str, Any]) -> str:
    """``sha256:<hex>`` over the JCS bytes of a *signed* receipt (§6.4) — the
    issuer-signed body *including* its ``signature`` and *excluding* the detached
    ``evidence.witness_signatures``, so a witness appended after issuance does not
    change the link a successor receipt already committed to."""
    digest = hashlib.sha256(canonical_bytes(receipt, include_signature=True)).hexdigest()
    return f"sha256:{digest}"


def verify_receipt_0_4_0(
    r: dict[str, Any],
    *,
    mode: str = "strict",
    prior: dict[str, Any] | None = None,
    check_chain: bool = False,
) -> VerifyResult:
    """The default stages of 0.4.0's ``verify_receipt``: structure, then the
    Ed25519 signature, then (opt-in) the hash chain. Its authority-chain stage
    is left out; it is not exercised here."""
    structural = _check_structure(r, strict=mode == "strict")
    if structural is not None:
        return structural
    sig = verify_signature(r)
    if not sig.ok:
        return sig
    if check_chain:
        hc = verify_hash_chain(r, prior)
        if not hc.ok:
            return hc
    return VerifyResult.accepted()
