"""Local policy over a verified receipt (``spec/arp/0.2/policy.md``).

A receipt that ``arp/0.2`` accepts is not always one a relying party should act
on. This module is the harness's own implementation of the opt-in checks the two
SDKs offer, written against the harness's primitives and the document, and like
the rest of ``conformance/arp`` it imports no implementation. The vectors are in
``vectors/arp/0.2-policy/``.

:func:`verify_with_policy` takes the ``policy`` member of a vector and what the
verifier holds. A refusal by policy is at stage ``policy`` and its ``detail``
opens with one of :data:`REASONS`; every other stage is the harness's own.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from . import (
    DEFAULT_MAX_SKEW_SECONDS,
    HIGH_STAKES_CATEGORIES,
    SUPPORTED_VERSIONS,
    VerificationResult,
    _authority,
    _instant,
    compute_chain_link,
    validate_schema,
    verify_freshness,
    verify_reversal,
    verify_signature,
)

REASONS = (
    "missing_context",
    "unexpected_category",
    "grant_after_action",
    "revocation_evidence_missing",
    "revocation_evidence_stale",
    "revocation_evidence_future",
)
#: The members a vector's ``policy`` may have. Anything else is a mistake in the
#: vector, never something to skip.
MEMBERS = frozenset(
    {
        "preset",
        "accept_versions",
        "expected_categories",
        "require_grant_precedes_action",
        "require_revocation_evidence",
        "revocations_complete_as_of",
        "max_revocation_age_seconds",
        "check_chain",
        "expect_genesis",
    }
)
_PQ = {
    "policy": "classical",
    "key_resolver": None,
    "binding_store": None,
    "trust_inline_pub": False,
    "pin_new": False,
}


def _refuse(reason: str, detail: str) -> VerificationResult:
    assert reason in REASONS
    return VerificationResult(False, "policy", f"{reason}: {detail}")


def _chain(message: str) -> VerificationResult:
    return VerificationResult(False, "hash_chain", message)


def verify_with_policy(
    receipt: dict[str, Any],
    policy: Mapping[str, Any],
    *,
    now: datetime | None = None,
    grants: Mapping[str, dict[str, Any]] | None = None,
    revocations: Sequence[Any] | None = None,
    prior: dict[str, Any] | None = None,
    originals: Mapping[str, dict[str, Any]] | None = None,
) -> VerificationResult:
    """The verdict on ``receipt`` under ``policy``. ``None`` for anything held means
    the caller did not supply it, which is not the same as holding nothing."""
    unknown = set(policy) - MEMBERS
    if unknown or policy.get("preset", "relying-party") != "relying-party":
        raise ValueError(f"unknown policy member or preset: {sorted(unknown)}")
    preset = "preset" in policy
    complete_text = policy.get("revocations_complete_as_of")
    complete = _instant(complete_text)
    if complete_text is not None and complete is None:
        raise ValueError("revocations_complete_as_of is not an RFC 3339 instant")
    versions = ("arp/0.2",) if preset else policy.get("accept_versions", SUPPORTED_VERSIONS)
    categories = policy.get("expected_categories")

    if preset:
        # §3: nothing is skipped for want of context.
        genesis = policy.get("expect_genesis") is True
        needed = {
            "now": now,
            "expected_categories": categories,
            "grants": grants,
            "revocations": revocations,
            "revocations_complete_as_of": complete,
            "prior or expect_genesis": True if genesis else prior,
        }
        absent = [name for name, value in needed.items() if value is None]
        if absent:
            return _refuse("missing_context", ", ".join(absent))

    schema = validate_schema(receipt)
    if not schema.ok:
        return schema
    if receipt["version"] not in versions:
        return VerificationResult(False, "schema", "a version this verifier does not accept")
    signature = verify_signature(receipt)
    if not signature.ok:
        return signature
    action = receipt["action"]
    if categories is not None and action["category"] not in categories:
        return _refuse("unexpected_category", action["category"])
    if now is not None:
        fresh = verify_freshness(receipt, now=now)
        if not fresh.ok:
            return fresh
    if originals is not None:
        reversal = verify_reversal(receipt, originals, pq_policy="classical")
        if not reversal.ok:
            return reversal
    authority = _authority(receipt, grants, revocations, **_PQ)
    if not authority.ok:
        return authority

    grant_id = action.get("granted_by_receipt_id")
    issued = _instant(receipt["issued_at"])
    assert issued is not None  # the schema stage established it
    if grant_id is not None and grants is not None and receipt["version"] == "arp/0.2":
        grant = grants[grant_id]
        if policy.get("require_grant_precedes_action"):
            granted = _instant(grant["issued_at"])
            if granted is None or granted > issued:
                return _refuse("grant_after_action", f"{grant['issued_at']}")
        payload = grant["action"]["machine_payload"]
        if preset and ("dat_grant_id" in payload or "dat_digest" in payload):
            # The harness evaluates no DAT, so it cannot say its limits were kept.
            return _refuse("missing_context", "the grant references a DAT")

    relies = action["category"] in HIGH_STAKES_CATEGORIES or grant_id is not None
    if relies and (preset or policy.get("require_revocation_evidence")):
        if revocations is None or complete is None:
            return _refuse("revocation_evidence_missing", "no revocation set, or no as-of instant")
        ahead = (complete - now).total_seconds() if now is not None else 0
        if ahead > DEFAULT_MAX_SKEW_SECONDS:
            return _refuse("revocation_evidence_future", str(complete_text))
        gap = (issued - complete).total_seconds()
        if gap > policy.get("max_revocation_age_seconds", 0):
            return _refuse("revocation_evidence_stale", str(complete_text))

    if preset or policy.get("check_chain"):
        chain = _check_chain(receipt, prior)
        if chain is not None:
            return chain
    if preset:
        target = action.get("reversal_of_receipt_id")
        if target is not None and target not in (originals or {}):
            return _refuse("missing_context", f"original {target}")
        if prior is not None:
            return _check_prior(receipt, prior)
    return VerificationResult.accepted()


def _check_chain(
    receipt: dict[str, Any], prior: dict[str, Any] | None
) -> VerificationResult | None:
    declared = receipt.get("previous_receipt_hash")
    if prior is None:
        return _chain("a genesis receipt names a predecessor") if declared else None
    if declared is None:
        return _chain("a later receipt names no predecessor")
    try:
        link = compute_chain_link(prior)
    except (ValueError, TypeError, RecursionError, OverflowError):
        return _chain("the predecessor cannot be canonicalized")
    return None if declared == link else _chain("the link is not the predecessor's")


def _check_prior(receipt: dict[str, Any], prior: dict[str, Any]) -> VerificationResult:
    """Spec 0.1 §6.4: a chain is per issuer, so the predecessor is this issuer's
    own receipt, and signed."""
    if not validate_schema(prior).ok:
        return _chain("the predecessor is not a valid receipt")
    if prior["issuer_did"] != receipt["issuer_did"]:
        return _chain("the predecessor is another issuer's")
    if not verify_signature(prior).ok:
        return _chain("the predecessor's signature does not verify")
    return VerificationResult.accepted()
