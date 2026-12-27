"""Experimental evaluator attestations for individual task criteria.

The caller pins an evaluator policy and supplies evidence bytes. A valid pass is
an authenticated evaluator claim, never proof that its verifier ran correctly.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, cast

import jcs
from cryptography.exceptions import InvalidSignature

from sm_arp.identity import Signer, pubkey_from_did
from sm_arp.receipts import b64decode_canonical, chain_link, now_iso

from .bounded_json import loads, snapshot
from .interop.agent_receipts import GrantResolver, KeyBindings
from .task_acceptance import ExchangeResult, payload, verify_exchange
from .task_support import reason_code, rfc3339, verify_ed25519

POLICY_FORMAT = "arp.task-evaluator-policy/0.1"
EVALUATION_FORMAT = "arp.task-evaluation/0.1"
_DOMAIN = b"ARP task evaluation 0.1\x00"
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_RESULTS = {"pass", "fail", "not_checked"}
_EVALUATION_KEYS = {
    "format",
    "policy_digest",
    "agreement",
    "delivery",
    "task_id",
    "criterion_id",
    "description_digest",
    "artifact_digests",
    "evaluator_did",
    "verifier",
    "verifier_version",
    "implementation_digest",
    "input_digest",
    "environment_digest",
    "result",
    "evidence_digests",
    "observed_at",
    "signature",
}


@dataclass(frozen=True)
class EvaluatorAssurance:
    ok: bool
    assurance: str
    reason: str
    criteria: dict[str, str]
    policy_digest: str | None
    exchange: ExchangeResult


def _parse(value: Any) -> Any:
    return (
        loads(value, allow_floats=True)
        if isinstance(value, str | bytes)
        else snapshot(value, allow_floats=True)
    )


def _canonical(value: Any) -> bytes:
    return cast(bytes, jcs.canonicalize(snapshot(value, allow_floats=True)))


def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _is_digest(value: Any) -> bool:
    return isinstance(value, str) and _DIGEST.fullmatch(value) is not None


def _valid_digests(value: Any, *, require: bool = False) -> bool:
    return (
        isinstance(value, list)
        and (bool(value) or not require)
        and all(_is_digest(item) for item in value)
        and value == sorted(set(value))
    )


def _policy(value: Any, criterion_ids: set[str]) -> dict[str, Any]:
    parsed = _parse(value)
    if (
        not isinstance(parsed, dict)
        or set(parsed) != {"format", "rules"}
        or parsed["format"] != POLICY_FORMAT
        or not isinstance(parsed["rules"], dict)
        or set(parsed["rules"]) != criterion_ids
        or len(parsed["rules"]) > 64
    ):
        raise ValueError("invalid_evaluator_policy")
    for rule in parsed["rules"].values():
        if (
            not isinstance(rule, dict)
            or set(rule)
            != {"evaluators", "implementation_digest", "input_digest", "environment_digest"}
            or not isinstance(rule["evaluators"], list)
            or not 1 <= len(rule["evaluators"]) <= 16
            or not all(isinstance(did, str) for did in rule["evaluators"])
            or rule["evaluators"] != sorted(set(rule["evaluators"]))
            or not all(
                _is_digest(rule[field])
                for field in ("implementation_digest", "input_digest", "environment_digest")
            )
        ):
            raise ValueError("invalid_evaluator_policy")
        for did in rule["evaluators"]:
            try:
                pubkey_from_did(did)
            except ValueError:
                raise ValueError("invalid_did") from None
    return cast(dict[str, Any], parsed)


def evaluator_policy_digest(policy: Any, agreement: dict[str, Any]) -> str:
    """Hash a caller-held policy after checking its criterion coverage and shape."""
    a = payload(agreement)
    if a["kind"] != "agreement":
        raise ValueError("wrong_agreement_kind")
    checked = _policy(policy, {criterion["id"] for criterion in a["criteria"]})
    return _digest(_canonical(checked))


def issue_evaluation(
    signer: Signer,
    agreement: dict[str, Any],
    delivery: dict[str, Any],
    policy: Any,
    *,
    criterion_id: str,
    result: str,
    evidence_digests: Sequence[str] = (),
    observed_at: str | None = None,
) -> dict[str, Any]:
    """Sign one result bound to the agreement, delivery, artifacts and policy."""
    a, d = payload(agreement), payload(delivery)
    if a["kind"] != "agreement" or d["kind"] != "delivery":
        raise ValueError("wrong_record_kind")
    agreement_hash, delivery_hash = chain_link(agreement), chain_link(delivery)
    if d["agreement"] != agreement_hash or d["task_id"] != a["task_id"]:
        raise ValueError("delivery_binding")
    criteria = {item["id"]: item for item in a["criteria"]}
    checked_policy = _policy(policy, set(criteria))
    if criterion_id not in criteria:
        raise ValueError("unknown_criterion")
    rule = checked_policy["rules"][criterion_id]
    if signer.did not in rule["evaluators"]:
        raise ValueError("untrusted_evaluator")
    if result not in _RESULTS:
        raise ValueError("invalid_result")
    evidence = sorted(evidence_digests)
    if not _valid_digests(evidence, require=result == "pass") or (
        result == "not_checked" and evidence
    ):
        raise ValueError("invalid_evidence_digests")
    instant = observed_at or now_iso()
    if rfc3339(instant) < rfc3339(delivery["issued_at"]):
        raise ValueError("evaluation_before_delivery")
    criterion = criteria[criterion_id]
    body = {
        "format": EVALUATION_FORMAT,
        "policy_digest": _digest(_canonical(checked_policy)),
        "agreement": agreement_hash,
        "delivery": delivery_hash,
        "task_id": a["task_id"],
        "criterion_id": criterion_id,
        "description_digest": criterion["description_digest"],
        "artifact_digests": sorted({item["digest"] for item in d["artifacts"]}),
        "evaluator_did": signer.did,
        "verifier": criterion["verifier"],
        "verifier_version": criterion["verifier_version"],
        "implementation_digest": rule["implementation_digest"],
        "input_digest": rule["input_digest"],
        "environment_digest": rule["environment_digest"],
        "result": result,
        "evidence_digests": evidence,
        "observed_at": instant,
    }
    return {**body, "signature": base64.b64encode(signer.sign(_DOMAIN + _canonical(body))).decode()}


def _verified_signature(value: dict[str, Any]) -> bool:
    try:
        encoded = value["signature"]
        if not isinstance(encoded, str):
            return False
        # One accepted spelling per signature, as for a receipt's own signature.
        signature = b64decode_canonical(encoded)
        if len(signature) != 64:
            return False
        body = {key: item for key, item in value.items() if key != "signature"}
        verify_ed25519(
            pubkey_from_did(value["evaluator_did"]), signature, _DOMAIN + _canonical(body)
        )
    except (InvalidSignature, ValueError, TypeError, KeyError, binascii.Error):
        return False
    return True


def verify_evaluations(
    bundle: Any,
    evaluations: Any,
    policy: Any,
    *,
    trusted_policy_digest: str,
    expected_agreement: str,
    expected_delivery: str,
    artifacts: Mapping[str, bytes],
    evidence: Mapping[str, bytes] | None = None,
    checked_at: datetime | None = None,
    max_age_seconds: int | None = None,
    grants: Mapping[str, dict[str, Any]] | None = None,
    revocations: Sequence[dict[str, Any]] = (),
    foreign_keys: KeyBindings | None = None,
    foreign_grant_resolver: GrantResolver | None = None,
) -> EvaluatorAssurance:
    """Verify evaluator claims separately from the recipient's acceptance decision."""
    try:
        parsed = _parse(bundle)
    except (ValueError, TypeError, KeyError, RecursionError):
        failed = verify_exchange(bundle, pq_policy="classical")
        return EvaluatorAssurance(False, "invalid", failed.reason, {}, None, failed)
    base = verify_exchange(
        parsed,
        expected_agreement=expected_agreement,
        expected_delivery=expected_delivery,
        artifacts=artifacts,
        grants=grants,
        revocations=revocations,
        foreign_keys=foreign_keys,
        foreign_grant_resolver=foreign_grant_resolver,
        require_foreign_authority=bool(isinstance(parsed, dict) and parsed.get("foreign_receipts")),
        pq_policy="classical",
    )
    if not base.ok or base.state == "untrusted":
        return EvaluatorAssurance(False, "unknown", base.reason, {}, None, base)
    try:
        if not isinstance(parsed, dict):
            raise ValueError("invalid_bundle")
        a = payload(parsed["agreement"])
        selected = next(
            item for item in parsed["deliveries"] if chain_link(item) == expected_delivery
        )
        d = payload(selected)
        criteria = {item["id"]: item for item in a["criteria"]}
        checked_policy = _policy(policy, set(criteria))
        policy_hash = _digest(_canonical(checked_policy))
        if policy_hash != trusted_policy_digest:
            raise ValueError("policy_not_pinned")
        if checked_at is not None and (
            not isinstance(checked_at, datetime) or checked_at.utcoffset() is None
        ):
            raise ValueError("invalid_check_time")
        if max_age_seconds is not None and (
            not isinstance(max_age_seconds, int)
            or isinstance(max_age_seconds, bool)
            or max_age_seconds < 0
            or checked_at is None
        ):
            raise ValueError("invalid_age_window")
        supplied = _parse(evaluations)
        if not isinstance(supplied, list) or len(supplied) > 64:
            raise ValueError("invalid_evaluations")
        seen: dict[str, bytes] = {}
        states: dict[str, str] = dict.fromkeys(criteria, "missing")
        available = {**artifacts, **(evidence or {})}
        for statement in supplied:
            if not isinstance(statement, dict) or set(statement) != _EVALUATION_KEYS:
                raise ValueError("invalid_evaluation")
            criterion_id = statement["criterion_id"]
            if not isinstance(criterion_id, str) or criterion_id not in criteria:
                raise ValueError("unknown_criterion")
            criterion = criteria[criterion_id]
            rule = checked_policy["rules"][criterion_id]
            expected = {
                "format": EVALUATION_FORMAT,
                "policy_digest": policy_hash,
                "agreement": expected_agreement,
                "delivery": expected_delivery,
                "task_id": a["task_id"],
                "description_digest": criterion["description_digest"],
                "artifact_digests": sorted({item["digest"] for item in d["artifacts"]}),
                "verifier": criterion["verifier"],
                "verifier_version": criterion["verifier_version"],
                "implementation_digest": rule["implementation_digest"],
                "input_digest": rule["input_digest"],
                "environment_digest": rule["environment_digest"],
            }
            if any(statement[key] != value for key, value in expected.items()):
                raise ValueError("evaluation_binding")
            did = statement["evaluator_did"]
            if not isinstance(did, str) or did not in rule["evaluators"]:
                raise ValueError("untrusted_evaluator")
            result = statement["result"]
            digests = statement["evidence_digests"]
            if (
                result not in _RESULTS
                or not _valid_digests(digests, require=result == "pass")
                or (result == "not_checked" and digests)
            ):
                raise ValueError("invalid_evaluation_result")
            observed = rfc3339(statement["observed_at"])
            if observed < rfc3339(selected["issued_at"]):
                raise ValueError("evaluation_before_delivery")
            if checked_at is not None and observed > checked_at + timedelta(seconds=300):
                raise ValueError("future_evaluation")
            if not _verified_signature(statement):
                raise ValueError("invalid_evaluation_signature")
            encoded = _canonical(statement)
            if criterion_id in seen:
                if seen[criterion_id] != encoded:
                    raise ValueError("conflicting_evaluations")
                continue
            seen[criterion_id] = encoded
            if (
                max_age_seconds is not None
                and checked_at is not None
                and (checked_at - observed > timedelta(seconds=max_age_seconds))
            ):
                states[criterion_id] = "stale"
            elif any(key in available and _digest(available[key]) != key for key in digests):
                raise ValueError("evidence_digest_mismatch")
            elif result == "pass" and any(key not in available for key in digests):
                # Only a pass depends on its evidence. A signed fail stands without it.
                states[criterion_id] = "evidence_unavailable"
            else:
                states[criterion_id] = "attested_" + result
        required = [states[key] for key, value in criteria.items() if value["required"]]
        if required and all(state == "attested_pass" for state in required):
            assurance, reason = "attested_pass", "verified_evaluator_claims"
        elif "attested_fail" in required:
            assurance, reason = "attested_fail", "evaluator_reported_fail"
        else:
            assurance, reason = "unknown", "evaluator_evidence_incomplete"
        return EvaluatorAssurance(True, assurance, reason, states, policy_hash, base)
    except (ValueError, TypeError, KeyError, StopIteration, OverflowError, RecursionError) as exc:
        reason = reason_code(exc, "malformed_evaluation")
        return EvaluatorAssurance(False, "invalid", reason, {}, None, base)
