"""Independent evaluator claims remain distinct from recipient acceptance."""

from __future__ import annotations

import base64
import copy
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from sm_arp_task.task_acceptance import digest
from sm_arp_task.task_evaluator import (
    POLICY_FORMAT,
    evaluator_policy_digest,
    issue_evaluation,
    verify_evaluations,
)

from sm_arp import Identity

VECTOR = Path(__file__).resolve().parents[4] / "vectors/task-acceptance/0.1/accepted.json"
EVALUATOR = Identity.from_seed(b"e" * 32)
OTHER = Identity.from_seed(b"x" * 32)
AS_OF = "2026-12-11T01:00:00Z"
CHECKED_AT = datetime(2026, 12, 11, 1, 1, tzinfo=UTC)


def fixture() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    vector = json.loads(VECTOR.read_text())
    bundle = vector["bundle"]
    context = vector["context"]
    policy = {
        "format": POLICY_FORMAT,
        "rules": {
            "check-1": {
                "evaluators": [EVALUATOR.did],
                "implementation_digest": digest(b"human-review implementation"),
                "input_digest": digest(b"review instructions"),
                "environment_digest": digest(b"review setting"),
            }
        },
    }
    options = {
        "expected_agreement": context["expected_agreement"],
        "expected_delivery": context["expected_delivery"],
        "artifacts": {key: base64.b64decode(value) for key, value in context["artifacts"].items()},
        "trusted_policy_digest": evaluator_policy_digest(policy, bundle["agreement"]),
        "checked_at": CHECKED_AT,
        "max_age_seconds": 120,
    }
    return bundle, policy, options


def statement(
    bundle: dict[str, Any],
    policy: dict[str, Any],
    *,
    result: str = "pass",
    evidence_digests: list[str] | None = None,
    observed_at: str = AS_OF,
) -> dict[str, Any]:
    if evidence_digests is None:
        evidence_digests = [
            bundle["deliveries"][0]["extensions"]["agencyreceipts.ai.task_acceptance"]["artifacts"][
                0
            ]["digest"]
        ]
    return issue_evaluation(
        EVALUATOR,
        bundle["agreement"],
        bundle["deliveries"][0],
        policy,
        criterion_id="check-1",
        result=result,
        evidence_digests=evidence_digests,
        observed_at=observed_at,
    )


def test_attested_pass_is_separate_from_recipient_acceptance() -> None:
    bundle, policy, opts = fixture()
    result = verify_evaluations(bundle, [statement(bundle, policy)], policy, **opts)
    assert result.ok and result.assurance == "attested_pass"
    assert result.criteria == {"check-1": "attested_pass"}
    assert result.exchange.accepted is True
    absent = verify_evaluations(bundle, [], policy, **opts)
    assert absent.ok and absent.assurance == "unknown" and absent.exchange.accepted is True


def test_fail_not_checked_and_missing_evidence_do_not_pass() -> None:
    bundle, policy, opts = fixture()
    failed = verify_evaluations(
        bundle, [statement(bundle, policy, result="fail", evidence_digests=[])], policy, **opts
    )
    assert failed.ok and failed.assurance == "attested_fail"
    skipped = verify_evaluations(
        bundle,
        [statement(bundle, policy, result="not_checked", evidence_digests=[])],
        policy,
        **opts,
    )
    assert skipped.ok and skipped.assurance == "unknown"
    missing = verify_evaluations(
        bundle,
        [statement(bundle, policy, evidence_digests=[digest(b"external report")])],
        policy,
        **opts,
    )
    assert missing.ok and missing.assurance == "unknown"
    assert missing.criteria["check-1"] == "evidence_unavailable"


@pytest.mark.parametrize(
    "field,value,reason",
    [
        ("agreement", digest(b"other"), "evaluation_binding"),
        ("delivery", digest(b"other"), "evaluation_binding"),
        ("description_digest", digest(b"other"), "evaluation_binding"),
        ("artifact_digests", [digest(b"other")], "evaluation_binding"),
        ("implementation_digest", digest(b"other"), "evaluation_binding"),
        ("evaluator_did", OTHER.did, "untrusted_evaluator"),
        ("result", "fail", "invalid_evaluation_signature"),
    ],
)
def test_substitution_is_rejected(field: str, value: Any, reason: str) -> None:
    bundle, policy, opts = fixture()
    altered = statement(bundle, policy)
    altered[field] = value
    assert verify_evaluations(bundle, [altered], policy, **opts).reason == reason


def test_policy_pin_and_evidence_bytes() -> None:
    bundle, policy, opts = fixture()
    attestation = statement(bundle, policy)
    changed_policy = copy.deepcopy(policy)
    changed_policy["rules"]["check-1"]["input_digest"] = digest(b"different")
    assert (
        verify_evaluations(bundle, [attestation], changed_policy, **opts).reason
        == "policy_not_pinned"
    )
    wrong_bytes = {**opts, "evidence": {attestation["evidence_digests"][0]: b"wrong"}}
    assert (
        verify_evaluations(bundle, [attestation], policy, **wrong_bytes).reason
        == "evidence_digest_mismatch"
    )
    with pytest.raises(ValueError, match="untrusted_evaluator"):
        issue_evaluation(
            OTHER,
            bundle["agreement"],
            bundle["deliveries"][0],
            policy,
            criterion_id="check-1",
            result="pass",
            evidence_digests=attestation["evidence_digests"],
        )


def test_stale_future_and_conflicting_claims() -> None:
    bundle, policy, opts = fixture()
    passed = statement(bundle, policy)
    stale = verify_evaluations(bundle, [passed], policy, **{**opts, "max_age_seconds": 30})
    assert stale.ok and stale.assurance == "unknown" and stale.criteria["check-1"] == "stale"
    future = statement(bundle, policy, observed_at="2026-12-11T02:00:00Z")
    assert verify_evaluations(bundle, [future], policy, **opts).reason == "future_evaluation"
    failed = statement(bundle, policy, result="fail", evidence_digests=[])
    assert (
        verify_evaluations(bundle, [passed, failed], policy, **opts).reason
        == "conflicting_evaluations"
    )
    repeated = verify_evaluations(bundle, [passed, passed], policy, **opts)
    assert repeated.ok and repeated.assurance == "attested_pass"
