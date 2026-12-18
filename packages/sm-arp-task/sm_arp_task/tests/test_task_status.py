"""Adversarial tests for the experimental registered-task status proof."""

from __future__ import annotations

import base64
import copy
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from sm_arp_task.task_acceptance import digest, issue_dispute
from sm_arp_task.task_status import (
    TaskStatusLog,
    audit_and_witness,
    inclusion_proof,
    merkle_root,
    verify_inclusion,
    verify_task_status,
)

from sm_arp import Identity, chain_link

VECTOR = Path(__file__).resolve().parents[4] / "vectors/task-acceptance/0.1/accepted.json"
LOG = Identity.from_seed(b"l" * 32)
MONITOR = Identity.from_seed(b"m" * 32)
OTHER = Identity.from_seed(b"x" * 32)
PROVIDER = Identity.from_seed(b"p" * 32)
AS_OF = "2026-12-11T01:00:00Z"
CHECKED_AT = datetime(2026, 12, 11, 1, 1, tzinfo=UTC)


def fixture() -> tuple[dict[str, Any], dict[str, Any]]:
    vector = json.loads(VECTOR.read_text())
    context = vector["context"]
    options = {
        "expected_agreement": context["expected_agreement"],
        "expected_delivery": context["expected_delivery"],
        "artifacts": {key: base64.b64decode(value) for key, value in context["artifacts"].items()},
        "trusted_log_did": LOG.did,
        "trusted_monitors": [MONITOR.did],
        "checked_at": CHECKED_AT,
        "max_checkpoint_age_seconds": 120,
    }
    return vector["bundle"], options


def proof_for(log: TaskStatusLog, agreement: str) -> dict[str, Any]:
    proof = log.prove(agreement, observed_at=AS_OF)
    proof["monitors"].append(
        audit_and_witness(
            log.events(), proof["checkpoint"], trusted_log_did=LOG.did, monitor=MONITOR
        )
    )
    return proof


def test_monitored_accepted_and_operator_only() -> None:
    bundle, opts = fixture()
    log = TaskStatusLog(LOG)
    assert log.register_bundle(bundle) == 0
    assert log.register_bundle(bundle) == 0
    proof = proof_for(log, opts["expected_agreement"])
    result = verify_task_status(bundle, proof, **opts)
    assert result.proof_valid and result.accepted_as_of is True
    assert result.state == "accepted" and result.coverage == "monitored_task_bundles"
    assert result.observed_as_of == AS_OF and result.monitors == 1

    proof["monitors"] = []
    result = verify_task_status(bundle, proof, **opts)
    assert result.proof_valid and result.accepted_as_of is None
    assert result.state == "unknown" and result.coverage == "operator_only"


def test_wrong_key_stale_and_future_checkpoints() -> None:
    bundle, opts = fixture()
    log = TaskStatusLog(LOG)
    log.register_bundle(bundle)
    proof = proof_for(log, opts["expected_agreement"])
    assert not verify_task_status(
        bundle, proof, **{**opts, "trusted_log_did": OTHER.did}
    ).proof_valid
    assert (
        verify_task_status(bundle, proof, **{**opts, "max_checkpoint_age_seconds": 30}).reason
        == "stale_checkpoint"
    )
    future = log.prove(opts["expected_agreement"], observed_at="2026-12-11T02:00:00Z")
    assert verify_task_status(bundle, future, **opts).reason == "future_checkpoint"


def test_map_and_bundle_tampering_rejected() -> None:
    bundle, opts = fixture()
    log = TaskStatusLog(LOG)
    log.register_bundle(bundle)
    proof = proof_for(log, opts["expected_agreement"])
    altered = copy.deepcopy(proof)
    altered["map_index"] = 1
    assert verify_task_status(bundle, altered, **opts).reason == "invalid_inclusion_proof"
    altered = copy.deepcopy(proof)
    altered["view"]["bundle_digest"] = digest(b"other")
    assert verify_task_status(bundle, altered, **opts).reason == "bundle_not_registered"
    changed_bundle = copy.deepcopy(bundle)
    changed_bundle["agreement"]["evidence"]["witness_signatures"] = []
    assert not verify_task_status(changed_bundle, proof, **opts).proof_valid
    altered = copy.deepcopy(proof)
    altered["monitors"][0]["checkpoint_digest"] = digest(b"other")
    assert verify_task_status(bundle, altered, **opts).reason == "invalid_monitor"


def test_registered_dispute_supersedes_old_view() -> None:
    bundle, opts = fixture()
    log = TaskStatusLog(LOG)
    log.register_bundle(bundle)
    historical = proof_for(log, opts["expected_agreement"])
    dispute = issue_dispute(
        PROVIDER,
        bundle["agreement"],
        target=chain_link(bundle["decisions"][0]),
        evidence_digests=[digest(b"dispute evidence")],
        issued_at=AS_OF,
    )
    disputed = copy.deepcopy(bundle)
    disputed["disputes"].append(dispute)
    assert log.register_bundle(disputed) == 1
    current = proof_for(log, opts["expected_agreement"])
    result = verify_task_status(disputed, current, **opts)
    assert result.proof_valid and result.accepted_as_of is False and result.state == "disputed"
    assert verify_task_status(bundle, current, **opts).reason == "bundle_not_registered"
    assert verify_task_status(bundle, historical, **opts).accepted_as_of is True
    with pytest.raises(ValueError, match="omitted_registered_record"):
        log.register_bundle(bundle)


def test_monitor_rejects_incomplete_or_false_projection() -> None:
    bundle, opts = fixture()
    log = TaskStatusLog(LOG)
    log.register_bundle(bundle)
    cp = log.checkpoint(observed_at=AS_OF)
    with pytest.raises(ValueError, match="incomplete_event_log"):
        audit_and_witness([], cp, trusted_log_did=LOG.did, monitor=MONITOR)
    false_events = log.events()
    false_events[0]["bundle_digest"] = digest(b"false")
    with pytest.raises(ValueError, match="checkpoint_projection_mismatch"):
        audit_and_witness(false_events, cp, trusted_log_did=LOG.did, monitor=MONITOR)
    assert opts["expected_agreement"] == log.events()[0]["agreement"]


def test_monitor_rejects_rewritten_checkpoint_history() -> None:
    bundle, opts = fixture()
    first = TaskStatusLog(LOG)
    first.register_bundle(bundle)
    prior = first.checkpoint(observed_at=AS_OF)
    dispute = issue_dispute(
        PROVIDER,
        bundle["agreement"],
        target=chain_link(bundle["decisions"][0]),
        evidence_digests=[digest(b"dispute evidence")],
        issued_at=AS_OF,
    )
    disputed = copy.deepcopy(bundle)
    disputed["disputes"].append(dispute)
    first.register_bundle(disputed)
    current = first.checkpoint(observed_at="2026-12-11T01:02:00Z")
    audit_and_witness(
        first.events(),
        current,
        trusted_log_did=LOG.did,
        monitor=MONITOR,
        previous_checkpoint=prior,
    )

    rewritten = TaskStatusLog(LOG)
    rewritten.register_bundle(disputed)
    with pytest.raises(ValueError, match="inconsistent_history"):
        audit_and_witness(
            rewritten.events(),
            rewritten.checkpoint(observed_at="2026-12-11T01:02:00Z"),
            trusted_log_did=LOG.did,
            monitor=MONITOR,
            previous_checkpoint=prior,
        )
    assert opts["expected_agreement"] == rewritten.events()[0]["agreement"]


@pytest.mark.parametrize("size", range(1, 18))
def test_merkle_paths(size: int) -> None:
    values = [f"event {i}".encode() for i in range(size)]
    root = "sha256:" + merkle_root(values).hex()
    for index, value in enumerate(values):
        path = inclusion_proof(values, index)
        assert verify_inclusion(value, index=index, size=size, path=path, root=root)
        assert not verify_inclusion(value + b"!", index=index, size=size, path=path, root=root)
