from __future__ import annotations

import base64
import copy
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from sm_arp_task.bounded_json import loads, snapshot
from sm_arp_task.task_acceptance import (
    EXTENSION,
    artifact,
    create_agreement,
    digest,
    export_bundle,
    issue_decision,
    issue_dispute,
    payload,
    record_delivery,
    verify_exchange,
)
from sm_arp_task.task_store import TaskLog

from sm_arp import (
    AppendRefused,
    Identity,
    attach_witness,
    build_action,
    canonical_bytes,
    chain_link,
    issue_receipt,
    verify_receipt,
    witness_receipt,
)

REQUESTER = Identity.from_seed(b"r" * 32)
PROVIDER = Identity.from_seed(b"p" * 32)
ATTACKER = Identity.from_seed(b"x" * 32)
AT = "2026-12-11T00:00:00Z"
DATA = b"verified artifact\n"


def fixture() -> tuple[dict[str, Any], dict[str, Any]]:
    grant = issue_receipt(
        REQUESTER,
        principal_did=REQUESTER.did,
        version="arp/0.2",
        issued_at=AT,
        action=build_action(
            category="authority_granted",
            human_summary="Grant task authority.",
            machine_payload={
                "granted_to_did": REQUESTER.did,
                "granted_scope": ["commitment_entered", "attestation_issued"],
                "grant_expires_at": "2027-01-01T00:00:00Z",
            },
        ),
    )
    agreement = create_agreement(
        REQUESTER,
        principal_did=REQUESTER.did,
        provider_did=PROVIDER.did,
        provider_principal_did=PROVIDER.did,
        task_id="task-1",
        task_digest=digest(b"task"),
        criteria=[
            {
                "id": "check-1",
                "description_digest": digest(b"correct output"),
                "verifier": "human-review",
                "verifier_version": "1",
                "required": True,
            }
        ],
        grant_id=grant["receipt_id"],
        issued_at=AT,
    )
    confirmation = witness_receipt(
        agreement, PROVIDER, confirm=lambda _: True, grants={grant["receipt_id"]: grant}
    )
    assert confirmation.ok and confirmation.witness
    assert attach_witness(agreement, confirmation.witness)
    delivery = record_delivery(
        PROVIDER, agreement, artifacts=[artifact("output", DATA, "text/plain")], issued_at=AT
    )
    decision = issue_decision(
        REQUESTER,
        agreement,
        delivery,
        decision="accepted",
        results=[{"criterion_id": "check-1", "status": "pass", "evidence_digests": [digest(DATA)]}],
        accepted_artifacts=["output"],
        issued_at=AT,
    )
    bundle = export_bundle(agreement, deliveries=[delivery], decisions=[decision], grants=[grant])
    options = {
        "expected_agreement": chain_link(agreement),
        "expected_delivery": chain_link(delivery),
        "artifacts": {digest(DATA): DATA},
    }
    return bundle, options


def resign(receipt: dict[str, Any], identity: Identity) -> None:
    receipt["signature"] = base64.b64encode(
        identity.sign(canonical_bytes(receipt, include_signature=False))
    ).decode()


def test_complete_exchange() -> None:
    b, opts = fixture()
    result = verify_exchange(json.dumps(b), **opts)
    assert result.ok and result.accepted and result.state == "accepted", result
    assert result.checks["criteria"] == "attested"
    assert result.checks["revocations"] == "held_only"
    assert result.checks["time"] == "issuer_asserted"


@pytest.mark.parametrize("kind", ["agreement", "delivery", "decision"])
def test_tampering(kind: str) -> None:
    b, opts = fixture()
    r = (
        b["agreement"]
        if kind == "agreement"
        else b["deliveries" if kind == "delivery" else "decisions"][0]
    )
    r["action"]["human_summary"] = "Changed"
    assert not verify_exchange(b, **opts).ok


@pytest.mark.parametrize(
    "mutation,expected",
    [
        ("criteria", "delivery_binding"),
        ("task", "delivery_binding"),
        ("provider", "delivery_parties"),
        ("principal", "delivery_parties"),
        ("revision", "revision_gap"),
        ("duplicate_artifact", "duplicate_artifact"),
    ],
)
def test_signed_delivery_attacks(mutation: str, expected: str) -> None:
    b, opts = fixture()
    r = b["deliveries"][0]
    p = r["extensions"][EXTENSION]
    if mutation == "criteria":
        p["criteria_digest"] = digest(b"changed")
    if mutation == "task":
        p["task_id"] = "another-task"
    if mutation == "provider":
        r["action"]["counterparty_did"] = ATTACKER.did
    if mutation == "principal":
        r["principal_did"] = ATTACKER.did
        # Signature remains authentic, but the claimed principal is not authorized.
        expected = "missing_grant"
    if mutation == "revision":
        p["revision"] = 2
    if mutation == "duplicate_artifact":
        p["artifacts"].append(copy.deepcopy(p["artifacts"][0]))
    resign(r, PROVIDER)
    result = verify_exchange(b, **opts)
    assert not result.ok and result.reason == expected, result


@pytest.mark.parametrize(
    "mutation", ["signer", "criteria", "evidence", "acceptance", "rejection", "empty_partial"]
)
def test_signed_decision_attacks(mutation: str) -> None:
    b, opts = fixture()
    r = b["decisions"][0]
    p = r["extensions"][EXTENSION]
    signer = REQUESTER
    if mutation == "signer":
        signer = ATTACKER
        r["issuer_did"] = r["principal_did"] = ATTACKER.did
    if mutation == "criteria":
        p["results"][0]["criterion_id"] = "new-check"
    if mutation == "evidence":
        p["results"][0]["evidence_digests"] = [digest(b"not delivered")]
    if mutation == "acceptance":
        p["results"][0]["status"] = "fail"
    if mutation == "rejection":
        p["decision"] = "rejected"
    if mutation == "empty_partial":
        p["decision"] = "partially_accepted"
        p["accepted_artifacts"] = []
    resign(r, signer)
    assert not verify_exchange(b, **opts).ok


def test_missing_context_is_not_acceptance() -> None:
    b, opts = fixture()
    assert not verify_exchange(b).accepted
    assert (
        verify_exchange(b, expected_agreement=opts["expected_agreement"]).reason
        == "delivery_not_pinned"
    )
    opts.pop("artifacts")
    r = verify_exchange(b, **opts)
    assert r.ok and not r.accepted and r.checks["artifacts"] == "missing"
    opts["artifacts"] = {digest(DATA): b"wrong"}
    assert verify_exchange(b, **opts).checks["artifacts"] == "mismatch"


def test_no_decision_and_no_cosign() -> None:
    b, opts = fixture()
    b["decisions"] = []
    r = verify_exchange(b, **opts)
    assert r.ok and not r.accepted and r.state == "delivered"
    b["agreement"].pop("evidence")
    assert verify_exchange(b, **opts).reason == "agreement_unconfirmed"


def test_grant_missing_expired_and_held_copy_wins() -> None:
    b, opts = fixture()
    g = b["grants"].pop()
    assert verify_exchange(b, **opts).reason == "receipt_authority_chain"
    b["grants"] = [g]
    bad = copy.deepcopy(g)
    bad["action"]["machine_payload"]["grant_expires_at"] = "2025-01-01T00:00:00Z"
    resign(bad, REQUESTER)
    assert not verify_exchange(b, grants={g["receipt_id"]: bad}, **opts).ok
    b["grants"].append(g)
    assert verify_exchange(b, **opts).reason == "duplicate_grant"


def test_revocation_and_freshness() -> None:
    b, opts = fixture()
    rev = issue_receipt(
        REQUESTER,
        principal_did=REQUESTER.did,
        version="arp/0.2",
        issued_at="2026-12-10T23:00:00Z",
        action=build_action(
            category="authority_revoked",
            human_summary="Revoke.",
            machine_payload={"revokes_receipt_id": b["grants"][0]["receipt_id"]},
        ),
    )
    assert not verify_exchange(b, revocations=[rev], **opts).ok
    assert verify_exchange(b, **opts).accepted
    assert not verify_exchange(b, now=datetime(2027, 1, 1, tzinfo=UTC), **opts).ok


def test_profile_required_and_no_policy_downgrade() -> None:
    b, opts = fixture()
    r = b["deliveries"][0]
    r["extensions"][EXTENSION]["profile"] = "task-acceptance/999"
    resign(r, PROVIDER)
    assert verify_receipt(r).ok
    assert not verify_exchange(b, **opts).ok
    b, opts = fixture()
    assert not verify_exchange(b, mode="tolerant", **opts).ok
    assert not verify_exchange(b, pq_pin_new=True, **opts).ok


def test_dispute_preserves_decision() -> None:
    b, opts = fixture()
    dispute = issue_dispute(
        PROVIDER,
        b["agreement"],
        target=chain_link(b["decisions"][0]),
        evidence_digests=[digest(b"dispute evidence")],
        issued_at=AT,
    )
    b["disputes"] = [dispute]
    r = verify_exchange(b, **opts)
    assert r.ok and not r.accepted and r.state == "disputed"
    assert payload(b["decisions"][0])["decision"] == "accepted"


def test_decision_conflict_detected_in_bundle_and_store(tmp_path: Path) -> None:
    b, opts = fixture()
    alternate = copy.deepcopy(b["decisions"][0])
    alternate["receipt_id"] = "00000000-0000-4000-8000-000000000001"
    p = alternate["extensions"][EXTENSION]
    p["decision"], p["accepted_artifacts"] = "rejected", []
    resign(alternate, REQUESTER)
    conflicting = copy.deepcopy(b)
    conflicting["decisions"].append(alternate)
    assert verify_exchange(conflicting, **opts).reason == "decision_conflict"
    log = TaskLog(tmp_path / "receipts.sqlite")
    assert log.record(b, **opts).accepted
    assert log.record(b, **opts).accepted
    assert log.count() == 3
    assert (
        log.decision_for(opts["expected_agreement"], opts["expected_delivery"]) == b["decisions"][0]
    )
    conflicting["decisions"] = [alternate]
    with pytest.raises(AppendRefused):
        log.record(conflicting, **opts)
    assert log.count() == 3
    assert log.get(alternate["receipt_id"], REQUESTER.did) is None


def test_concurrent_decisions_are_atomic(tmp_path: Path) -> None:
    b, opts = fixture()
    alt = copy.deepcopy(b)
    alt["decisions"][0]["receipt_id"] = "00000000-0000-4000-8000-000000000001"
    resign(alt["decisions"][0], REQUESTER)
    log = TaskLog(tmp_path / "race.sqlite")

    def record(value: dict[str, Any]) -> bool:
        try:
            log.record(value, **opts)
            return True
        except AppendRefused:
            return False

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(record, [b, alt])) == [False, True]
    assert log.count() == 3


@pytest.mark.parametrize(
    "raw", ['{"a":1,"a":2}', '{"x":NaN}', '{"x":9007199254740992}', '{"x":1.1}']
)
def test_bounded_json_rejects_ambiguous_values(raw: str) -> None:
    with pytest.raises(ValueError):
        loads(raw)


def test_bounded_json_cycles_and_large_values() -> None:
    cycle: list[Any] = []
    cycle.append(cycle)
    with pytest.raises(ValueError):
        snapshot(cycle)
    with pytest.raises(ValueError):
        snapshot({"x": "x" * 1_048_577})
    with pytest.raises(ValueError):
        snapshot({"x": "\ud800"})
    assert not verify_exchange(cycle).ok


def test_historical_agreement_with_live_decision() -> None:
    b, opts = fixture()
    b["decisions"][0]["issued_at"] = "2026-12-20T00:00:00Z"
    resign(b["decisions"][0], REQUESTER)
    result = verify_exchange(b, now=datetime(2026, 12, 20, tzinfo=UTC), **opts)
    assert result.accepted and result.checks["time"] == "live_decision_window"


def test_revision_chain_and_prior_acceptance_not_reused() -> None:
    b, opts = fixture()
    first = b["deliveries"][0]
    second = record_delivery(
        PROVIDER,
        b["agreement"],
        artifacts=[artifact("output", b"revised", "text/plain")],
        revision=2,
        previous_delivery=chain_link(first),
        previous_receipt_hash=chain_link(first),
        issued_at=AT,
    )
    b["deliveries"].append(second)
    opts["expected_delivery"] = chain_link(second)
    opts["artifacts"] = {digest(b"revised"): b"revised"}
    result = verify_exchange(b, **opts)
    assert result.ok and not result.accepted and result.state == "delivered"
    b["deliveries"] = [second]
    assert not verify_exchange(b, **opts).ok


@pytest.mark.parametrize("decision", ["partially_accepted", "rejected"])
def test_non_acceptance_decisions(decision: str) -> None:
    b, opts = fixture()
    b["decisions"] = [
        issue_decision(
            REQUESTER,
            b["agreement"],
            b["deliveries"][0],
            decision=decision,
            results=[
                {"criterion_id": "check-1", "status": "fail", "evidence_digests": [digest(DATA)]}
            ],
            accepted_artifacts=["output"] if decision == "partially_accepted" else [],
            issued_at=AT,
        )
    ]
    result = verify_exchange(b, **opts)
    assert result.ok and not result.accepted and result.state == decision


def test_deadline_and_unknown_payload_member() -> None:
    b, opts = fixture()
    a = b["agreement"]
    a["extensions"][EXTENSION]["deadline"] = "2026-12-10T00:00:00Z"
    resign(a, REQUESTER)
    a.pop("evidence")
    confirmation = witness_receipt(
        a, PROVIDER, confirm=lambda _: True, grants={b["grants"][0]["receipt_id"]: b["grants"][0]}
    )
    assert attach_witness(a, confirmation.witness)
    d = record_delivery(
        PROVIDER, a, artifacts=[artifact("output", DATA, "text/plain")], issued_at=AT
    )
    b["deliveries"], b["decisions"] = [d], []
    assert verify_exchange(b, **opts).reason == "delivery_deadline"
    d["extensions"][EXTENSION]["unknown"] = True
    resign(d, PROVIDER)
    assert not verify_exchange(b, **opts).ok


def test_failed_storage_rolls_back_all_receipts(tmp_path: Path) -> None:
    b, opts = fixture()
    log = TaskLog(tmp_path / "rollback.sqlite")
    existing = copy.deepcopy(b["decisions"][0])
    existing["action"]["human_summary"] = "Different record."
    resign(existing, REQUESTER)
    log.append(existing)
    with pytest.raises(AppendRefused):
        log.record(b, **opts)
    assert log.count() == 1
    assert log.get(b["agreement"]["receipt_id"], REQUESTER.did) is None
