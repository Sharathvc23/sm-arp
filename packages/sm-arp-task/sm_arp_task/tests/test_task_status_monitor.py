"""End-to-end feed, durable monitor, fork and registration challenge tests."""

from __future__ import annotations

import base64
import copy
import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from threading import Thread
from typing import Any, cast
from unittest.mock import patch

import pytest
from sm_arp_task.task_acceptance import digest, issue_dispute
from sm_arp_task.task_status import (
    _CHECKPOINT_DOMAIN,
    _canonical,
    _hash,
    _sign,
    audit_and_witness,
    inclusion_proof,
    verify_task_status,
)
from sm_arp_task.task_status_feed import (
    SqliteTaskMonitorFeed,
    SqliteTaskStatusFeed,
    StatusFeedClient,
    status_feed_server,
)
from sm_arp_task.task_status_monitor import TaskStatusMonitor, verify_status_conflict
from sm_arp_task.task_status_registration import verify_registration, verify_registration_challenge
from sm_arp_task.task_status_store import SqliteTaskStatusLog

from sm_arp import Identity, chain_link

ROOT = Path(__file__).resolve().parents[4]
VECTOR = json.loads((ROOT / "vectors/task-acceptance/0.1/accepted.json").read_text())
LOG = Identity.from_seed(b"l" * 32)
MONITOR = Identity.from_seed(b"m" * 32)
PEER = Identity.from_seed(b"n" * 32)
PROVIDER = Identity.from_seed(b"p" * 32)
AS_OF = "2026-12-11T01:00:00Z"
CHECKED = datetime(2026, 12, 11, 1, 1, tzinfo=UTC)


def disputed(suffix: str) -> dict[str, Any]:
    bundle = cast(dict[str, Any], copy.deepcopy(VECTOR["bundle"]))
    with patch("sm_arp.receipts.new_receipt_id", return_value=suffix):
        item = issue_dispute(
            PROVIDER,
            bundle["agreement"],
            target=chain_link(bundle["decisions"][0]),
            evidence_digests=[digest(suffix.encode())],
            issued_at=AS_OF,
        )
    bundle["disputes"].append(item)
    return bundle


def producer(path: Path, bundle: dict[str, Any] | None = None) -> SqliteTaskStatusLog:
    log = SqliteTaskStatusLog(path, LOG)
    log.register_bundle(bundle or VECTOR["bundle"])
    log.checkpoint(observed_at=AS_OF)
    return log


def inconsistent_checkpoint(checkpoint: dict[str, Any]) -> dict[str, Any]:
    body = {key: value for key, value in checkpoint.items() if key != "signature"}
    body["map_root"] = digest(b"wrong historical map")
    return _sign(body, LOG, _CHECKPOINT_DOMAIN)


def test_producer_restore_checks_every_checkpoint_projection(tmp_path: Path) -> None:
    path = tmp_path / "operator.sqlite"
    log = producer(path)
    first = cast(dict[str, Any], log.latest_checkpoint())
    log.register_bundle(disputed("99999999-9999-4999-8999-999999999997"))
    log.checkpoint(observed_at="2026-12-11T01:00:30Z")
    altered = inconsistent_checkpoint(first)
    with sqlite3.connect(path) as connection:
        connection.execute("DROP TRIGGER status_checkpoints_no_update")
        connection.execute(
            "UPDATE status_checkpoints SET checkpoint_json=? WHERE checkpoint_id=1",
            (_canonical(altered),),
        )
    with pytest.raises(ValueError, match=r"^status_checkpoint_projection$"):
        SqliteTaskStatusLog(path, LOG)


def test_monitor_restore_checks_every_checkpoint_projection(tmp_path: Path) -> None:
    log = producer(tmp_path / "operator.sqlite")
    first = cast(dict[str, Any], log.latest_checkpoint())
    path = tmp_path / "monitor.sqlite"
    monitor = TaskStatusMonitor(path, signer=MONITOR, trusted_log_did=LOG.did)
    monitor.sync(log, checked_at=CHECKED, max_checkpoint_age_seconds=120)
    log.register_bundle(disputed("99999999-9999-4999-8999-999999999998"))
    log.checkpoint(observed_at="2026-12-11T01:00:30Z")
    monitor.sync(log, checked_at=CHECKED, max_checkpoint_age_seconds=120)
    altered = inconsistent_checkpoint(first)
    with sqlite3.connect(path) as connection:
        connection.execute(
            "DELETE FROM monitor_attestations WHERE checkpoint_digest=?",
            (_hash(_canonical(first)),),
        )
        connection.execute(
            "UPDATE monitor_checkpoints SET checkpoint_digest=?, checkpoint_json=? WHERE id=1",
            (_hash(_canonical(altered)), _canonical(altered)),
        )
    with pytest.raises(ValueError, match=r"^checkpoint_projection_mismatch$"):
        TaskStatusMonitor(path, signer=MONITOR, trusted_log_did=LOG.did)


def test_http_feed_and_durable_monitor_replay(tmp_path: Path) -> None:
    log = producer(tmp_path / "operator.sqlite")
    server = status_feed_server(
        SqliteTaskStatusFeed(log.path, trusted_log_did=LOG.did), token="monitor-secret-1234"
    )
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        feed = StatusFeedClient(base, token="monitor-secret-1234")
        with pytest.raises(ValueError, match="unauthorized"):
            StatusFeedClient(base, token="wrong-secret-1234").latest_checkpoint()
        checkpoint = feed.latest_checkpoint()
        assert checkpoint is not None
        old_digest = digest(_canonical(checkpoint))
        assert feed.event_page(old_digest, 0, 1)["events"] == log.events()
        assert feed.checkpoint_by_digest(old_digest) == checkpoint
        monitor = TaskStatusMonitor(
            tmp_path / "monitor.sqlite", signer=MONITOR, trusted_log_did=LOG.did
        )
        attestation = monitor.sync(feed, checked_at=CHECKED, max_checkpoint_age_seconds=120)
        assert monitor.status()["state"] == "healthy"
        assert attestation == audit_and_witness(
            log.events(), checkpoint, trusted_log_did=LOG.did, monitor=MONITOR
        )
        assert (
            TaskStatusMonitor(
                tmp_path / "monitor.sqlite", signer=MONITOR, trusted_log_did=LOG.did
            ).attestation(old_digest)
            == attestation
        )
        held_feed = SqliteTaskMonitorFeed(tmp_path / "monitor.sqlite", trusted_log_did=LOG.did)
        assert held_feed.latest_checkpoint() == checkpoint
        assert held_feed.event_page(old_digest, 0, 1)["events"] == log.events()

        proof = log.prove(VECTOR["context"]["expected_agreement"], observed_at=AS_OF)
        proof["monitors"].append(attestation)
        context = VECTOR["context"]
        result = verify_task_status(
            VECTOR["bundle"],
            proof,
            expected_agreement=context["expected_agreement"],
            expected_delivery=context["expected_delivery"],
            artifacts={k: base64.b64decode(v) for k, v in context["artifacts"].items()},
            trusted_log_did=LOG.did,
            trusted_monitors=[MONITOR.did],
            checked_at=CHECKED,
            max_checkpoint_age_seconds=120,
        )
        assert result.proof_valid and result.accepted_as_of is True

        log.register_bundle(disputed("99999999-9999-4999-8999-999999999999"))
        log.checkpoint(observed_at="2026-12-11T01:00:30Z")
        assert feed.event_page(old_digest, 0, 2)["events"] == [log.events()[0]]
        later = monitor.sync(feed, checked_at=CHECKED, max_checkpoint_age_seconds=120)
        assert later["checkpoint_digest"] != old_digest
        assert monitor.status()["tree_size"] == 2
        assert monitor.attestation(old_digest) == attestation
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_malformed_page_fails_without_advancing(tmp_path: Path) -> None:
    log = producer(tmp_path / "operator.sqlite")

    class BrokenFeed:
        def latest_checkpoint(self) -> dict[str, Any] | None:
            return log.latest_checkpoint()

        def checkpoint_by_digest(self, checkpoint_digest: str) -> dict[str, Any] | None:
            return log.checkpoint_by_digest(checkpoint_digest)

        def event_page(self, checkpoint_digest: str, start: int, limit: int) -> dict[str, Any]:
            page = log.event_page(checkpoint_digest, start, limit)
            page["next_index"] += 1
            return page

    monitor = TaskStatusMonitor(
        tmp_path / "monitor.sqlite", signer=MONITOR, trusted_log_did=LOG.did
    )
    with pytest.raises(ValueError, match="invalid_event_page"):
        monitor.sync(BrokenFeed(), checked_at=CHECKED, max_checkpoint_age_seconds=120)
    assert monitor.status()["state"] == "degraded"
    assert monitor.status()["tree_size"] == 0
    assert (
        monitor.sync(log, checked_at=CHECKED, max_checkpoint_age_seconds=120)["monitor_did"]
        == MONITOR.did
    )


def test_sign_failure_keeps_verified_checkpoint_for_retry(tmp_path: Path) -> None:
    class BrokenSigner:
        @property
        def did(self) -> str:
            return MONITOR.did

        def sign(self, data: bytes) -> bytes:
            raise RuntimeError("signer_unavailable")

    log = producer(tmp_path / "operator.sqlite")
    path = tmp_path / "monitor.sqlite"
    monitor = TaskStatusMonitor(path, signer=BrokenSigner(), trusted_log_did=LOG.did)
    with pytest.raises(RuntimeError, match="signer_unavailable"):
        monitor.sync(log, checked_at=CHECKED, max_checkpoint_age_seconds=120)
    assert monitor.status()["tree_size"] == 1
    assert monitor.status()["state"] == "degraded"
    recovered = TaskStatusMonitor(path, signer=MONITOR, trusted_log_did=LOG.did)
    signed = recovered.sync(log, checked_at=CHECKED, max_checkpoint_age_seconds=120)
    assert signed["monitor_did"] == MONITOR.did
    assert recovered.status()["state"] == "healthy"


def test_signed_wrong_projection_is_rejected(tmp_path: Path) -> None:
    from sm_arp_task.task_status import _CHECKPOINT_DOMAIN, _sign

    log = producer(tmp_path / "operator.sqlite")
    original = log.latest_checkpoint()
    assert original is not None
    body = {key: value for key, value in original.items() if key != "signature"}
    body["map_root"] = digest(b"wrong map")
    forged = _sign(body, LOG, _CHECKPOINT_DOMAIN)

    class FalseFeed:
        def latest_checkpoint(self) -> dict[str, Any] | None:
            return forged

        def checkpoint_by_digest(self, checkpoint_digest: str) -> dict[str, Any] | None:
            return forged if checkpoint_digest == digest(_canonical(forged)) else None

        def event_page(self, checkpoint_digest: str, start: int, limit: int) -> dict[str, Any]:
            page = log.event_page(digest(_canonical(original)), start, limit)
            page["checkpoint_digest"] = checkpoint_digest
            return page

    monitor = TaskStatusMonitor(
        tmp_path / "monitor.sqlite", signer=MONITOR, trusted_log_did=LOG.did
    )
    with pytest.raises(ValueError, match="checkpoint_projection_mismatch"):
        monitor.sync(FalseFeed(), checked_at=CHECKED, max_checkpoint_age_seconds=120)
    assert monitor.status()["tree_size"] == 0


def test_same_size_and_prefix_forks_yield_offline_evidence(tmp_path: Path) -> None:
    left = producer(tmp_path / "left.sqlite", disputed("99999999-9999-4999-8999-999999999991"))
    right = producer(tmp_path / "right.sqlite", disputed("99999999-9999-4999-8999-999999999992"))
    a = TaskStatusMonitor(tmp_path / "a.sqlite", signer=MONITOR, trusted_log_did=LOG.did)
    b = TaskStatusMonitor(tmp_path / "b.sqlite", signer=PEER, trusted_log_did=LOG.did)
    a.sync(left, checked_at=CHECKED, max_checkpoint_age_seconds=120)
    b.sync(right, checked_at=CHECKED, max_checkpoint_age_seconds=120)
    gated = TaskStatusMonitor(tmp_path / "gated.sqlite", signer=PEER, trusted_log_did=LOG.did)
    with pytest.raises(ValueError, match="fork_detected"):
        gated.sync(
            left,
            checked_at=CHECKED,
            max_checkpoint_age_seconds=120,
            peer_feed=SqliteTaskMonitorFeed(tmp_path / "b.sqlite", trusted_log_did=LOG.did),
            require_peer=True,
        )
    assert gated.status()["state"] == "forked"
    left_cp = left.latest_checkpoint()
    assert left_cp is not None
    assert gated.attestation(digest(_canonical(left_cp))) is None
    assert a.compare_peer(b.latest_checkpoint()) == "forked"
    evidence = a.conflicts()[0]
    assert evidence["kind"] == "same_size"
    assert verify_status_conflict(evidence, trusted_log_did=LOG.did)
    assert not verify_status_conflict(evidence, trusted_log_did=PEER.did)
    assert (
        TaskStatusMonitor(tmp_path / "a.sqlite", signer=MONITOR, trusted_log_did=LOG.did).status()[
            "state"
        ]
        == "forked"
    )
    with pytest.raises(ValueError, match="forked_monitor"):
        a.sync(left, checked_at=CHECKED, max_checkpoint_age_seconds=120)

    longer = producer(tmp_path / "longer.sqlite")
    longer.register_bundle(disputed("99999999-9999-4999-8999-999999999993"))
    longer.checkpoint(observed_at="2026-12-11T01:00:30Z")
    short = producer(tmp_path / "short.sqlite", disputed("99999999-9999-4999-8999-999999999994"))
    c = TaskStatusMonitor(tmp_path / "c.sqlite", signer=MONITOR, trusted_log_did=LOG.did)
    c.sync(longer, checked_at=CHECKED, max_checkpoint_age_seconds=120)
    assert c.compare_peer(short.latest_checkpoint()) == "unresolved"
    assert c.compare_peer(short.latest_checkpoint(), short) == "forked"
    prefix = c.conflicts()[0]
    assert prefix["kind"] == "prefix_conflict"
    assert verify_status_conflict(prefix, trusted_log_did=LOG.did)
    forged = copy.deepcopy(prefix)
    forged["first_event"]["bundle_digest"] = digest(b"forged")
    assert not verify_status_conflict(forged, trusted_log_did=LOG.did)


def test_registration_ack_and_conflicting_index_challenge(tmp_path: Path) -> None:
    path = tmp_path / "operator.sqlite"
    log = SqliteTaskStatusLog(path, LOG)
    ack = log.register_with_ack(
        VECTOR["bundle"],
        accepted_at=AS_OF,
        inclusion_deadline="2026-12-11T01:05:00Z",
    )
    assert (
        log.register_with_ack(
            VECTOR["bundle"],
            accepted_at=AS_OF,
            inclusion_deadline="2026-12-11T01:06:00Z",
        )
        == ack
    )
    assert verify_registration(ack, trusted_log_did=LOG.did)
    assert not verify_registration(ack, trusted_log_did=PEER.did)
    cp = log.checkpoint(observed_at=AS_OF)
    event = log.events()[0]
    assert verify_registration_challenge(ack, cp, event, [], trusted_log_did=LOG.did) == "included"
    SqliteTaskStatusLog(path, LOG).audit_storage()
    changed = copy.deepcopy(ack)
    changed["event_index"] = 1
    assert (
        verify_registration_challenge(changed, cp, event, [], trusted_log_did=LOG.did) == "invalid"
    )

    alternate = producer(
        tmp_path / "alternate.sqlite", disputed("99999999-9999-4999-8999-999999999995")
    )
    alt_cp = alternate.latest_checkpoint()
    assert alt_cp is not None
    alt_event = alternate.events()[0]
    assert (
        verify_registration_challenge(
            ack,
            alt_cp,
            alt_event,
            inclusion_proof([_canonical(alt_event)], 0),
            trusted_log_did=LOG.did,
        )
        == "conflict"
    )
    with pytest.raises(ValueError, match="invalid_inclusion_deadline"):
        SqliteTaskStatusLog(tmp_path / "bad.sqlite", LOG).register_with_ack(
            VECTOR["bundle"],
            accepted_at=AS_OF,
            inclusion_deadline="2026-12-11T00:59:00Z",
        )
