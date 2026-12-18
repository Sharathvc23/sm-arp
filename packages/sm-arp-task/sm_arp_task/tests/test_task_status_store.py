"""Durability and transaction tests for the SQLite status producer."""

from __future__ import annotations

import base64
import copy
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, cast
from unittest.mock import patch

import pytest
from sm_arp_task.task_acceptance import digest, issue_dispute
from sm_arp_task.task_status import TaskStatusLog, audit_and_witness, verify_task_status
from sm_arp_task.task_status_store import SqliteTaskStatusLog

from sm_arp import Identity, chain_link

ROOT = Path(__file__).resolve().parents[4]
VECTOR = json.loads((ROOT / "vectors/task-acceptance/0.1/accepted.json").read_text())
LOG = Identity.from_seed(b"l" * 32)
MONITOR = Identity.from_seed(b"m" * 32)
OTHER = Identity.from_seed(b"x" * 32)
PROVIDER = Identity.from_seed(b"p" * 32)
AS_OF = "2026-12-11T01:00:00Z"


def disputed_bundle(suffix: str) -> dict[str, Any]:
    bundle = cast(dict[str, Any], copy.deepcopy(VECTOR["bundle"]))
    with patch("sm_arp.receipts.new_receipt_id", return_value=suffix):
        dispute = issue_dispute(
            PROVIDER,
            bundle["agreement"],
            target=chain_link(bundle["decisions"][0]),
            evidence_digests=[digest(suffix.encode())],
            issued_at=AS_OF,
        )
    bundle["disputes"].append(dispute)
    return bundle


def test_restart_recovery_and_wire_parity(tmp_path: Path) -> None:
    path = tmp_path / "status.sqlite"
    bundle = VECTOR["bundle"]
    agreement = VECTOR["context"]["expected_agreement"]
    durable = SqliteTaskStatusLog(path, LOG)
    reference = TaskStatusLog(LOG)
    assert durable.register_bundle(bundle) == reference.register_bundle(bundle) == 0
    assert durable.register_bundle(bundle) == 0
    proof = durable.prove(agreement, observed_at=AS_OF)
    assert proof == reference.prove(agreement, observed_at=AS_OF)
    assert durable.bundle_at(0) == bundle
    assert durable.bundle_at(1) is None
    proof["monitors"].append(
        audit_and_witness(
            durable.events(), proof["checkpoint"], trusted_log_did=LOG.did, monitor=MONITOR
        )
    )
    context = VECTOR["context"]
    result = verify_task_status(
        bundle,
        proof,
        expected_agreement=agreement,
        expected_delivery=context["expected_delivery"],
        artifacts={key: base64.b64decode(value) for key, value in context["artifacts"].items()},
        trusted_log_did=LOG.did,
        trusted_monitors=[MONITOR.did],
    )
    assert result.proof_valid and result.accepted_as_of is True

    reopened = SqliteTaskStatusLog(path, LOG)
    assert reopened.events() == durable.events()
    assert reopened.prove(agreement, observed_at=AS_OF)["checkpoint"] == proof["checkpoint"]
    assert reopened.register_bundle(bundle) == 0
    with pytest.raises(ValueError, match="status_log_identity_mismatch"):
        SqliteTaskStatusLog(path, OTHER)


def test_dispute_supersedes_and_checkpoint_time_cannot_regress(tmp_path: Path) -> None:
    path = tmp_path / "status.sqlite"
    bundle = VECTOR["bundle"]
    agreement = VECTOR["context"]["expected_agreement"]
    first = SqliteTaskStatusLog(path, LOG)
    second = SqliteTaskStatusLog(path, LOG)
    first.register_bundle(bundle)
    old = first.checkpoint(observed_at=AS_OF)
    disputed = disputed_bundle("99999999-9999-4999-8999-999999999999")
    assert second.register_bundle(disputed) == 1
    assert first.events()[-1]["event_index"] == 1
    with pytest.raises(ValueError, match="omitted_registered_record"):
        first.register_bundle(bundle)
    new = first.prove(agreement, observed_at="2026-12-11T01:02:00Z")
    assert new["view"]["event_index"] == 1
    audit_and_witness(
        first.events(),
        new["checkpoint"],
        trusted_log_did=LOG.did,
        monitor=MONITOR,
        previous_checkpoint=old,
    )
    with pytest.raises(ValueError, match="status_checkpoint_regression"):
        second.checkpoint(observed_at=AS_OF)
    assert (
        SqliteTaskStatusLog(path, LOG).checkpoint(observed_at="2026-12-11T01:02:00Z")
        == new["checkpoint"]
    )


def test_competing_writers_serialize_and_refuse_divergent_updates(tmp_path: Path) -> None:
    path = tmp_path / "status.sqlite"
    first, second = SqliteTaskStatusLog(path, LOG), SqliteTaskStatusLog(path, LOG)
    bundle = VECTOR["bundle"]
    with ThreadPoolExecutor(max_workers=2) as pool:
        indexes = list(pool.map(lambda log: log.register_bundle(bundle), (first, second)))
    assert indexes == [0, 0]
    assert len(first.events()) == 1
    left = disputed_bundle("99999999-9999-4999-8999-999999999991")
    right = disputed_bundle("99999999-9999-4999-8999-999999999992")

    def attempt(item: tuple[SqliteTaskStatusLog, dict[str, Any]]) -> str:
        try:
            return str(item[0].register_bundle(item[1]))
        except ValueError as exc:
            return str(exc)

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(attempt, ((first, left), (second, right))))
    assert sorted(outcomes) == ["1", "omitted_registered_record"]
    assert len(SqliteTaskStatusLog(path, LOG).events()) == 2


def test_append_only_tables_and_corrupt_latest_fail_closed(tmp_path: Path) -> None:
    path = tmp_path / "status.sqlite"
    log = SqliteTaskStatusLog(path, LOG)
    log.register_bundle(VECTOR["bundle"])
    with sqlite3.connect(path) as connection:
        with pytest.raises(sqlite3.DatabaseError, match="append_only"):
            connection.execute("DELETE FROM status_events")
        connection.execute("DELETE FROM status_latest")
    with pytest.raises(ValueError, match="status_latest_mismatch"):
        log.checkpoint(observed_at=AS_OF)
    with pytest.raises(ValueError, match="status_latest_mismatch"):
        SqliteTaskStatusLog(path, LOG)


def test_failed_checkpoint_signing_rolls_back(tmp_path: Path) -> None:
    class BrokenSigner:
        @property
        def did(self) -> str:
            return LOG.did

        def sign(self, data: bytes) -> bytes:
            raise RuntimeError("signer_unavailable")

    path = tmp_path / "status.sqlite"
    log = SqliteTaskStatusLog(path, LOG)
    log.register_bundle(VECTOR["bundle"])
    unavailable = SqliteTaskStatusLog(path, BrokenSigner())
    with pytest.raises(RuntimeError, match="signer_unavailable"):
        unavailable.prove(VECTOR["context"]["expected_agreement"], observed_at=AS_OF)
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM status_checkpoints").fetchone()[0] == 0
    assert SqliteTaskStatusLog(path, LOG).checkpoint(observed_at=AS_OF)["tree_size"] == 1
