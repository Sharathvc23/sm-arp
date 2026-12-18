"""Durable export and offline verification of monitor attestations."""

from __future__ import annotations

import json
import sqlite3
import stat
from datetime import UTC, datetime
from pathlib import Path
from threading import Thread
from typing import Any

import pytest
from sm_arp_task.task_acceptance import digest
from sm_arp_task.task_status import _CHECKPOINT_DOMAIN, _canonical, _sign
from sm_arp_task.task_status_cli import main
from sm_arp_task.task_status_feed import status_feed_server
from sm_arp_task.task_status_monitor import TaskStatusMonitor, verify_status_conflict
from sm_arp_task.task_status_publication import (
    publish_status_evidence,
    verify_status_publication,
)
from sm_arp_task.task_status_store import SqliteTaskStatusLog

from sm_arp import Identity

ROOT = Path(__file__).resolve().parents[4]
VECTOR = json.loads((ROOT / "vectors/task-acceptance/0.1/accepted.json").read_text())
LOG = Identity.from_seed(b"l" * 32)
MONITOR = Identity.from_seed(b"m" * 32)
OTHER = Identity.from_seed(b"n" * 32)
CHECKED = datetime(2026, 12, 11, 1, 1, tzinfo=UTC)


def _signed_monitor(tmp_path: Path) -> TaskStatusMonitor:
    log = SqliteTaskStatusLog(tmp_path / "producer.sqlite", LOG)
    log.register_bundle(VECTOR["bundle"])
    log.checkpoint(observed_at="2026-12-11T01:00:00Z")
    monitor = TaskStatusMonitor(
        tmp_path / "monitor.sqlite", signer=MONITOR, trusted_log_did=LOG.did
    )
    monitor.sync(log, checked_at=CHECKED, max_checkpoint_age_seconds=120)
    return monitor


def test_export_recovery_idempotence_and_trust_pins(tmp_path: Path) -> None:
    monitor = _signed_monitor(tmp_path)
    target = tmp_path / "private-publications"
    assert publish_status_evidence(monitor, target) == {
        "created": 1,
        "total": 1,
        "conflicts_created": 0,
        "conflicts_total": 0,
    }
    assert stat.S_IMODE(target.stat().st_mode) == 0o700
    files = list(target.glob("*.json"))
    assert len(files) == 1
    assert stat.S_IMODE(files[0].stat().st_mode) == 0o600
    raw = files[0].read_bytes()
    assert verify_status_publication(raw, trusted_log_did=LOG.did, trusted_monitor_did=MONITOR.did)
    assert not verify_status_publication(
        raw, trusted_log_did=OTHER.did, trusted_monitor_did=MONITOR.did
    )
    assert not verify_status_publication(
        raw, trusted_log_did=LOG.did, trusted_monitor_did=OTHER.did
    )
    item = json.loads(raw)
    item["attestation"]["checkpoint_digest"] = "sha256:" + "0" * 64
    assert not verify_status_publication(
        item, trusted_log_did=LOG.did, trusted_monitor_did=MONITOR.did
    )

    restarted = TaskStatusMonitor(
        tmp_path / "monitor.sqlite", signer=MONITOR, trusted_log_did=LOG.did
    )
    assert publish_status_evidence(restarted, target) == {
        "created": 0,
        "total": 1,
        "conflicts_created": 0,
        "conflicts_total": 0,
    }
    files[0].write_bytes(b"tampered")
    with pytest.raises(ValueError, match="publication_conflict"):
        publish_status_evidence(restarted, target)
    assert files[0].read_bytes() == b"tampered"


def test_export_after_signing_and_cli_recovery(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _signed_monitor(tmp_path)
    seed = tmp_path / "monitor.seed"
    seed.write_bytes(b"m" * 32)
    seed.chmod(0o600)
    target = tmp_path / "exports"
    assert (
        main(
            [
                "publish",
                "--db",
                str(tmp_path / "monitor.sqlite"),
                "--log-did",
                LOG.did,
                "--seed-file",
                str(seed),
                "--out-dir",
                str(target),
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out) == {
        "created": 1,
        "total": 1,
        "conflicts_created": 0,
        "conflicts_total": 0,
    }
    item = next(target.glob("*.json"))
    assert (
        main(
            [
                "verify-publication",
                "--log-did",
                LOG.did,
                "--monitor-did",
                MONITOR.did,
                "--file",
                str(item),
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out) == {"valid": True}
    target.chmod(0o755)
    with pytest.raises(ValueError, match="publication_directory_permissions"):
        publish_status_evidence(
            TaskStatusMonitor(tmp_path / "monitor.sqlite", signer=MONITOR, trusted_log_did=LOG.did),
            target,
        )


def test_corrupt_stored_attestation_blocks_export(tmp_path: Path) -> None:
    _signed_monitor(tmp_path)
    with sqlite3.connect(tmp_path / "monitor.sqlite") as connection:
        connection.execute("UPDATE monitor_attestations SET attestation_json=?", (b"{}",))
    with pytest.raises(ValueError, match="monitor_storage_corrupt"):
        TaskStatusMonitor(tmp_path / "monitor.sqlite", signer=MONITOR, trusted_log_did=LOG.did)


def test_invalid_external_signer_does_not_store_attestation(tmp_path: Path) -> None:
    class WrongSigner:
        @property
        def did(self) -> str:
            return MONITOR.did

        def sign(self, data: bytes) -> bytes:
            return b"\x00" * 64

    log = SqliteTaskStatusLog(tmp_path / "producer.sqlite", LOG)
    log.register_bundle(VECTOR["bundle"])
    checkpoint = log.checkpoint(observed_at="2026-12-11T01:00:00Z")
    monitor = TaskStatusMonitor(
        tmp_path / "monitor.sqlite", signer=WrongSigner(), trusted_log_did=LOG.did
    )
    with pytest.raises(ValueError, match="invalid_monitor_signature"):
        monitor.sync(log, checked_at=CHECKED, max_checkpoint_age_seconds=120)
    assert monitor.status()["state"] == "degraded"
    assert monitor.attestation(digest(_canonical(checkpoint))) is None
    assert monitor.publications() == []


def test_online_backup_restores_publishable_history(tmp_path: Path) -> None:
    _signed_monitor(tmp_path)
    backup = tmp_path / "monitor-backup.sqlite"
    with (
        sqlite3.connect(tmp_path / "monitor.sqlite") as source,
        sqlite3.connect(backup) as destination,
    ):
        source.backup(destination)
    restored = TaskStatusMonitor(backup, signer=MONITOR, trusted_log_did=LOG.did)
    assert publish_status_evidence(restored, tmp_path / "restored-exports")["created"] == 1


def test_fork_evidence_is_exported_privately(tmp_path: Path) -> None:
    monitor = _signed_monitor(tmp_path)
    checkpoint = monitor.latest_checkpoint()
    assert checkpoint is not None
    body = {key: value for key, value in checkpoint.items() if key != "signature"}
    body["map_root"] = digest(b"other signed map")
    assert monitor.compare_peer(_sign(body, LOG, _CHECKPOINT_DOMAIN)) == "forked"
    target = tmp_path / "exports"
    assert publish_status_evidence(monitor, target) == {
        "created": 1,
        "total": 1,
        "conflicts_created": 1,
        "conflicts_total": 1,
    }
    conflict_dir = target / "conflicts"
    assert stat.S_IMODE(conflict_dir.stat().st_mode) == 0o700
    evidence = next(conflict_dir.glob("*.json"))
    assert stat.S_IMODE(evidence.stat().st_mode) == 0o600
    assert verify_status_conflict(evidence.read_bytes(), trusted_log_did=LOG.did)
    assert publish_status_evidence(monitor, target)["conflicts_created"] == 0


def test_worker_exports_fork_before_exit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monitor = _signed_monitor(tmp_path)
    checkpoint = monitor.latest_checkpoint()
    assert checkpoint is not None
    body = {key: value for key, value in checkpoint.items() if key != "signature"}
    body["map_root"] = digest(b"another signed map")
    fork = _sign(body, LOG, _CHECKPOINT_DOMAIN)

    class ForkFeed:
        def latest_checkpoint(self) -> dict[str, Any]:
            return fork

        def checkpoint_by_digest(self, checkpoint_digest: str) -> dict[str, Any] | None:
            return None

        def event_page(self, checkpoint_digest: str, start: int, limit: int) -> dict[str, Any]:
            raise AssertionError("fork rejected before event retrieval")

    token_file = tmp_path / "feed.token"
    token_file.write_text("private-feed-token-1234")
    token_file.chmod(0o600)
    seed_file = tmp_path / "monitor.seed"
    seed_file.write_bytes(b"m" * 32)
    seed_file.chmod(0o600)
    server = status_feed_server(ForkFeed(), token="private-feed-token-1234")
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        assert (
            main(
                [
                    "monitor",
                    "--db",
                    str(tmp_path / "monitor.sqlite"),
                    "--log-did",
                    LOG.did,
                    "--seed-file",
                    str(seed_file),
                    "--feed-url",
                    f"http://127.0.0.1:{server.server_address[1]}",
                    "--token-file",
                    str(token_file),
                    "--max-age-seconds",
                    "2000000000",
                    "--publish-dir",
                    str(tmp_path / "exports"),
                ]
            )
            == 2
        )
        assert "fork_detected" in capsys.readouterr().err
        evidence = next((tmp_path / "exports/conflicts").glob("*.json"))
        assert verify_status_conflict(evidence.read_bytes(), trusted_log_did=LOG.did)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
