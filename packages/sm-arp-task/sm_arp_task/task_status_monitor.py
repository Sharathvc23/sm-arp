"""Durable independent monitor for task-status/0.1 checkpoints."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

from sm_arp.identity import Signer, pubkey_from_did

from .task_status import (
    _CHECKPOINT_DOMAIN,
    _MONITOR_DOMAIN,
    MONITOR_FORMAT,
    _bundle,
    _canonical,
    _checkpoint_body,
    _fit_page,
    _hash,
    _map_values,
    _sign,
    _verify_signed,
    _views,
    inclusion_proof,
    merkle_root,
    verify_inclusion,
)
from .task_status_feed import StatusFeed
from .task_support import reason_code, rfc3339

PAGE_FORMAT = "arp.task-status-event-page/0.1"
CONFLICT_FORMAT = "arp.task-status-conflict/0.1"


def _checked_checkpoint(value: Any, trusted_log_did: str) -> dict[str, Any]:
    checkpoint = _bundle(value)
    _checkpoint_body(checkpoint)
    if not _verify_signed(checkpoint, trusted_log_did, _CHECKPOINT_DOMAIN):
        raise ValueError("untrusted_checkpoint")
    return checkpoint


def _projection(events: list[dict[str, Any]], checkpoint: dict[str, Any]) -> None:
    if len(events) != checkpoint["tree_size"]:
        raise ValueError("incomplete_event_log")
    views = _views(events)
    _, mapped = _map_values(views)
    if (
        checkpoint["log_root"] != "sha256:" + merkle_root([_canonical(e) for e in events]).hex()
        or checkpoint["map_size"] != len(mapped)
        or checkpoint["map_root"] != "sha256:" + merkle_root(mapped).hex()
    ):
        raise ValueError("checkpoint_projection_mismatch")


def _fetch_events(feed: StatusFeed, checkpoint: dict[str, Any], start: int) -> list[dict[str, Any]]:
    digest = _hash(_canonical(checkpoint))
    end = cast(int, checkpoint["tree_size"])
    events: list[dict[str, Any]] = []
    cursor = start
    while cursor < end:
        page = _bundle(feed.event_page(digest, cursor, min(128, end - cursor)))
        if (
            set(page)
            != {"format", "checkpoint_digest", "start", "next_index", "tree_size", "events"}
            or page["format"] != PAGE_FORMAT
            or page["checkpoint_digest"] != digest
            or page["start"] != cursor
            or page["tree_size"] != end
            or isinstance(page["start"], bool)
            or isinstance(page["tree_size"], bool)
            or not isinstance(page["events"], list)
            or not isinstance(page["next_index"], int)
            or isinstance(page["next_index"], bool)
            or page["next_index"] != cursor + len(page["events"])
            or not 1 <= len(page["events"]) <= min(128, end - cursor)
        ):
            raise ValueError("invalid_event_page")
        events.extend(_bundle(item) for item in page["events"])
        cursor = page["next_index"]
    return events


def _conflict(
    first: dict[str, Any],
    second: dict[str, Any],
    first_events: list[dict[str, Any]] | None = None,
    second_events: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "format": CONFLICT_FORMAT,
        "log_id": first["log_id"],
        "first_checkpoint": first,
        "second_checkpoint": second,
    }
    if first["tree_size"] == second["tree_size"]:
        if first["log_root"] == second["log_root"] and first["map_root"] == second["map_root"]:
            raise ValueError("consistent_checkpoints")
        body["kind"] = "same_size"
        return body
    if first_events is None or second_events is None:
        raise ValueError("peer_history_required")
    small_cp, small_events, large_cp, large_events = (
        (first, first_events, second, second_events)
        if first["tree_size"] < second["tree_size"]
        else (second, second_events, first, first_events)
    )
    _projection(small_events, small_cp)
    _projection(large_events, large_cp)
    different = next(
        (i for i in range(small_cp["tree_size"]) if small_events[i] != large_events[i]),
        None,
    )
    if different is None:
        raise ValueError("consistent_checkpoints")
    body.update(
        {
            "kind": "prefix_conflict",
            "event_index": different,
            "first_event": first_events[different],
            "first_path": inclusion_proof([_canonical(e) for e in first_events], different),
            "second_event": second_events[different],
            "second_path": inclusion_proof([_canonical(e) for e in second_events], different),
        }
    )
    return body


def verify_status_conflict(value: Any, *, trusted_log_did: str) -> bool:
    """Check a compact, offline-verifiable split-view artifact."""
    try:
        item = _bundle(value)
        first = _checked_checkpoint(item["first_checkpoint"], trusted_log_did)
        second = _checked_checkpoint(item["second_checkpoint"], trusted_log_did)
        if item["log_id"] != trusted_log_did or item["format"] != CONFLICT_FORMAT:
            return False
        if item["kind"] == "same_size":
            return (
                set(item) == {"format", "log_id", "kind", "first_checkpoint", "second_checkpoint"}
                and first["tree_size"] == second["tree_size"]
                and (
                    first["log_root"] != second["log_root"]
                    or first["map_root"] != second["map_root"]
                )
            )
        if item["kind"] != "prefix_conflict" or set(item) != {
            "format",
            "log_id",
            "kind",
            "first_checkpoint",
            "second_checkpoint",
            "event_index",
            "first_event",
            "first_path",
            "second_event",
            "second_path",
        }:
            return False
        index = item["event_index"]
        return (
            first["tree_size"] != second["tree_size"]
            and isinstance(index, int)
            and not isinstance(index, bool)
            and 0 <= index < min(first["tree_size"], second["tree_size"])
            and item["first_event"] != item["second_event"]
            and verify_inclusion(
                _canonical(item["first_event"]),
                index=index,
                size=first["tree_size"],
                path=item["first_path"],
                root=first["log_root"],
            )
            and verify_inclusion(
                _canonical(item["second_event"]),
                index=index,
                size=second["tree_size"],
                path=item["second_path"],
                root=second["log_root"],
            )
        )
    except (KeyError, TypeError, ValueError):
        return False


class TaskStatusMonitor:
    """Own a durable checkpoint history and attest only after verified replay."""

    def __init__(self, path: str | Path, *, signer: Signer, trusted_log_did: str):
        pubkey_from_did(signer.did)
        pubkey_from_did(trusted_log_did)
        if signer.did == trusted_log_did:
            # A monitor holding the log's key is the log attesting to itself.
            raise ValueError("monitor_is_log")
        self.path = Path(path).expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.signer = signer
        self.trusted_log_did = trusted_log_did
        connection = self._connection()
        try:
            if connection.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower() != "wal":
                raise ValueError("monitor_wal_unavailable")
        finally:
            connection.close()
        with self._transaction(write=True) as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS monitor_meta (singleton INTEGER PRIMARY KEY "
                "CHECK(singleton=1), log_id TEXT NOT NULL, monitor_did TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS monitor_events (event_index INTEGER PRIMARY KEY, "
                "event_json BLOB NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS monitor_checkpoints (id INTEGER PRIMARY KEY, "
                "checkpoint_digest TEXT NOT NULL UNIQUE, checkpoint_json BLOB NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS monitor_attestations ("
                "checkpoint_digest TEXT PRIMARY KEY, "
                "attestation_json BLOB NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS monitor_conflicts (conflict_digest TEXT PRIMARY KEY, "
                "conflict_json BLOB NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS monitor_health (singleton INTEGER PRIMARY KEY "
                "CHECK(singleton=1), state TEXT NOT NULL, reason TEXT NOT NULL)"
            )
            connection.execute(
                "INSERT OR IGNORE INTO monitor_meta VALUES (1, ?, ?)",
                (trusted_log_did, signer.did),
            )
            row = connection.execute(
                "SELECT log_id, monitor_did FROM monitor_meta WHERE singleton=1"
            ).fetchone()
            if row != (trusted_log_did, signer.did):
                raise ValueError("monitor_identity_mismatch")
            connection.execute(
                "INSERT OR IGNORE INTO monitor_health VALUES (1, 'syncing', 'no_checkpoint')"
            )
        self.audit_storage()

    def _connection(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        connection.execute("PRAGMA synchronous=FULL")
        return connection

    @contextmanager
    def _transaction(self, *, write: bool) -> Iterator[sqlite3.Connection]:
        connection = self._connection()
        try:
            connection.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            try:
                yield connection
            except BaseException:
                # SQLite may already have ended the transaction; the first error is
                # the one to report.
                with suppress(sqlite3.Error):
                    connection.execute("ROLLBACK")
                raise
            connection.execute("COMMIT")
        finally:
            connection.close()

    def _held(
        self, connection: sqlite3.Connection
    ) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        row = connection.execute(
            "SELECT checkpoint_json FROM monitor_checkpoints ORDER BY id DESC LIMIT 1"
        ).fetchone()
        checkpoint = _bundle(row[0]) if row else None
        events = [
            _bundle(encoded)
            for (encoded,) in connection.execute(
                "SELECT event_json FROM monitor_events ORDER BY event_index"
            )
        ]
        return checkpoint, events

    def audit_storage(self) -> None:
        with self._transaction(write=False) as connection:
            if connection.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise ValueError("monitor_storage_corrupt")
            checkpoint, events = self._held(connection)
            if checkpoint is None and events:
                raise ValueError("monitor_storage_corrupt")
            for index, (stored_index, encoded) in enumerate(
                connection.execute(
                    "SELECT event_index, event_json FROM monitor_events ORDER BY event_index"
                )
            ):
                if stored_index != index or _canonical(events[index]) != encoded:
                    raise ValueError("monitor_storage_corrupt")
            for (encoded,) in connection.execute("SELECT conflict_json FROM monitor_conflicts"):
                if not verify_status_conflict(encoded, trusted_log_did=self.trusted_log_did):
                    raise ValueError("monitor_storage_corrupt")
            checkpoints: dict[str, dict[str, Any]] = {}
            projections: dict[int, tuple[str, int, str]] = {}
            previous_size = 0
            previous_time: datetime | None = None
            for digest, encoded in connection.execute(
                "SELECT checkpoint_digest, checkpoint_json FROM monitor_checkpoints ORDER BY id"
            ):
                historical = _checked_checkpoint(encoded, self.trusted_log_did)
                observed = rfc3339(historical["observed_at"])
                if (
                    encoded != _canonical(historical)
                    or digest != _hash(encoded)
                    or historical["tree_size"] < previous_size
                    or (previous_time is not None and observed < previous_time)
                ):
                    raise ValueError("monitor_storage_corrupt")
                size = historical["tree_size"]
                if size not in projections:
                    _projection(events[:size], historical)
                    projections[size] = (
                        historical["log_root"],
                        historical["map_size"],
                        historical["map_root"],
                    )
                elif (
                    historical["log_root"],
                    historical["map_size"],
                    historical["map_root"],
                ) != projections[size]:
                    raise ValueError("checkpoint_projection_mismatch")
                checkpoints[digest] = historical
                previous_size, previous_time = historical["tree_size"], observed
            for digest, encoded in connection.execute(
                "SELECT checkpoint_digest, attestation_json FROM monitor_attestations"
            ):
                attestation = _bundle(encoded)
                if (
                    digest not in checkpoints
                    or encoded != _canonical(attestation)
                    or set(attestation)
                    != {"format", "checkpoint_digest", "monitor_did", "signature"}
                    or attestation["format"] != MONITOR_FORMAT
                    or attestation["checkpoint_digest"] != digest
                    or attestation["monitor_did"] != self.signer.did
                    or not _verify_signed(attestation, self.signer.did, _MONITOR_DOMAIN)
                ):
                    raise ValueError("monitor_storage_corrupt")

    def status(self) -> dict[str, Any]:
        with self._transaction(write=False) as connection:
            state, reason = connection.execute(
                "SELECT state, reason FROM monitor_health WHERE singleton=1"
            ).fetchone()
            checkpoint, _ = self._held(connection)
            return {
                "state": state,
                "reason": reason,
                "checkpoint_digest": _hash(_canonical(checkpoint)) if checkpoint else None,
                "tree_size": checkpoint["tree_size"] if checkpoint else 0,
            }

    def _health(self, state: str, reason: str) -> None:
        with self._transaction(write=True) as connection:
            current = connection.execute(
                "SELECT state FROM monitor_health WHERE singleton=1"
            ).fetchone()[0]
            if current != "forked":
                connection.execute(
                    "UPDATE monitor_health SET state=?, reason=? WHERE singleton=1", (state, reason)
                )

    def _record_conflict(self, evidence: dict[str, Any]) -> None:
        if not verify_status_conflict(evidence, trusted_log_did=self.trusted_log_did):
            raise ValueError("invalid_conflict_evidence")
        encoded = _canonical(evidence)
        with self._transaction(write=True) as connection:
            connection.execute(
                "INSERT OR IGNORE INTO monitor_conflicts VALUES (?, ?)", (_hash(encoded), encoded)
            )
            connection.execute(
                "UPDATE monitor_health SET state='forked', reason='fork_detected' WHERE singleton=1"
            )

    def conflicts(self) -> list[dict[str, Any]]:
        with self._transaction(write=False) as connection:
            return [
                _bundle(encoded)
                for (encoded,) in connection.execute(
                    "SELECT conflict_json FROM monitor_conflicts ORDER BY rowid"
                )
            ]

    def attestation(self, checkpoint_digest: str) -> dict[str, Any] | None:
        with self._transaction(write=False) as connection:
            row = connection.execute(
                "SELECT attestation_json FROM monitor_attestations WHERE checkpoint_digest=?",
                (checkpoint_digest,),
            ).fetchone()
            return _bundle(row[0]) if row else None

    def publications(self) -> list[dict[str, Any]]:
        """Return signed checkpoint and attestation pairs held by this monitor."""
        with self._transaction(write=False) as connection:
            return [
                {
                    "format": "arp.task-status-publication/0.1",
                    "checkpoint": _bundle(checkpoint),
                    "attestation": _bundle(attestation),
                }
                for checkpoint, attestation in connection.execute(
                    "SELECT c.checkpoint_json, a.attestation_json "
                    "FROM monitor_checkpoints c JOIN monitor_attestations a "
                    "ON a.checkpoint_digest=c.checkpoint_digest ORDER BY c.id"
                )
            ]

    def sync(
        self,
        feed: StatusFeed,
        *,
        checked_at: datetime | None = None,
        max_checkpoint_age_seconds: int = 300,
        peer_feed: StatusFeed | None = None,
        require_peer: bool = False,
    ) -> dict[str, Any]:
        """Fetch, replay, durably accept, then sign one checkpoint."""
        if (
            not isinstance(max_checkpoint_age_seconds, int)
            or isinstance(max_checkpoint_age_seconds, bool)
            or max_checkpoint_age_seconds < 0
        ):
            raise ValueError("invalid_checkpoint_window")
        now = checked_at or datetime.now(UTC)
        if not isinstance(now, datetime) or now.utcoffset() is None:
            raise ValueError("invalid_check_time")
        try:
            if self.status()["state"] == "forked":
                raise ValueError("forked_monitor")
            supplied = feed.latest_checkpoint()
            if supplied is None:
                raise ValueError("checkpoint_unavailable")
            candidate = _checked_checkpoint(supplied, self.trusted_log_did)
            observed = rfc3339(candidate["observed_at"])
            if observed > now + timedelta(seconds=300):
                raise ValueError("future_checkpoint")
            if now - observed > timedelta(seconds=max_checkpoint_age_seconds):
                raise ValueError("stale_checkpoint")
            with self._transaction(write=False) as connection:
                prior, held_events = self._held(connection)
            if prior is not None:
                if candidate["tree_size"] < prior["tree_size"] or observed < rfc3339(
                    prior["observed_at"]
                ):
                    raise ValueError("checkpoint_regression")
                if candidate["tree_size"] == prior["tree_size"] and (
                    candidate["log_root"] != prior["log_root"]
                    or candidate["map_root"] != prior["map_root"]
                ):
                    self._record_conflict(_conflict(prior, candidate))
                    raise ValueError("fork_detected")
            delta = _fetch_events(feed, candidate, len(held_events))
            events = [*held_events, *delta]
            try:
                _projection(events, candidate)
            except ValueError:
                if prior is not None and candidate["tree_size"] > prior["tree_size"]:
                    alternate = _fetch_events(feed, candidate, 0)
                    _projection(alternate, candidate)
                    try:
                        evidence = _conflict(prior, candidate, held_events, alternate)
                    except ValueError as exc:
                        if str(exc) != "consistent_checkpoints":
                            raise
                    else:
                        self._record_conflict(evidence)
                        raise ValueError("fork_detected") from None
                raise
            digest = _hash(_canonical(candidate))
            with self._transaction(write=True) as connection:
                current, _ = self._held(connection)
                if (current is None) != (prior is None) or (
                    current is not None
                    and prior is not None
                    and _hash(_canonical(current)) != _hash(_canonical(prior))
                ):
                    raise ValueError("concurrent_sync")
                for event in delta:
                    connection.execute(
                        "INSERT INTO monitor_events VALUES (?, ?)",
                        (event["event_index"], _canonical(event)),
                    )
                if current is None or digest != _hash(_canonical(current)):
                    connection.execute(
                        "INSERT INTO monitor_checkpoints(checkpoint_digest, checkpoint_json) "
                        "VALUES (?, ?)",
                        (digest, _canonical(candidate)),
                    )
                connection.execute(
                    "UPDATE monitor_health SET state='syncing', "
                    "reason='verified_pending_attestation' WHERE singleton=1"
                )
            if require_peer:
                if peer_feed is None:
                    raise ValueError("peer_feed_required")
                peer_checkpoint = peer_feed.latest_checkpoint()
                if peer_checkpoint is None:
                    raise ValueError("peer_checkpoint_unavailable")
                comparison = self.compare_peer(peer_checkpoint, peer_feed)
                if comparison != "consistent":
                    raise ValueError(
                        "fork_detected" if comparison == "forked" else "peer_comparison_unresolved"
                    )
            existing = self.attestation(digest)
            if existing is not None:
                if not _verify_signed(existing, self.signer.did, _MONITOR_DOMAIN):
                    raise ValueError("invalid_stored_attestation")
                self._health("healthy", "verified")
                return existing
            body = {
                "format": MONITOR_FORMAT,
                "checkpoint_digest": digest,
                "monitor_did": self.signer.did,
            }
            signed = _sign(body, self.signer, _MONITOR_DOMAIN)
            if not _verify_signed(signed, self.signer.did, _MONITOR_DOMAIN):
                raise ValueError("invalid_monitor_signature")
            with self._transaction(write=True) as connection:
                connection.execute(
                    "INSERT OR IGNORE INTO monitor_attestations VALUES (?, ?)",
                    (digest, _canonical(signed)),
                )
            self._health("healthy", "verified")
            return signed
        except Exception as exc:
            # Only a code is kept. Text from a parser, or relayed by the feed, is not.
            self._health("degraded", reason_code(exc, "monitor_error"))
            raise

    def compare_peer(self, peer_checkpoint: Any, peer_feed: StatusFeed | None = None) -> str:
        """Compare one peer-held operator checkpoint; persist a proven fork."""
        candidate = _checked_checkpoint(peer_checkpoint, self.trusted_log_did)
        with self._transaction(write=False) as connection:
            held, events = self._held(connection)
        if held is None:
            return "unresolved"
        if candidate["tree_size"] == held["tree_size"]:
            if (
                candidate["log_root"] == held["log_root"]
                and candidate["map_root"] == held["map_root"]
            ):
                return "consistent"
            self._record_conflict(_conflict(held, candidate))
            return "forked"
        if peer_feed is None:
            return "unresolved"
        peer_events = _fetch_events(peer_feed, candidate, 0)
        _projection(peer_events, candidate)
        try:
            evidence = _conflict(held, candidate, events, peer_events)
        except ValueError as exc:
            if str(exc) == "consistent_checkpoints":
                return "consistent"
            raise
        self._record_conflict(evidence)
        return "forked"

    def latest_checkpoint(self) -> dict[str, Any] | None:
        with self._transaction(write=False) as connection:
            checkpoint, _ = self._held(connection)
            return checkpoint

    def checkpoint_by_digest(self, checkpoint_digest: str) -> dict[str, Any] | None:
        with self._transaction(write=False) as connection:
            for (encoded,) in connection.execute("SELECT checkpoint_json FROM monitor_checkpoints"):
                if _hash(encoded) == checkpoint_digest:
                    return _bundle(encoded)
        return None

    def event_page(self, checkpoint_digest: str, start: int, limit: int) -> dict[str, Any]:
        if (
            not isinstance(start, int)
            or isinstance(start, bool)
            or start < 0
            or not isinstance(limit, int)
            or isinstance(limit, bool)
            or not 1 <= limit <= 256
        ):
            raise ValueError("invalid_event_range")
        with self._transaction(write=False) as connection:
            row = connection.execute(
                "SELECT checkpoint_json FROM monitor_checkpoints WHERE checkpoint_digest=?",
                (checkpoint_digest,),
            ).fetchone()
            if row is None:
                raise ValueError("checkpoint_unavailable")
            checkpoint = _bundle(row[0])
            size = cast(int, checkpoint["tree_size"])
            if start > size:
                raise ValueError("invalid_event_range")
            end = min(size, start + limit)
            events = [
                _bundle(encoded)
                for (encoded,) in connection.execute(
                    "SELECT event_json FROM monitor_events WHERE event_index>=? AND event_index<? "
                    "ORDER BY event_index",
                    (start, end),
                )
            ]
            if len(events) != end - start:
                raise ValueError("monitor_storage_gap")
            return _fit_page(
                {
                    "format": PAGE_FORMAT,
                    "checkpoint_digest": checkpoint_digest,
                    "start": start,
                    "next_index": end,
                    "tree_size": size,
                    "events": events,
                }
            )
