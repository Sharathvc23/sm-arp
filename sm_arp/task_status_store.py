"""Durable, single-file reference producer for task-status/0.1 checkpoints.

SQLite serializes registrations and checkpoint issuance. The wire objects are
identical to the in-memory producer; external monitors still supply the trust
needed to detect a log operator rewriting or hiding history.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, cast

from .identity import Signer, pubkey_from_did
from .interop.agent_receipts import GrantResolver, KeyBindings
from .receipts import chain_link, now_iso
from .task_status import (
    _CHECKPOINT_DOMAIN,
    CHECKPOINT_FORMAT,
    PROOF_FORMAT,
    REGISTRATION_POLICY,
    _bundle,
    _canonical,
    _checkpoint_body,
    _hash,
    _map_values,
    _prepare_registration,
    _record_digests,
    _sign,
    _verify_signed,
    _views,
    inclusion_proof,
    merkle_root,
)
from .timestamps import rfc3339


class SqliteTaskStatusLog:
    """Persist original bundles, append-only events, latest pointers and checkpoints.

    Each operation opens its own connection. ``BEGIN IMMEDIATE`` makes competing
    writers check the same latest view they update, including across processes.
    This reference recomputes Merkle paths from a database snapshot, so it is
    not a high-throughput service or a substitute for an external monitor.
    """

    def __init__(self, path: str | Path, signer: Signer):
        pubkey_from_did(signer.did)
        self.signer = signer
        self.path = Path(path).expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = self._connection()
        try:
            mode = connection.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            if mode.lower() != "wal":
                raise ValueError("status_wal_unavailable")
        finally:
            connection.close()
        with self._transaction(write=True) as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS status_meta ("
                "singleton INTEGER PRIMARY KEY CHECK(singleton=1), "
                "schema_version INTEGER NOT NULL, log_id TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS status_events ("
                "event_index INTEGER PRIMARY KEY CHECK(event_index>=0), "
                "agreement TEXT NOT NULL, event_json BLOB NOT NULL, bundle_json BLOB NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS status_latest ("
                "agreement TEXT PRIMARY KEY, "
                "event_index INTEGER NOT NULL REFERENCES status_events(event_index))"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS status_checkpoints ("
                "checkpoint_id INTEGER PRIMARY KEY, tree_size INTEGER NOT NULL, "
                "observed_at TEXT NOT NULL, checkpoint_json BLOB NOT NULL, "
                "UNIQUE(tree_size, observed_at))"
            )
            for table in ("status_events", "status_checkpoints"):
                connection.execute(
                    f"CREATE TRIGGER IF NOT EXISTS {table}_no_update "
                    f"BEFORE UPDATE ON {table} BEGIN SELECT RAISE(ABORT, 'append_only'); END"
                )
                connection.execute(
                    f"CREATE TRIGGER IF NOT EXISTS {table}_no_delete "
                    f"BEFORE DELETE ON {table} BEGIN SELECT RAISE(ABORT, 'append_only'); END"
                )
            connection.execute(
                "CREATE TRIGGER IF NOT EXISTS status_meta_no_update "
                "BEFORE UPDATE ON status_meta BEGIN SELECT RAISE(ABORT, 'append_only'); END"
            )
            connection.execute(
                "CREATE TRIGGER IF NOT EXISTS status_meta_no_delete "
                "BEFORE DELETE ON status_meta BEGIN SELECT RAISE(ABORT, 'append_only'); END"
            )
            connection.execute("INSERT OR IGNORE INTO status_meta VALUES (1, 1, ?)", (signer.did,))
            row = connection.execute(
                "SELECT schema_version, log_id FROM status_meta WHERE singleton=1"
            ).fetchone()
            if row is None or row[0] != 1 or row[1] != signer.did:
                raise ValueError("status_log_identity_mismatch")
        self.audit_storage()

    def _connection(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        connection.execute("PRAGMA foreign_keys=ON")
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
                connection.execute("ROLLBACK")
                raise
            connection.execute("COMMIT")
        finally:
            connection.close()

    def _snapshot(
        self, connection: sqlite3.Connection
    ) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
        rows = connection.execute(
            "SELECT event_index, agreement, event_json FROM status_events ORDER BY event_index"
        ).fetchall()
        events: list[dict[str, Any]] = []
        for expected, (index, agreement, encoded) in enumerate(rows):
            if index != expected:
                raise ValueError("status_storage_gap")
            event = _bundle(encoded)
            if event.get("agreement") != agreement or _canonical(event) != encoded:
                raise ValueError("status_storage_corrupt")
            events.append(event)
        views = _views(events)
        held = dict(connection.execute("SELECT agreement, event_index FROM status_latest"))
        if held != {key: value["event_index"] for key, value in views.items()}:
            raise ValueError("status_latest_mismatch")
        return events, views

    def audit_storage(self) -> None:
        """Check persisted bundle commitments, map projection and signed checkpoints."""
        with self._transaction(write=False) as connection:
            if (
                connection.execute("PRAGMA quick_check").fetchone()[0] != "ok"
                or connection.execute("PRAGMA foreign_key_check").fetchone() is not None
            ):
                raise ValueError("status_storage_corrupt")
            events, _ = self._snapshot(connection)
            rows = connection.execute(
                "SELECT event_index, bundle_json FROM status_events ORDER BY event_index"
            ).fetchall()
            for index, encoded in rows:
                bundle = _bundle(encoded)
                event = events[index]
                if (
                    _canonical(bundle) != encoded
                    or _hash(encoded) != event["bundle_digest"]
                    or chain_link(bundle["agreement"]) != event["agreement"]
                    or _record_digests(bundle) != event["record_digests"]
                ):
                    raise ValueError("status_bundle_mismatch")
            previous_size, previous_time = 0, None
            for (encoded,) in connection.execute(
                "SELECT checkpoint_json FROM status_checkpoints ORDER BY checkpoint_id"
            ):
                checkpoint = _bundle(encoded)
                _checkpoint_body(checkpoint)
                if not _verify_signed(checkpoint, self.signer.did, _CHECKPOINT_DOMAIN):
                    raise ValueError("status_checkpoint_signature")
                size, observed = checkpoint["tree_size"], rfc3339(checkpoint["observed_at"])
                if (
                    size < previous_size
                    or size > len(events)
                    or (previous_time is not None and observed < previous_time)
                ):
                    raise ValueError("status_checkpoint_regression")
                previous_size, previous_time = size, observed
            latest = connection.execute(
                "SELECT checkpoint_json FROM status_checkpoints ORDER BY checkpoint_id DESC LIMIT 1"
            ).fetchone()
            if latest is not None:
                checkpoint = _bundle(latest[0])
                prefix = events[: checkpoint["tree_size"]]
                _, mapped = _map_values(_views(prefix))
                if (
                    checkpoint["log_root"]
                    != "sha256:" + merkle_root([_canonical(event) for event in prefix]).hex()
                    or checkpoint["map_size"] != len(mapped)
                    or checkpoint["map_root"] != "sha256:" + merkle_root(mapped).hex()
                ):
                    raise ValueError("status_checkpoint_projection")

    def register_bundle(
        self,
        bundle: Any,
        *,
        foreign_keys: KeyBindings | None = None,
        foreign_grant_resolver: GrantResolver | None = None,
    ) -> int:
        """Atomically register a valid bundle, or return its existing event index."""
        agreement, record_digests, encoded = _prepare_registration(
            bundle, foreign_keys=foreign_keys, foreign_grant_resolver=foreign_grant_resolver
        )
        bundle_digest = _hash(encoded)
        with self._transaction(write=True) as connection:
            row = connection.execute(
                "SELECT e.event_json FROM status_latest l JOIN status_events e "
                "ON e.event_index=l.event_index WHERE l.agreement=?",
                (agreement,),
            ).fetchone()
            if row is not None:
                prior = _bundle(row[0])
                if prior["bundle_digest"] == bundle_digest:
                    return cast(int, prior["event_index"])
                if not set(prior["record_digests"]) <= set(record_digests):
                    raise ValueError("omitted_registered_record")
            index = cast(
                int, connection.execute("SELECT COUNT(*) FROM status_events").fetchone()[0]
            )
            event = {
                "agreement": agreement,
                "bundle_digest": bundle_digest,
                "record_digests": record_digests,
                "event_index": index,
            }
            connection.execute(
                "INSERT INTO status_events VALUES (?, ?, ?, ?)",
                (index, agreement, _canonical(event), encoded),
            )
            connection.execute(
                "INSERT INTO status_latest VALUES (?, ?) "
                "ON CONFLICT(agreement) DO UPDATE SET event_index=excluded.event_index",
                (agreement, index),
            )
            return index

    def _checkpoint(
        self,
        connection: sqlite3.Connection,
        events: list[dict[str, Any]],
        views: dict[str, dict[str, Any]],
        observed_at: str | None,
    ) -> dict[str, Any]:
        if not events:
            raise ValueError("empty_log")
        instant = observed_at or now_iso()
        observed = rfc3339(instant)
        _, mapped = _map_values(views)
        body = {
            "format": CHECKPOINT_FORMAT,
            "log_id": self.signer.did,
            "policy": REGISTRATION_POLICY,
            "tree_size": len(events),
            "log_root": "sha256:" + merkle_root([_canonical(event) for event in events]).hex(),
            "map_size": len(mapped),
            "map_root": "sha256:" + merkle_root(mapped).hex(),
            "observed_at": instant,
        }
        last = connection.execute(
            "SELECT checkpoint_json FROM status_checkpoints ORDER BY checkpoint_id DESC LIMIT 1"
        ).fetchone()
        if last is not None:
            previous = _bundle(last[0])
            _checkpoint_body(previous)
            if not _verify_signed(previous, self.signer.did, _CHECKPOINT_DOMAIN):
                raise ValueError("status_checkpoint_signature")
            if previous["tree_size"] > len(events) or rfc3339(previous["observed_at"]) > observed:
                raise ValueError("status_checkpoint_regression")
            if previous["tree_size"] == len(events) and previous["observed_at"] == instant:
                if {key: value for key, value in previous.items() if key != "signature"} != body:
                    raise ValueError("status_checkpoint_projection")
                return previous
        signed = _sign(body, self.signer, _CHECKPOINT_DOMAIN)
        connection.execute(
            "INSERT INTO status_checkpoints(tree_size, observed_at, checkpoint_json) "
            "VALUES (?, ?, ?)",
            (len(events), instant, _canonical(signed)),
        )
        return signed

    def checkpoint(self, *, observed_at: str | None = None) -> dict[str, Any]:
        with self._transaction(write=True) as connection:
            events, views = self._snapshot(connection)
            return self._checkpoint(connection, events, views, observed_at)

    def prove(self, agreement: str, *, observed_at: str | None = None) -> dict[str, Any]:
        """Sign and persist a checkpoint, then build both paths from that snapshot."""
        with self._transaction(write=True) as connection:
            events, views = self._snapshot(connection)
            if agreement not in views:
                raise ValueError("task_not_registered")
            checkpoint = self._checkpoint(connection, events, views, observed_at)
            keys, mapped = _map_values(views)
            view = views[agreement]
            encoded_events = [_canonical(event) for event in events]
            return {
                "format": PROOF_FORMAT,
                "checkpoint": checkpoint,
                "view": view,
                "event_path": inclusion_proof(encoded_events, view["event_index"]),
                "map_index": keys.index(agreement),
                "map_path": inclusion_proof(mapped, keys.index(agreement)),
                "monitors": [],
            }

    def events(self) -> list[dict[str, Any]]:
        with self._transaction(write=False) as connection:
            events, _ = self._snapshot(connection)
            return events

    def bundle_at(self, event_index: int) -> dict[str, Any] | None:
        """Retrieve the complete signed bundle retained for one event."""
        with self._transaction(write=False) as connection:
            row = connection.execute(
                "SELECT bundle_json FROM status_events WHERE event_index=?", (event_index,)
            ).fetchone()
            return _bundle(row[0]) if row is not None else None
