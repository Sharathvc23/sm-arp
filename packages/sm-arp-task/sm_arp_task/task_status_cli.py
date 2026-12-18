"""Run the read-only status feed and an independently stored monitor."""

from __future__ import annotations

import argparse
import json
import stat
import sys
import time
from pathlib import Path

from sm_arp.identity import Identity

from .task_status_feed import (
    SqliteTaskMonitorFeed,
    SqliteTaskStatusFeed,
    StatusFeedClient,
    status_feed_server,
)
from .task_status_monitor import TaskStatusMonitor, verify_status_conflict
from .task_status_publication import publish_status_evidence, verify_status_publication
from .task_support import reason_code


def _secret(path: Path) -> bytes:
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise ValueError("secret_file_permissions")
    return path.read_bytes()


def _signer(path: Path) -> Identity:
    raw = _secret(path)
    if len(raw) != 32:
        try:
            raw = bytes.fromhex(raw.strip().decode("ascii"))
        except (UnicodeError, ValueError) as exc:
            raise ValueError("invalid_seed_file") from exc
    return Identity.from_seed(raw)


def _token(path: Path) -> str:
    try:
        token = _secret(path).strip().decode("utf-8")
    except UnicodeError as exc:
        raise ValueError("invalid_token_file") from exc
    if len(token) < 16:
        raise ValueError("invalid_token_file")
    return token


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="arp-status")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("feed", "peer-feed"):
        command = commands.add_parser(name)
        command.add_argument("--db", type=Path, required=True)
        command.add_argument("--log-did", required=True)
        command.add_argument("--token-file", type=Path, required=True)
        command.add_argument("--host", default="127.0.0.1")
        command.add_argument("--port", type=int, default=8765)
    monitor = commands.add_parser("monitor")
    monitor.add_argument("--db", type=Path, required=True)
    monitor.add_argument("--log-did", required=True)
    monitor.add_argument("--seed-file", type=Path, required=True)
    monitor.add_argument("--feed-url", required=True)
    monitor.add_argument("--token-file", type=Path, required=True)
    monitor.add_argument("--peer-url")
    monitor.add_argument("--peer-token-file", type=Path)
    monitor.add_argument("--require-peer", action="store_true")
    monitor.add_argument("--max-age-seconds", type=int, default=300)
    monitor.add_argument("--interval-seconds", type=float)
    monitor.add_argument("--publish-dir", type=Path)
    publish = commands.add_parser("publish")
    publish.add_argument("--db", type=Path, required=True)
    publish.add_argument("--log-did", required=True)
    publish.add_argument("--seed-file", type=Path, required=True)
    publish.add_argument("--out-dir", type=Path, required=True)
    verify = commands.add_parser("verify-conflict")
    verify.add_argument("--log-did", required=True)
    verify.add_argument("--file", type=Path, required=True)
    verify_publication = commands.add_parser("verify-publication")
    verify_publication.add_argument("--log-did", required=True)
    verify_publication.add_argument("--monitor-did", required=True)
    verify_publication.add_argument("--file", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command in ("feed", "peer-feed"):
            feed = (
                SqliteTaskStatusFeed(args.db, trusted_log_did=args.log_did)
                if args.command == "feed"
                else SqliteTaskMonitorFeed(args.db, trusted_log_did=args.log_did)
            )
            server = status_feed_server(
                feed, token=_token(args.token_file), host=args.host, port=args.port
            )
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                server.server_close()
            return 0
        if args.command == "verify-conflict":
            with args.file.open("rb") as source_file:
                evidence = source_file.read(1_048_577)
            valid = verify_status_conflict(evidence, trusted_log_did=args.log_did)
            print(json.dumps({"valid": valid}, sort_keys=True))
            return 0 if valid else 2
        if args.command == "verify-publication":
            with args.file.open("rb") as source_file:
                encoded = source_file.read(1_048_577)
            valid = verify_status_publication(
                encoded,
                trusted_log_did=args.log_did,
                trusted_monitor_did=args.monitor_did,
            )
            print(json.dumps({"valid": valid}, sort_keys=True))
            return 0 if valid else 2
        if args.command == "publish":
            if not args.db.is_file():
                raise ValueError("monitor_database_unavailable")
            stored = TaskStatusMonitor(
                args.db, signer=_signer(args.seed_file), trusted_log_did=args.log_did
            )
            print(json.dumps(publish_status_evidence(stored, args.out_dir), sort_keys=True))
            return 0
        if args.peer_url and not args.peer_token_file:
            raise ValueError("peer_token_file_required")
        if args.require_peer and not args.peer_url:
            raise ValueError("peer_feed_required")
        if args.interval_seconds is not None and args.interval_seconds <= 0:
            raise ValueError("invalid_interval")
        monitor = TaskStatusMonitor(
            args.db, signer=_signer(args.seed_file), trusted_log_did=args.log_did
        )
        if args.publish_dir is not None:
            publish_status_evidence(monitor, args.publish_dir)
        source = StatusFeedClient(args.feed_url, token=_token(args.token_file))
        peer = (
            StatusFeedClient(args.peer_url, token=_token(args.peer_token_file))
            if args.peer_url and args.peer_token_file
            else None
        )
        while True:
            try:
                attestation = monitor.sync(
                    source,
                    max_checkpoint_age_seconds=args.max_age_seconds,
                    peer_feed=peer,
                    require_peer=args.require_peer,
                )
                publication = None
                if args.publish_dir is not None:
                    try:
                        publication = publish_status_evidence(monitor, args.publish_dir)
                    except (OSError, ValueError) as exc:
                        print(
                            json.dumps(
                                {"status": monitor.status(), "publication_error": str(exc)},
                                sort_keys=True,
                            ),
                            file=sys.stderr,
                        )
                        return 2
                print(
                    json.dumps(
                        {
                            "status": monitor.status(),
                            "attestation": attestation,
                            "publication": publication,
                        },
                        sort_keys=True,
                    )
                )
            except Exception as exc:
                if args.publish_dir is not None:
                    try:
                        publish_status_evidence(monitor, args.publish_dir)
                    except (OSError, ValueError) as publication_exc:
                        print(
                            json.dumps(
                                {
                                    "status": monitor.status(),
                                    "publication_error": str(publication_exc),
                                },
                                sort_keys=True,
                            ),
                            file=sys.stderr,
                        )
                        return 2
                print(
                    json.dumps(
                        {"status": monitor.status(), "error": reason_code(exc, "monitor_error")},
                        sort_keys=True,
                    ),
                    file=sys.stderr,
                )
                if args.interval_seconds is None or monitor.status()["state"] == "forked":
                    return 2
            if args.interval_seconds is None:
                return 0
            time.sleep(args.interval_seconds)
    except (OSError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
