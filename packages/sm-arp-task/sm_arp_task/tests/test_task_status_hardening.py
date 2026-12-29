"""Failure cases a review of the durable status producer, monitor and feed found."""

from __future__ import annotations

import copy
import json
import socket
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, cast

import pytest
from sm_arp_task.bounded_json import MAX_BYTES, loads
from sm_arp_task.task_acceptance import (
    artifact,
    create_agreement,
    digest,
    export_bundle,
    issue_decision,
    record_delivery,
    verify_exchange,
)
from sm_arp_task.task_evaluator import POLICY_FORMAT, verify_evaluations
from sm_arp_task.task_status import (
    _CHECKPOINT_DOMAIN,
    TaskStatusLog,
    _canonical,
    _hash,
    _sign,
    audit_and_witness,
    inclusion_proof,
    merkle_root,
    verify_inclusion,
)
from sm_arp_task.task_status_cli import main as status_cli
from sm_arp_task.task_status_feed import (
    SqliteTaskMonitorFeed,
    SqliteTaskStatusFeed,
    StatusFeed,
    StatusFeedClient,
    status_feed_server,
)
from sm_arp_task.task_status_monitor import PAGE_FORMAT, TaskStatusMonitor, _fetch_events
from sm_arp_task.task_status_registration import (
    sign_registration,
    verify_registration,
    verify_registration_challenge,
)
from sm_arp_task.task_status_store import MAX_FUTURE_SECONDS, SqliteTaskStatusLog

from sm_arp import (
    Identity,
    attach_witness,
    build_action,
    chain_link,
    issue_receipt,
    witness_receipt,
)

REQUESTER = Identity.from_seed(b"r" * 32)
PROVIDER = Identity.from_seed(b"p" * 32)
LOG = Identity.from_seed(b"l" * 32)
MONITOR = Identity.from_seed(b"m" * 32)
AT = "2026-12-11T00:00:00Z"
DATA = b"verified artifact\n"
TOKEN = "t" * 32
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def respelled(signature: str) -> str:
    return signature[:-3] + ALPHABET[ALPHABET.index(signature[-3]) ^ 1] + "=="


def stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def exchange(task_id: str = "task-1", notes: Any = None) -> dict[str, Any]:
    scope: dict[str, Any] = {
        "granted_to_did": REQUESTER.did,
        "granted_scope": ["commitment_entered", "attestation_issued"],
        "grant_expires_at": "2027-01-01T00:00:00Z",
    }
    if notes is not None:
        scope["notes"] = notes
    grant = issue_receipt(
        REQUESTER,
        principal_did=REQUESTER.did,
        version="arp/0.2",
        issued_at=AT,
        action=build_action(
            category="authority_granted",
            human_summary="Grant task authority.",
            machine_payload=scope,
        ),
    )
    agreement = create_agreement(
        REQUESTER,
        principal_did=REQUESTER.did,
        provider_did=PROVIDER.did,
        provider_principal_did=PROVIDER.did,
        task_id=task_id,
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
    return export_bundle(agreement, deliveries=[delivery], decisions=[decision], grants=[grant])


@contextmanager
def serving(handler: type[BaseHTTPRequestHandler]) -> Iterator[str]:
    server = HTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


class Quiet(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def reply(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


# ── A registered bundle can always be read back ─────────────────────────────


def oversized_once_canonical() -> str:
    """A valid exchange under the wire limit whose canonical form is over it.

    ``1e-06`` is five bytes as sent and eight (``0.000001``) in canonical JSON.
    """
    numbers = [1e-06] * 1500
    compact = json.dumps(exchange(notes={"n": numbers, "pad": ""}), separators=(",", ":"))
    padding = MAX_BYTES - len(compact.encode()) - 2000
    with pytest.MonkeyPatch.context() as patched:  # the SDK itself no longer writes one
        patched.setattr("sm_arp_task.bounded_json.MAX_BYTES", 2 * MAX_BYTES)
        bundle = exchange(notes={"n": numbers, "pad": "x" * padding})
        raw = json.dumps(bundle, separators=(",", ":"))
        canonical = _canonical(bundle)
    assert len(raw.encode()) <= MAX_BYTES < len(canonical)
    return raw


def test_bundle_that_outgrows_the_limit_when_canonical_is_not_registered(tmp_path: Path) -> None:
    raw = oversized_once_canonical()
    parsed = json.loads(raw)
    # The limit is on the canonical text, for whoever reads it (as in Node).
    verdict = verify_exchange(
        raw,
        expected_agreement=chain_link(parsed["agreement"]),
        expected_delivery=chain_link(parsed["deliveries"][0]),
        artifacts={digest(DATA): DATA},
    )
    assert not verdict.ok and "json_limit" in verdict.reason, verdict
    path = tmp_path / "status.sqlite"
    durable = SqliteTaskStatusLog(path, LOG)
    ordinary = exchange("task-ok")
    assert durable.register_bundle(ordinary) == 0
    for producer in (durable, TaskStatusLog(LOG)):
        with pytest.raises(ValueError, match=r"^json_limit$"):
            producer.register_bundle(raw)
    with pytest.raises(ValueError, match=r"^json_limit$"):
        durable.register_with_ack(raw, inclusion_deadline="2027-01-01T00:00:00Z")
    # Nothing was stored, so the log still opens and serves what it holds.
    reopened = SqliteTaskStatusLog(path, LOG)
    assert len(reopened.events()) == 1
    assert reopened.bundle_at(0) == ordinary


# ── Checkpoint time ─────────────────────────────────────────────────────────


def test_durable_log_refuses_a_checkpoint_dated_ahead_of_its_clock(tmp_path: Path) -> None:
    durable = SqliteTaskStatusLog(tmp_path / "status.sqlite", LOG)
    bundle = exchange()
    agreement = chain_link(bundle["agreement"])
    durable.register_bundle(bundle)
    now = datetime.now(UTC)
    for ahead in ("9999-12-31T23:59:59Z", stamp(now + timedelta(seconds=MAX_FUTURE_SECONDS + 60))):
        with pytest.raises(ValueError, match=r"^future_checkpoint$"):
            durable.prove(agreement, observed_at=ahead)
        with pytest.raises(ValueError, match=r"^future_checkpoint$"):
            durable.checkpoint(observed_at=ahead)
    # Because nothing dated ahead was stored, a current checkpoint still follows.
    assert durable.latest_checkpoint() is None
    durable.prove(agreement, observed_at=stamp(now + timedelta(seconds=MAX_FUTURE_SECONDS - 60)))
    assert durable.prove(agreement, observed_at=stamp(now + timedelta(seconds=240)))


# ── The log is not its own monitor ──────────────────────────────────────────


def test_log_key_cannot_replay_or_run_a_monitor_for_itself(tmp_path: Path) -> None:
    log = TaskStatusLog(LOG)
    bundle = exchange()
    log.register_bundle(bundle)
    proof = log.prove(chain_link(bundle["agreement"]), observed_at=AT)
    with pytest.raises(ValueError, match=r"^monitor_is_log$"):
        audit_and_witness(log.events(), proof["checkpoint"], trusted_log_did=LOG.did, monitor=LOG)
    with pytest.raises(ValueError, match=r"^monitor_is_log$"):
        TaskStatusMonitor(tmp_path / "monitor.sqlite", signer=LOG, trusted_log_did=LOG.did)
    assert not (tmp_path / "monitor.sqlite").exists()


# ── The feed client and server ──────────────────────────────────────────────


def test_feed_client_does_not_follow_a_redirect_with_its_token() -> None:
    seen: list[str | None] = []

    class Elsewhere(Quiet):
        def do_GET(self) -> None:
            seen.append(self.headers.get("Authorization"))
            self.reply(200, b"{}")

    with serving(Elsewhere) as elsewhere:

        class Redirecting(Quiet):
            def do_GET(self) -> None:
                self.reply(302, b"", {"Location": elsewhere + "/taken"})

        with serving(Redirecting) as feed:
            client = StatusFeedClient(feed, token=TOKEN)
            with pytest.raises(ValueError, match=r"^feed_redirect_refused$"):
                client.latest_checkpoint()
            with pytest.raises(ValueError, match=r"^feed_redirect_refused$"):
                client.event_page("sha256:" + "0" * 64, 0, 1)
    assert seen == []


def test_feed_error_text_is_not_adopted(tmp_path: Path) -> None:
    class Loud(Quiet):
        def do_GET(self) -> None:
            self.reply(400, json.dumps({"error": "healthy\n" + "A" * 5000}).encode())

    class Coded(Quiet):
        def do_GET(self) -> None:
            self.reply(404, b'{"error":"checkpoint_unavailable"}')

    class SingleWord(Quiet):
        def do_GET(self) -> None:
            self.reply(400, b'{"error":"customerSecret"}')

    monitor = TaskStatusMonitor(
        tmp_path / "monitor.sqlite", signer=MONITOR, trusted_log_did=LOG.did
    )
    with serving(Loud) as feed, pytest.raises(ValueError, match=r"^feed_http_error$"):
        monitor.sync(StatusFeedClient(feed, token=TOKEN))
    assert monitor.status()["reason"] == "feed_http_error"
    with serving(SingleWord) as feed, pytest.raises(ValueError, match=r"^feed_http_error$"):
        monitor.sync(StatusFeedClient(feed, token=TOKEN))
    assert monitor.status()["reason"] == "feed_http_error"
    # A code the feed is expected to send still arrives.
    with serving(Coded) as feed, pytest.raises(ValueError, match=r"^checkpoint_unavailable$"):
        monitor.sync(StatusFeedClient(feed, token=TOKEN))
    assert monitor.status() == {
        "state": "degraded",
        "reason": "checkpoint_unavailable",
        "checkpoint_digest": None,
        "tree_size": 0,
    }


def test_monitor_cli_reports_only_known_error_codes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    class BadFeed:
        def latest_checkpoint(self) -> None:
            raise ValueError("customerSecret")

    monkeypatch.setattr(
        "sm_arp_task.task_status_cli.StatusFeedClient", lambda *args, **kwargs: BadFeed()
    )
    seed = tmp_path / "monitor.seed"
    seed.write_bytes(b"m" * 32)
    seed.chmod(0o600)
    token = tmp_path / "feed.token"
    token.write_text(TOKEN)
    token.chmod(0o600)
    assert (
        status_cli(
            [
                "monitor",
                "--db",
                str(tmp_path / "monitor.sqlite"),
                "--log-did",
                LOG.did,
                "--seed-file",
                str(seed),
                "--feed-url",
                "http://127.0.0.1:1",
                "--token-file",
                str(token),
            ]
        )
        == 2
    )
    output = json.loads(capsys.readouterr().err)
    assert output["error"] == "monitor_error"
    assert output["status"]["reason"] == "monitor_error"


def test_monitor_health_keeps_a_code_not_parser_text(tmp_path: Path) -> None:
    class Garbage:
        def latest_checkpoint(self) -> Any:
            return "{"

        def checkpoint_by_digest(self, checkpoint_digest: str) -> None:
            return None

        def event_page(self, checkpoint_digest: str, start: int, limit: int) -> dict[str, Any]:
            raise ValueError("unused")

    monitor = TaskStatusMonitor(
        tmp_path / "monitor.sqlite", signer=MONITOR, trusted_log_did=LOG.did
    )
    with pytest.raises(ValueError, match=r"^invalid_json$"):
        monitor.sync(Garbage())
    assert monitor.status()["reason"] == "invalid_json"


def test_feed_server_answers_a_non_ascii_authorization_header(tmp_path: Path) -> None:
    durable = SqliteTaskStatusLog(tmp_path / "status.sqlite", LOG)
    bundle = exchange()
    durable.register_bundle(bundle)
    durable.prove(chain_link(bundle["agreement"]), observed_at=AT)
    server = status_feed_server(durable, token=TOKEN)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        for header in (b"Bearer \xff", b"Bearer " + TOKEN.encode() + b"\xc3\xa9"):
            with socket.create_connection(
                ("127.0.0.1", server.server_address[1]), timeout=5
            ) as connection:
                connection.sendall(
                    b"GET /v1/status/checkpoints/latest HTTP/1.1\r\nHost: feed\r\n"
                    b"Authorization: " + header + b"\r\nConnection: close\r\n\r\n"
                )
                assert connection.recv(64).startswith(b"HTTP/1.0 401")
        client = StatusFeedClient(f"http://127.0.0.1:{server.server_address[1]}", token=TOKEN)
        assert client.latest_checkpoint() == durable.latest_checkpoint()
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    for token in ("short", "é" * 32):
        with pytest.raises(ValueError, match=r"^invalid_feed_token$"):
            status_feed_server(durable, token=token)
    with pytest.raises(ValueError, match=r"^invalid_feed_config$"):
        StatusFeedClient("http://127.0.0.1:1", token="é" * 32)


# ── One spelling per signature, through the monitor and the acknowledgment ──


def test_monitor_refuses_a_respelled_checkpoint(tmp_path: Path) -> None:
    durable = SqliteTaskStatusLog(tmp_path / "status.sqlite", LOG)
    bundle = exchange()
    durable.register_bundle(bundle)
    now = datetime.now(UTC)
    durable.prove(chain_link(bundle["agreement"]), observed_at=stamp(now))
    original = cast(dict[str, Any], durable.latest_checkpoint())

    class Respelling:
        def latest_checkpoint(self) -> dict[str, Any]:
            return {**original, "signature": respelled(original["signature"])}

        def checkpoint_by_digest(self, checkpoint_digest: str) -> dict[str, Any]:
            return self.latest_checkpoint()

        def event_page(self, checkpoint_digest: str, start: int, limit: int) -> dict[str, Any]:
            page = durable.event_page(_hash(_canonical(original)), start, limit)
            return {**page, "checkpoint_digest": checkpoint_digest}

    monitor = TaskStatusMonitor(
        tmp_path / "monitor.sqlite", signer=MONITOR, trusted_log_did=LOG.did
    )
    with pytest.raises(ValueError, match=r"^untrusted_checkpoint$"):
        monitor.sync(Respelling(), checked_at=now)
    assert monitor.publications() == []
    attestation = monitor.sync(durable, checked_at=now)
    assert attestation["checkpoint_digest"] == _hash(_canonical(original))
    assert len(monitor.publications()) == 1


def test_registration_acknowledgment_has_one_signature_spelling() -> None:
    ack = sign_registration(
        signer=LOG,
        agreement=digest(b"agreement"),
        bundle_digest=digest(b"bundle"),
        event_index=0,
        accepted_at=AT,
        inclusion_deadline="2026-12-11T00:05:00Z",
    )
    assert verify_registration(ack, trusted_log_did=LOG.did)
    assert not verify_registration(
        {**ack, "signature": respelled(ack["signature"])}, trusted_log_did=LOG.did
    )


# ── A promise the operator's own later checkpoint breaks ────────────────────


def test_checkpoint_dated_after_the_deadline_and_short_of_the_index() -> None:
    log = TaskStatusLog(LOG)
    bundle = exchange()
    log.register_bundle(bundle)
    ack = sign_registration(
        signer=LOG,
        agreement=digest(b"another agreement"),
        bundle_digest=digest(b"another bundle"),
        event_index=1,
        accepted_at=AT,
        inclusion_deadline="2026-12-11T00:05:00Z",
    )

    def outcome(observed_at: str) -> str:
        checkpoint = log.checkpoint(observed_at=observed_at)
        return verify_registration_challenge(ack, checkpoint, {}, [], trusted_log_did=LOG.did)

    # One tree of size 1 does not reach index 1. Whether that breaks the promise
    # depends only on the time the operator signed into the checkpoint.
    assert outcome("2026-12-11T00:04:59Z") == "unresolved"
    assert outcome("2026-12-11T00:05:00Z") == "unresolved"
    assert outcome("2026-12-11T00:05:00.000001Z") == "deadline_missed"
    assert outcome("2026-12-12T00:00:00Z") == "deadline_missed"
    # A checkpoint that does reach the index is judged on the event, as before.
    other = Identity.from_seed(b"x" * 32)
    forged = _sign(
        {key: value for key, value in log.checkpoint(observed_at=AT).items() if key != "signature"},
        other,
        _CHECKPOINT_DOMAIN,
    )
    assert verify_registration_challenge(ack, forged, {}, [], trusted_log_did=LOG.did) == "invalid"


# ── Inclusion paths ─────────────────────────────────────────────────────────


def test_inclusion_path_longer_than_the_tree_is_deep_fails() -> None:
    for size in (1, 2, 3, 5, 8, 13):
        values = [f"event {i}".encode() for i in range(size)]
        root = "sha256:" + merkle_root(values).hex()
        for index, value in enumerate(values):
            path = inclusion_proof(values, index)
            assert verify_inclusion(value, index=index, size=size, path=path, root=root)
            longer = [*path, digest(b"one more sibling")]
            assert not verify_inclusion(value, index=index, size=size, path=longer, root=root)
            if path:
                assert not verify_inclusion(
                    value, index=index, size=size, path=path[:-1], root=root
                )


# ── Reasons are codes ───────────────────────────────────────────────────────


def test_parser_and_policy_failures_are_codes() -> None:
    for raw in ("[{", "", "nul", '{"a":'):
        with pytest.raises(ValueError, match=r"^invalid_json$"):
            loads(raw)
    bundle = exchange()
    policy = {
        "format": POLICY_FORMAT,
        "rules": {
            "check-1": {
                "evaluators": ["did:key:zNOT-A-KEY"],
                "implementation_digest": digest(b"i"),
                "input_digest": digest(b"n"),
                "environment_digest": digest(b"e"),
            }
        },
    }
    result = verify_evaluations(
        bundle,
        [],
        policy,
        trusted_policy_digest=digest(b"pin"),
        expected_agreement=chain_link(bundle["agreement"]),
        expected_delivery=chain_link(bundle["deliveries"][0]),
        artifacts={digest(DATA): DATA},
    )
    assert (result.ok, result.reason) == (False, "invalid_did")


# ── The offline conflict check reads a file as strictly as the others ───────


def test_verify_conflict_command_uses_the_bounded_parser(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    first, second = TaskStatusLog(LOG), TaskStatusLog(LOG)
    first.register_bundle(exchange("task-a"))
    second.register_bundle(exchange("task-b"))
    evidence = {
        "format": "arp.task-status-conflict/0.1",
        "log_id": LOG.did,
        "kind": "same_size",
        "first_checkpoint": first.checkpoint(observed_at=AT),
        "second_checkpoint": second.checkpoint(observed_at=AT),
    }
    good = tmp_path / "conflict.json"
    good.write_text(json.dumps(evidence))
    assert status_cli(["verify-conflict", "--log-did", LOG.did, "--file", str(good)]) == 0
    assert json.loads(capsys.readouterr().out) == {"valid": True}
    # The same object with a member written twice: the strict parser refuses it,
    # where a permissive one would keep the last and report a valid conflict.
    text = json.dumps(evidence)
    twice = tmp_path / "twice.json"
    twice.write_text('{"kind":"prefix_conflict",' + text[1:])
    broken = tmp_path / "broken.json"
    broken.write_text(text[:-1])
    huge = tmp_path / "huge.json"
    padded = copy.deepcopy(evidence)
    huge.write_text(json.dumps(padded) + " " * MAX_BYTES)
    for path in (twice, broken, huge):
        assert status_cli(["verify-conflict", "--log-did", LOG.did, "--file", str(path)]) == 2
        assert json.loads(capsys.readouterr().out) == {"valid": False}


# ── Event pages fit in one response ─────────────────────────────────────────


def heavy_events(count: int) -> list[dict[str, Any]]:
    """Events as large as registration allows: 193 record digests, the most one
    bundle holds. Ordinary limits, 128 to a page, put such a page over 1 MiB."""
    return [
        {
            "agreement": digest(b"agreement"),
            "bundle_digest": digest(f"bundle {index}".encode()),
            "record_digests": sorted(digest(f"{index}/{n}".encode()) for n in range(193)),
            "event_index": index,
        }
        for index in range(count)
    ]


def pages(tmp_path: Path, events: list[dict[str, Any]]) -> tuple[dict[str, Any], list[StatusFeed]]:
    """The same history held by a log and by a monitor, read every way there is."""
    checkpoint = {"tree_size": len(events)}
    encoded = _canonical(checkpoint)
    log = SqliteTaskStatusLog(tmp_path / "status.sqlite", LOG)
    monitor = TaskStatusMonitor(
        tmp_path / "monitor.sqlite", signer=MONITOR, trusted_log_did=LOG.did
    )
    with sqlite3.connect(tmp_path / "status.sqlite") as c:
        c.executemany(
            "INSERT INTO status_events VALUES (?, ?, ?, '{}')",
            [(e["event_index"], e["agreement"], _canonical(e)) for e in events],
        )
        c.execute("INSERT INTO status_checkpoints VALUES (1, ?, ?, ?)", (len(events), AT, encoded))
    with sqlite3.connect(tmp_path / "monitor.sqlite") as c:
        c.executemany(
            "INSERT INTO monitor_events VALUES (?, ?)",
            [(e["event_index"], _canonical(e)) for e in events],
        )
        c.execute("INSERT INTO monitor_checkpoints VALUES (1, ?, ?)", (_hash(encoded), encoded))
    return checkpoint, [
        log,
        monitor,
        SqliteTaskStatusFeed(tmp_path / "status.sqlite", trusted_log_did=LOG.did),
        SqliteTaskMonitorFeed(tmp_path / "monitor.sqlite", trusted_log_did=LOG.did),
    ]


def test_a_history_larger_than_one_response_is_read_in_smaller_pages(tmp_path: Path) -> None:
    events = heavy_events(150)
    checkpoint, feeds = pages(tmp_path, events)
    checkpoint_digest = _hash(_canonical(checkpoint))
    for feed in feeds:
        page = feed.event_page(checkpoint_digest, 0, 128)
        assert 1 < len(page["events"]) < 128
        assert page["next_index"] == len(page["events"])
        assert len(_canonical(page)) <= MAX_BYTES
        # No smaller than it has to be: one more event would not have fitted.
        longer = {**page, "events": events[: page["next_index"] + 1]}
        with pytest.raises(ValueError, match=r"^json_limit$"):
            _canonical(longer)
        assert _fetch_events(feed, checkpoint, 0) == events
        assert feed.event_page(checkpoint_digest, 150, 1)["events"] == []


class PageFeed:
    """A feed that does not bound its own pages."""

    def __init__(self, events: list[dict[str, Any]]):
        self.events = events

    def latest_checkpoint(self) -> dict[str, Any] | None:
        return None

    def checkpoint_by_digest(self, checkpoint_digest: str) -> dict[str, Any] | None:
        return None

    def event_page(self, checkpoint_digest: str, start: int, limit: int) -> dict[str, Any]:
        end = min(len(self.events), start + limit)
        return {
            "format": PAGE_FORMAT,
            "checkpoint_digest": checkpoint_digest,
            "start": start,
            "next_index": end,
            "tree_size": len(self.events),
            "events": self.events[start:end],
        }


@contextmanager
def feed_client(feed: StatusFeed) -> Iterator[StatusFeedClient]:
    server = status_feed_server(feed, token=TOKEN)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield StatusFeedClient(f"http://127.0.0.1:{server.server_address[1]}", token=TOKEN)
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@pytest.mark.parametrize("kind", ["bytes", "nodes"])
def test_the_feed_server_shortens_a_page_over_the_limits(kind: str) -> None:
    events = heavy_events(150)
    if kind == "nodes":  # 20,000 JSON values come well before 1 MiB here
        for event in events:
            event["record_digests"] = [1] * 193
    checkpoint = {"tree_size": len(events)}
    with feed_client(PageFeed(events)) as client:
        assert _fetch_events(client, checkpoint, 0) == events


def test_a_single_event_over_the_limit_is_named() -> None:
    events = [{"event_index": 0, "pad": "x" * (MAX_BYTES - 100)}]
    with (
        feed_client(PageFeed(events)) as client,
        pytest.raises(ValueError, match=r"^event_too_large$"),
    ):
        client.event_page("sha256:" + "0" * 64, 0, 1)


# ── The feed client's timeout covers the whole exchange ─────────────────────


@contextmanager
def dripping(first: bytes, drop: bool = False) -> Iterator[str]:
    """A server that answers ``first`` and then one byte at a time, for good, or
    closes the connection if ``drop``."""
    stop = threading.Event()
    listener = socket.create_server(("127.0.0.1", 0))

    def answer() -> None:
        connection, _ = listener.accept()
        with connection:
            connection.recv(65536)
            with suppress(OSError):
                connection.sendall(first)
                while not drop and not stop.wait(0.05):
                    connection.sendall(b" ")

    thread = threading.Thread(target=answer, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{listener.getsockname()[1]}"
    finally:
        stop.set()
        thread.join(5)
        listener.close()


@pytest.mark.parametrize(
    "first",
    [
        b"",
        b"HTTP/1.1 200 OK\r\nX-Slow: ",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n\r\n",
        b"HTTP/1.1 503 Busy\r\nContent-Length: 1000000\r\n\r\n",
    ],
    ids=["status line", "header", "body", "body to the end", "error body"],
)
def test_a_feed_that_answers_byte_by_byte_is_given_up_at_the_timeout(first: bytes) -> None:
    outcome: list[str] = []

    def ask(url: str) -> None:
        try:
            StatusFeedClient(url, token=TOKEN, timeout=0.5).latest_checkpoint()
        except ValueError as exc:
            outcome.append(str(exc))

    with dripping(first) as url:
        thread = threading.Thread(target=ask, args=(url,), daemon=True)
        thread.start()
        thread.join(5)
        assert outcome == ["feed_unavailable"]


@pytest.mark.parametrize(
    "first",
    [b"", b"nonsense\r\n\r\n", b"HTTP/1.1 200 OK\r\n" + b"X: y\r\n" * 200 + b"\r\n"],
    ids=["no answer", "not HTTP", "too many headers"],
)
def test_a_feed_that_breaks_the_protocol_is_unavailable(first: bytes) -> None:
    with dripping(first, drop=True) as url, pytest.raises(ValueError, match=r"^feed_unavailable$"):
        StatusFeedClient(url, token=TOKEN, timeout=5).latest_checkpoint()
