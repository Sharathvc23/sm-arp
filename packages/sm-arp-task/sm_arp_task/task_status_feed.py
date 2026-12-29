"""Read-only, checkpoint-pinned HTTP transport for task-status monitors."""

from __future__ import annotations

import hmac
import io
import socket
import sqlite3
from contextlib import closing
from functools import partial
from http.client import HTTPConnection, HTTPException, HTTPResponse, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from time import monotonic
from typing import Any, Protocol, cast
from urllib.error import HTTPError
from urllib.parse import parse_qs, quote, urlencode, urlsplit
from urllib.request import HTTPHandler, HTTPRedirectHandler, HTTPSHandler, Request, build_opener

from .task_status import _bundle, _canonical, _fit_page, _hash
from .task_support import code_text, reason_code


class _NoRedirect(HTTPRedirectHandler):
    """Refuse every redirect.

    The standard handler resends the request's headers, the bearer token among
    them, to wherever the answer points: another host, or plain HTTP.
    """

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        raise ValueError("feed_redirect_refused")


class _Deadline:
    """``timeout`` seconds for one exchange, however many reads it takes.

    A socket timeout alone starts again at every byte that arrives, so a feed
    sending one byte at a time would hold its reader for as long as it liked.
    """

    def __init__(self, timeout: float):
        self._ends = monotonic() + timeout

    def remaining(self) -> float:
        left = self._ends - monotonic()
        if left <= 0:
            raise TimeoutError("timed out")
        return left


class _DeadlineReader(io.RawIOBase):
    """The bytes a socket receives until the deadline."""

    def __init__(self, sock: socket.socket, raw: Any, deadline: _Deadline):
        self._sock, self._raw, self._deadline = sock, raw, deadline

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int | None:
        self._sock.settimeout(self._deadline.remaining())
        return cast("int | None", self._raw.readinto(buffer))

    def close(self) -> None:
        self._raw.close()
        super().close()


class _DeadlineResponse(HTTPResponse):
    def __init__(self, sock: socket.socket, *args: Any, deadline: _Deadline, **kwargs: Any):
        super().__init__(sock, *args, **kwargs)
        self.fp = io.BufferedReader(_DeadlineReader(sock, self.fp.detach(), deadline))


def _bounded(connection: Any) -> Any:
    """``connection`` (new, with its ``timeout``) held to one deadline from now."""
    deadline = _Deadline(connection.timeout)

    def connect(address: Any, timeout: Any, source: Any = None) -> socket.socket:
        # As socket.create_connection, whose timeout is for each address it tries.
        failure = OSError("the name has no address")
        for family, kind, protocol, _, target in socket.getaddrinfo(
            address[0], address[1], type=socket.SOCK_STREAM
        ):
            sock = socket.socket(family, kind, protocol)
            try:
                if source:
                    sock.bind(source)
                sock.settimeout(deadline.remaining())
                sock.connect(target)
                sock.settimeout(deadline.remaining())
                return sock
            except OSError as exc:
                sock.close()
                failure = exc
        raise failure

    # The attribute http.client opens its socket with; the TLS handshake that may
    # follow, and the request, are bounded by the timeout the socket is left with.
    connection._create_connection = connect
    connection.response_class = partial(_DeadlineResponse, deadline=deadline)
    return connection


class _HTTP(HTTPHandler):
    def http_open(self, request: Request) -> HTTPResponse:
        return self.do_open(lambda *a, **k: _bounded(HTTPConnection(*a, **k)), request)


class _HTTPS(HTTPSHandler):
    def https_open(self, request: Request) -> HTTPResponse:
        return self.do_open(lambda *a, **k: _bounded(HTTPSConnection(*a, **k)), request)


_OPENER = build_opener(_NoRedirect, _HTTP, _HTTPS)


class StatusFeed(Protocol):
    def latest_checkpoint(self) -> dict[str, Any] | None: ...

    def checkpoint_by_digest(self, checkpoint_digest: str) -> dict[str, Any] | None: ...

    def event_page(self, checkpoint_digest: str, start: int, limit: int) -> dict[str, Any]: ...


class SqliteTaskStatusFeed:
    """Expose only committed checkpoint/event records, without a signing key."""

    def __init__(self, path: str | Path, *, trusted_log_did: str):
        self.path = Path(path).expanduser().resolve()
        self.trusted_log_did = trusted_log_did
        with closing(self._connection()) as connection:
            row = connection.execute("SELECT log_id FROM status_meta WHERE singleton=1").fetchone()
            if row is None or row[0] != trusted_log_did:
                raise ValueError("status_log_identity_mismatch")

    def _connection(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True, timeout=10)

    def latest_checkpoint(self) -> dict[str, Any] | None:
        with closing(self._connection()) as connection:
            row = connection.execute(
                "SELECT checkpoint_json FROM status_checkpoints ORDER BY checkpoint_id DESC LIMIT 1"
            ).fetchone()
            return _bundle(row[0]) if row else None

    def checkpoint_by_digest(self, checkpoint_digest: str) -> dict[str, Any] | None:
        with closing(self._connection()) as connection:
            for (encoded,) in connection.execute(
                "SELECT checkpoint_json FROM status_checkpoints ORDER BY checkpoint_id DESC"
            ):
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
        with closing(self._connection()) as connection:
            connection.execute("BEGIN")
            checkpoint = None
            for (encoded,) in connection.execute(
                "SELECT checkpoint_json FROM status_checkpoints ORDER BY checkpoint_id DESC"
            ):
                if _hash(encoded) == checkpoint_digest:
                    checkpoint = _bundle(encoded)
                    break
            if checkpoint is None:
                raise ValueError("checkpoint_unavailable")
            size = checkpoint["tree_size"]
            if start > size:
                raise ValueError("invalid_event_range")
            end = min(size, start + limit)
            rows = connection.execute(
                "SELECT event_json FROM status_events WHERE event_index>=? AND event_index<? "
                "ORDER BY event_index",
                (start, end),
            ).fetchall()
            if len(rows) != end - start:
                raise ValueError("status_storage_gap")
            return _fit_page(
                {
                    "format": "arp.task-status-event-page/0.1",
                    "checkpoint_digest": checkpoint_digest,
                    "start": start,
                    "next_index": end,
                    "tree_size": size,
                    "events": [_bundle(row[0]) for row in rows],
                }
            )


class SqliteTaskMonitorFeed:
    """Serve a monitor's independently held checkpoint history without its key."""

    def __init__(self, path: str | Path, *, trusted_log_did: str):
        self.path = Path(path).expanduser().resolve()
        with closing(self._connection()) as connection:
            row = connection.execute("SELECT log_id FROM monitor_meta WHERE singleton=1").fetchone()
            if row is None or row[0] != trusted_log_did:
                raise ValueError("monitor_log_identity_mismatch")

    def _connection(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True, timeout=10)

    def latest_checkpoint(self) -> dict[str, Any] | None:
        with closing(self._connection()) as connection:
            row = connection.execute(
                "SELECT checkpoint_json FROM monitor_checkpoints ORDER BY id DESC LIMIT 1"
            ).fetchone()
            return _bundle(row[0]) if row else None

    def checkpoint_by_digest(self, checkpoint_digest: str) -> dict[str, Any] | None:
        with closing(self._connection()) as connection:
            row = connection.execute(
                "SELECT checkpoint_json FROM monitor_checkpoints WHERE checkpoint_digest=?",
                (checkpoint_digest,),
            ).fetchone()
            return _bundle(row[0]) if row else None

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
        with closing(self._connection()) as connection:
            connection.execute("BEGIN")
            row = connection.execute(
                "SELECT checkpoint_json FROM monitor_checkpoints WHERE checkpoint_digest=?",
                (checkpoint_digest,),
            ).fetchone()
            if row is None:
                raise ValueError("checkpoint_unavailable")
            size = _bundle(row[0])["tree_size"]
            if start > size:
                raise ValueError("invalid_event_range")
            end = min(size, start + limit)
            rows = connection.execute(
                "SELECT event_json FROM monitor_events WHERE event_index>=? AND event_index<? "
                "ORDER BY event_index",
                (start, end),
            ).fetchall()
            if len(rows) != end - start:
                raise ValueError("monitor_storage_gap")
            return _fit_page(
                {
                    "format": "arp.task-status-event-page/0.1",
                    "checkpoint_digest": checkpoint_digest,
                    "start": start,
                    "next_index": end,
                    "tree_size": size,
                    "events": [_bundle(row[0]) for row in rows],
                }
            )


def status_feed_server(
    feed: StatusFeed, *, token: str, host: str = "127.0.0.1", port: int = 0
) -> ThreadingHTTPServer:
    """Create a read-only server. Use TLS termination for remote access."""
    if not token or len(token) < 16 or not token.isascii():
        raise ValueError("invalid_feed_token")
    expected = ("Bearer " + token).encode("ascii")
    if host not in ("localhost", "127.0.0.1", "::1"):
        raise ValueError("feed_requires_loopback")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def _send(self, status: int, value: dict[str, Any]) -> None:
            encoded = _canonical(value)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self) -> None:
            # Compared as bytes: the string form refuses non-ASCII input with an
            # exception, which would close the connection without a reply.
            supplied = self.headers.get("Authorization", "").encode("utf-8", "replace")
            if not hmac.compare_digest(supplied, expected):
                self._send(401, {"error": "unauthorized"})
                return
            parsed = urlsplit(self.path)
            try:
                if parsed.path == "/v1/status/checkpoints/latest" and not parsed.query:
                    result = feed.latest_checkpoint()
                    if result is None:
                        raise ValueError("checkpoint_unavailable")
                elif parsed.path.startswith("/v1/status/checkpoints/") and not parsed.query:
                    digest = parsed.path.removeprefix("/v1/status/checkpoints/")
                    result = feed.checkpoint_by_digest(digest)
                    if result is None:
                        raise ValueError("checkpoint_unavailable")
                elif parsed.path == "/v1/status/events":
                    query = parse_qs(parsed.query, strict_parsing=True)
                    if set(query) != {"checkpoint_digest", "start", "limit"} or any(
                        len(items) != 1 for items in query.values()
                    ):
                        raise ValueError("invalid_event_range")
                    # Again here: a StatusFeed of another kind may not bound its pages.
                    result = _fit_page(
                        feed.event_page(
                            query["checkpoint_digest"][0],
                            int(query["start"][0]),
                            int(query["limit"][0]),
                        )
                    )
                else:
                    self._send(404, {"error": "unknown_endpoint"})
                    return
            except (ValueError, TypeError) as exc:
                reason = reason_code(exc, "invalid_request")
                status = 404 if reason == "checkpoint_unavailable" else 400
                self._send(status, {"error": reason})
                return
            self._send(200, result)

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    return server


class StatusFeedClient:
    """Authenticated bounded client for operator or peer checkpoint feeds.

    ``timeout`` is for each whole request, from connecting to the last byte of the
    answer (a name lookup is left to the system). A feed that does not answer in
    that time, or does not speak HTTP, raises ``feed_unavailable``.
    """

    def __init__(self, base_url: str, *, token: str, timeout: float = 10):
        parsed = urlsplit(base_url)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or not token
            or not token.isascii()
        ):
            raise ValueError("invalid_feed_config")
        if parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
            raise ValueError("insecure_status_feed")
        if timeout <= 0:
            raise ValueError("invalid_feed_config")
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _get(self, path: str) -> dict[str, Any]:
        request = Request(
            self.base_url + path,
            headers={"Authorization": "Bearer " + self.token, "Accept": "application/json"},
        )
        refused = False
        try:
            try:
                response = _OPENER.open(request, timeout=self.timeout)
            except HTTPError as exc:
                response, refused = exc, True
            with response:
                raw = response.read(1_048_577)
        except (OSError, HTTPException) as exc:
            raise ValueError("feed_unavailable") from exc
        if refused:
            try:
                reason = _bundle(raw).get("error")
            except (ValueError, TypeError):
                reason = None
            # The feed is not trusted to choose this process's error text.
            raise ValueError(code_text(reason, "feed_http_error"))
        if len(raw) > 1_048_576:
            raise ValueError("feed_response_too_large")
        return _bundle(raw)

    def latest_checkpoint(self) -> dict[str, Any] | None:
        return self._get("/v1/status/checkpoints/latest")

    def checkpoint_by_digest(self, checkpoint_digest: str) -> dict[str, Any] | None:
        return self._get("/v1/status/checkpoints/" + quote(checkpoint_digest, safe=":"))

    def event_page(self, checkpoint_digest: str, start: int, limit: int) -> dict[str, Any]:
        query = urlencode({"checkpoint_digest": checkpoint_digest, "start": start, "limit": limit})
        return self._get("/v1/status/events?" + query)
