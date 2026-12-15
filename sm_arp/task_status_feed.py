"""Read-only, checkpoint-pinned HTTP transport for task-status monitors."""

from __future__ import annotations

import hmac
import sqlite3
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .task_status import _bundle, _canonical, _hash
from .task_support import code_text, reason_code


class _NoRedirect(HTTPRedirectHandler):
    """Refuse every redirect.

    The standard handler resends the request's headers, the bearer token among
    them, to wherever the answer points: another host, or plain HTTP.
    """

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        raise ValueError("feed_redirect_refused")


_OPENER = build_opener(_NoRedirect)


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
            return {
                "format": "arp.task-status-event-page/0.1",
                "checkpoint_digest": checkpoint_digest,
                "start": start,
                "next_index": end,
                "tree_size": size,
                "events": [_bundle(row[0]) for row in rows],
            }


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
            return {
                "format": "arp.task-status-event-page/0.1",
                "checkpoint_digest": checkpoint_digest,
                "start": start,
                "next_index": end,
                "tree_size": size,
                "events": [_bundle(row[0]) for row in rows],
            }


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
                    result = feed.event_page(
                        query["checkpoint_digest"][0],
                        int(query["start"][0]),
                        int(query["limit"][0]),
                    )
                    while len(_canonical(result)) > 1_048_576 and len(result["events"]) > 1:
                        result["events"].pop()
                        result["next_index"] -= 1
                    if len(_canonical(result)) > 1_048_576:
                        raise ValueError("event_too_large")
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
    """Authenticated bounded client for operator or peer checkpoint feeds."""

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
        try:
            with _OPENER.open(request, timeout=self.timeout) as response:
                raw = response.read(1_048_577)
        except HTTPError as exc:
            raw = exc.read(1_048_577)
            try:
                reason = _bundle(raw).get("error")
            except (ValueError, TypeError):
                reason = None
            # The feed is not trusted to choose this process's error text.
            raise ValueError(code_text(reason, "feed_http_error")) from exc
        except URLError as exc:
            raise ValueError("feed_unavailable") from exc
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
