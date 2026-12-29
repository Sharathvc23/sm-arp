"""Experimental, offline proof of a task bundle registered at a signed checkpoint.

This is a reference prototype, not a complete-history or global-finality service.
The monitor audits the log-to-map projection; neither operator nor monitor can
establish that every party submitted every task record.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, cast

import jcs
from cryptography.exceptions import InvalidSignature

from sm_arp.identity import Signer, pubkey_from_did
from sm_arp.receipts import b64decode_canonical, chain_link, now_iso

from .bounded_json import loads, snapshot
from .interop.agent_receipts import GrantResolver, KeyBindings
from .task_acceptance import ExchangeResult, verify_exchange
from .task_support import reason_code, rfc3339, verify_ed25519

CHECKPOINT_FORMAT = "arp.task-status-checkpoint/0.1"
PROOF_FORMAT = "arp.task-status-proof/0.1"
MONITOR_FORMAT = "arp.task-status-monitor/0.1"
REGISTRATION_POLICY = "validated-task-bundle/0.1"
_CHECKPOINT_DOMAIN = b"ARP task status checkpoint 0.1\x00"
_MONITOR_DOMAIN = b"ARP task status monitor 0.1\x00"
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


@dataclass(frozen=True)
class TaskStatusResult:
    proof_valid: bool
    accepted_as_of: bool | None
    state: str
    reason: str
    coverage: str
    observed_as_of: str | None
    log_id: str | None
    monitors: int
    exchange: ExchangeResult


def _canonical(value: Any) -> bytes:
    return cast(bytes, jcs.canonicalize(snapshot(value, allow_floats=True)))


def _fits(value: Any) -> bool:
    try:
        _canonical(value)
    except ValueError as exc:
        if str(exc) == "json_limit":
            return False
        raise
    return True


def _fit_page(page: dict[str, Any]) -> dict[str, Any]:
    """``page`` with as many of its events, from the first, as one JSON document
    may hold (1 MiB, 20,000 values). ``next_index`` tells the reader where to go on.
    An event that does not fit alone raises ``event_too_large``."""
    if _fits(page):
        return page
    events = page["events"]

    def first(count: int) -> dict[str, Any]:
        return {**page, "next_index": page["start"] + count, "events": events[:count]}

    fitting, over = 0, len(events)
    while over - fitting > 1:
        middle = (fitting + over) // 2
        if _fits(first(middle)):
            fitting = middle
        else:
            over = middle
    if fitting == 0:
        raise ValueError("event_too_large")
    return first(fitting)


def _hash(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _raw_hash(value: Any) -> bytes:
    if not isinstance(value, str) or _DIGEST.fullmatch(value) is None:
        raise ValueError("invalid_digest")
    return bytes.fromhex(value[7:])


def _leaf(value: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + value).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(size: int) -> int:
    return 1 << ((size - 1).bit_length() - 1)


def merkle_root(values: Sequence[bytes]) -> bytes:
    """RFC 9162 tree hash over values, including the empty-tree root."""
    size = len(values)
    if size == 0:
        return hashlib.sha256(b"").digest()
    if size == 1:
        return _leaf(values[0])
    pivot = _split(size)
    return _node(merkle_root(values[:pivot]), merkle_root(values[pivot:]))


def inclusion_proof(values: Sequence[bytes], index: int) -> list[str]:
    size = len(values)
    if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < size:
        raise ValueError("invalid_proof_index")
    if size == 1:
        return []
    pivot = _split(size)
    if index < pivot:
        return [
            *inclusion_proof(values[:pivot], index),
            "sha256:" + merkle_root(values[pivot:]).hex(),
        ]
    return [
        *inclusion_proof(values[pivot:], index - pivot),
        "sha256:" + merkle_root(values[:pivot]).hex(),
    ]


def verify_inclusion(
    value: bytes, *, index: int, size: int, path: Sequence[str], root: str
) -> bool:
    """Verify an RFC 9162 inclusion path without the rest of the tree."""
    if (
        not isinstance(index, int)
        or isinstance(index, bool)
        or not isinstance(size, int)
        or isinstance(size, bool)
        or size <= 0
        or not 0 <= index < size
        or not isinstance(path, list)
        or len(path) > 64
    ):
        return False
    try:
        target = _raw_hash(root)
        siblings = [_raw_hash(item) for item in path]
    except ValueError:
        return False
    first, last = index, size - 1
    current = _leaf(value)
    for sibling in siblings:
        if last == 0:
            # RFC 9162 section 2.1.3.2: a path longer than the tree is deep fails.
            return False
        if first == last or first & 1:
            current = _node(sibling, current)
            if not first & 1:
                while first and not first & 1:
                    first >>= 1
                    last >>= 1
        else:
            current = _node(current, sibling)
        first >>= 1
        last >>= 1
    return last == 0 and current == target


def _signed_body(value: Mapping[str, Any], domain: bytes) -> bytes:
    body = {key: item for key, item in value.items() if key != "signature"}
    return domain + _canonical(body)


def _sign(body: dict[str, Any], signer: Signer, domain: bytes) -> dict[str, Any]:
    signed = dict(body)
    signed["signature"] = base64.b64encode(signer.sign(domain + _canonical(body))).decode()
    return signed


def _verify_signed(value: Any, expected_did: str, domain: bytes) -> bool:
    if not isinstance(value, dict) or value.get("log_id", value.get("monitor_did")) != expected_did:
        return False
    try:
        encoded = value["signature"]
        if not isinstance(encoded, str):
            return False
        # One accepted spelling per signature, as for a receipt's own signature.
        signature = b64decode_canonical(encoded)
        if len(signature) != 64:
            return False
        verify_ed25519(pubkey_from_did(expected_did), signature, _signed_body(value, domain))
    except (InvalidSignature, ValueError, KeyError, binascii.Error):
        return False
    return True


def _bundle(value: Any) -> dict[str, Any]:
    parsed = (
        loads(value, allow_floats=True)
        if isinstance(value, str | bytes)
        else snapshot(value, allow_floats=True)
    )
    if not isinstance(parsed, dict):
        raise ValueError("invalid_bundle")
    return cast(dict[str, Any], parsed)


def _record_digests(bundle: dict[str, Any]) -> list[str]:
    records = [
        bundle["agreement"],
        *bundle["deliveries"],
        *bundle["decisions"],
        *bundle["disputes"],
    ]
    digests = sorted(_hash(_canonical(record)) for record in records)
    if len(digests) != len(set(digests)):
        raise ValueError("duplicate_task_record")
    return digests


def _prepare_registration(
    bundle: Any,
    *,
    foreign_keys: KeyBindings | None = None,
    foreign_grant_resolver: GrantResolver | None = None,
) -> tuple[str, list[str], bytes]:
    """Validate once and return the exact bytes committed by either producer."""
    parsed = _bundle(bundle)
    verdict = verify_exchange(
        parsed,
        foreign_keys=foreign_keys,
        foreign_grant_resolver=foreign_grant_resolver,
        require_foreign_authority=bool(parsed.get("foreign_receipts")),
        pq_policy="classical",
    )
    if not verdict.ok:
        raise ValueError(f"invalid_exchange:{verdict.reason}")
    return chain_link(parsed["agreement"]), _record_digests(parsed), _canonical(parsed)


def _valid_event(event: Any, index: int) -> bool:
    return (
        isinstance(event, dict)
        and set(event) == {"agreement", "bundle_digest", "record_digests", "event_index"}
        and isinstance(event["agreement"], str)
        and _DIGEST.fullmatch(event["agreement"]) is not None
        and isinstance(event["bundle_digest"], str)
        and _DIGEST.fullmatch(event["bundle_digest"]) is not None
        and isinstance(event["event_index"], int)
        and not isinstance(event["event_index"], bool)
        and event["event_index"] == index
        and isinstance(event["record_digests"], list)
        and bool(event["record_digests"])
        and all(isinstance(x, str) and _DIGEST.fullmatch(x) for x in event["record_digests"])
        and event["record_digests"] == sorted(set(event["record_digests"]))
    )


def _views(events: Sequence[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for index, event in enumerate(events):
        if not _valid_event(event, index):
            raise ValueError("invalid_event")
        prior = result.get(event["agreement"])
        if prior is not None and not set(prior["record_digests"]) <= set(event["record_digests"]):
            raise ValueError("omitted_registered_record")
        result[event["agreement"]] = event
    return result


def _map_values(views: Mapping[str, dict[str, Any]]) -> tuple[list[str], list[bytes]]:
    keys = sorted(views)
    return keys, [_canonical(views[key]) for key in keys]


def _checkpoint_body(checkpoint: dict[str, Any]) -> dict[str, Any]:
    if (
        set(checkpoint)
        != {
            "format",
            "log_id",
            "policy",
            "tree_size",
            "log_root",
            "map_size",
            "map_root",
            "observed_at",
            "signature",
        }
        or checkpoint["format"] != CHECKPOINT_FORMAT
        or checkpoint["policy"] != REGISTRATION_POLICY
    ):
        raise ValueError("invalid_checkpoint")
    if not isinstance(checkpoint["tree_size"], int) or isinstance(checkpoint["tree_size"], bool):
        raise ValueError("invalid_checkpoint")
    if not isinstance(checkpoint["map_size"], int) or isinstance(checkpoint["map_size"], bool):
        raise ValueError("invalid_checkpoint")
    if checkpoint["tree_size"] <= 0 or checkpoint["map_size"] <= 0:
        raise ValueError("invalid_checkpoint")
    _raw_hash(checkpoint["log_root"])
    _raw_hash(checkpoint["map_root"])
    rfc3339(checkpoint["observed_at"])
    return checkpoint


class TaskStatusLog:
    """In-memory reference producer; production storage and monitoring are separate work."""

    def __init__(self, signer: Signer):
        pubkey_from_did(signer.did)
        self.signer = signer
        self._events: list[dict[str, Any]] = []
        self._latest: dict[str, dict[str, Any]] = {}

    def register_bundle(
        self,
        bundle: Any,
        *,
        foreign_keys: KeyBindings | None = None,
        foreign_grant_resolver: GrantResolver | None = None,
    ) -> int:
        """Register a coherent bundle; this does not pin it or verify artifact bytes."""
        agreement, record_digests, encoded = _prepare_registration(
            bundle, foreign_keys=foreign_keys, foreign_grant_resolver=foreign_grant_resolver
        )
        bundle_digest = _hash(encoded)
        prior = self._latest.get(agreement)
        if prior is not None:
            if prior["bundle_digest"] == bundle_digest:
                return cast(int, prior["event_index"])
            if not set(prior["record_digests"]) <= set(record_digests):
                raise ValueError("omitted_registered_record")
        event = {
            "agreement": agreement,
            "bundle_digest": bundle_digest,
            "record_digests": record_digests,
            "event_index": len(self._events),
        }
        self._events.append(event)
        self._latest[agreement] = event
        return cast(int, event["event_index"])

    def checkpoint(self, *, observed_at: str | None = None) -> dict[str, Any]:
        if not self._events:
            raise ValueError("empty_log")
        instant = observed_at or now_iso()
        rfc3339(instant)
        _, map_values = _map_values(self._latest)
        body = {
            "format": CHECKPOINT_FORMAT,
            "log_id": self.signer.did,
            "policy": REGISTRATION_POLICY,
            "tree_size": len(self._events),
            "log_root": "sha256:" + merkle_root([_canonical(e) for e in self._events]).hex(),
            "map_size": len(map_values),
            "map_root": "sha256:" + merkle_root(map_values).hex(),
            "observed_at": instant,
        }
        return _sign(body, self.signer, _CHECKPOINT_DOMAIN)

    def prove(self, agreement: str, *, observed_at: str | None = None) -> dict[str, Any]:
        if agreement not in self._latest:
            raise ValueError("task_not_registered")
        checkpoint = self.checkpoint(observed_at=observed_at)
        keys, map_values = _map_values(self._latest)
        map_index = keys.index(agreement)
        view = self._latest[agreement]
        events = [_canonical(item) for item in self._events]
        return {
            "format": PROOF_FORMAT,
            "checkpoint": checkpoint,
            "view": snapshot(view),
            "event_path": inclusion_proof(events, view["event_index"]),
            "map_index": map_index,
            "map_path": inclusion_proof(map_values, map_index),
            "monitors": [],
        }

    def events(self) -> list[dict[str, Any]]:
        return [snapshot(item) for item in self._events]


def audit_and_witness(
    events: Sequence[dict[str, Any]],
    checkpoint: dict[str, Any],
    *,
    trusted_log_did: str,
    monitor: Signer,
    previous_checkpoint: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Replay the presented log, optionally checking continuity from a held checkpoint."""
    if monitor.did == trusted_log_did:
        # A replay signed with the log's own key adds no second party.
        raise ValueError("monitor_is_log")
    cp = cast(dict[str, Any], snapshot(checkpoint))
    _checkpoint_body(cp)
    if not _verify_signed(cp, trusted_log_did, _CHECKPOINT_DOMAIN):
        raise ValueError("untrusted_checkpoint")
    checked = [cast(dict[str, Any], snapshot(event)) for event in events]
    if len(checked) != cp["tree_size"]:
        raise ValueError("incomplete_event_log")
    views = _views(checked)
    _, map_values = _map_values(views)
    if (
        len(map_values) != cp["map_size"]
        or "sha256:" + merkle_root([_canonical(e) for e in checked]).hex() != cp["log_root"]
        or "sha256:" + merkle_root(map_values).hex() != cp["map_root"]
    ):
        raise ValueError("checkpoint_projection_mismatch")
    if previous_checkpoint is not None:
        previous = cast(dict[str, Any], snapshot(previous_checkpoint))
        _checkpoint_body(previous)
        if not _verify_signed(previous, trusted_log_did, _CHECKPOINT_DOMAIN):
            raise ValueError("untrusted_previous_checkpoint")
        previous_size = previous["tree_size"]
        if previous_size > len(checked) or rfc3339(previous["observed_at"]) > rfc3339(
            cp["observed_at"]
        ):
            raise ValueError("checkpoint_regression")
        prefix = checked[:previous_size]
        prior_views = _views(prefix)
        _, prior_map_values = _map_values(prior_views)
        if (
            "sha256:" + merkle_root([_canonical(e) for e in prefix]).hex() != previous["log_root"]
            or len(prior_map_values) != previous["map_size"]
            or "sha256:" + merkle_root(prior_map_values).hex() != previous["map_root"]
        ):
            raise ValueError("inconsistent_history")
    return _sign(
        {
            "format": MONITOR_FORMAT,
            "checkpoint_digest": _hash(_canonical(cp)),
            "monitor_did": monitor.did,
        },
        monitor,
        _MONITOR_DOMAIN,
    )


def verify_task_status(
    bundle: Any,
    proof: Any,
    *,
    expected_agreement: str,
    expected_delivery: str,
    artifacts: Mapping[str, bytes],
    trusted_log_did: str,
    trusted_monitors: Collection[str] = (),
    min_monitors: int = 1,
    checked_at: datetime | None = None,
    max_checkpoint_age_seconds: int | None = None,
    grants: Mapping[str, dict[str, Any]] | None = None,
    revocations: Sequence[dict[str, Any]] = (),
    foreign_keys: KeyBindings | None = None,
    foreign_grant_resolver: GrantResolver | None = None,
) -> TaskStatusResult:
    """Compose base acceptance with a registered-task view under caller-held trust keys."""
    try:
        parsed = _bundle(bundle)
    except (ValueError, TypeError, KeyError, RecursionError):
        failed = verify_exchange(bundle, pq_policy="classical")
        return TaskStatusResult(
            False, None, "unknown", failed.reason, "none", None, None, 0, failed
        )
    base = verify_exchange(
        parsed,
        expected_agreement=expected_agreement,
        expected_delivery=expected_delivery,
        artifacts=artifacts,
        grants=grants,
        revocations=revocations,
        foreign_keys=foreign_keys,
        foreign_grant_resolver=foreign_grant_resolver,
        require_foreign_authority=bool(parsed.get("foreign_receipts")),
        pq_policy="classical",
    )
    if not base.ok or base.state == "untrusted":
        return TaskStatusResult(False, None, "unknown", base.reason, "none", None, None, 0, base)
    try:
        if isinstance(min_monitors, bool) or not isinstance(min_monitors, int) or min_monitors < 1:
            raise ValueError("invalid_monitor_threshold")
        if max_checkpoint_age_seconds is not None and (
            isinstance(max_checkpoint_age_seconds, bool)
            or not isinstance(max_checkpoint_age_seconds, int)
            or max_checkpoint_age_seconds < 0
            or checked_at is None
        ):
            raise ValueError("invalid_checkpoint_window")
        if checked_at is not None and (
            not isinstance(checked_at, datetime) or checked_at.utcoffset() is None
        ):
            raise ValueError("invalid_check_time")
        p = _bundle(proof)
        if (
            set(p)
            != {
                "format",
                "checkpoint",
                "view",
                "event_path",
                "map_index",
                "map_path",
                "monitors",
            }
            or p["format"] != PROOF_FORMAT
        ):
            raise ValueError("invalid_proof")
        cp = p["checkpoint"]
        if not isinstance(cp, dict):
            raise ValueError("invalid_checkpoint")
        _checkpoint_body(cp)
        if not _verify_signed(cp, trusted_log_did, _CHECKPOINT_DOMAIN):
            raise ValueError("untrusted_checkpoint")
        observed = rfc3339(cp["observed_at"])
        if checked_at is not None:
            if observed > checked_at + timedelta(seconds=300):
                raise ValueError("future_checkpoint")
            if max_checkpoint_age_seconds is not None and (
                checked_at - observed > timedelta(seconds=max_checkpoint_age_seconds)
            ):
                raise ValueError("stale_checkpoint")
        view = p["view"]
        if (
            not isinstance(view, dict)
            or not isinstance(view.get("event_index"), int)
            or not _valid_event(view, view["event_index"])
        ):
            raise ValueError("invalid_view")
        if (
            view["agreement"] != expected_agreement
            or view["bundle_digest"] != _hash(_canonical(parsed))
            or view["record_digests"] != _record_digests(parsed)
        ):
            raise ValueError("bundle_not_registered")
        encoded = _canonical(view)
        if not verify_inclusion(
            encoded,
            index=view["event_index"],
            size=cp["tree_size"],
            path=p["event_path"],
            root=cp["log_root"],
        ) or not verify_inclusion(
            encoded,
            index=p["map_index"],
            size=cp["map_size"],
            path=p["map_path"],
            root=cp["map_root"],
        ):
            raise ValueError("invalid_inclusion_proof")
        monitors = p["monitors"]
        if not isinstance(monitors, list) or len(monitors) > 16:
            raise ValueError("invalid_monitors")
        trusted = set(trusted_monitors)
        seen: set[str] = set()
        for item in monitors:
            if (
                not isinstance(item, dict)
                or set(item) != {"format", "checkpoint_digest", "monitor_did", "signature"}
                or item["format"] != MONITOR_FORMAT
            ):
                raise ValueError("invalid_monitor")
            did = item["monitor_did"]
            if (
                not isinstance(did, str)
                or did in seen
                or item["checkpoint_digest"] != _hash(_canonical(cp))
                or not _verify_signed(item, did, _MONITOR_DOMAIN)
            ):
                raise ValueError("invalid_monitor")
            seen.add(did)
        # The log cannot be its own monitor, even if a caller lists its key as one.
        count = len((seen & trusted) - {trusted_log_did})
        if count < min_monitors:
            return TaskStatusResult(
                True,
                None,
                "unknown",
                "monitor_threshold_unmet",
                "operator_only",
                cp["observed_at"],
                trusted_log_did,
                count,
                base,
            )
        return TaskStatusResult(
            True,
            base.accepted,
            base.state,
            "verified_registered_view",
            "monitored_task_bundles",
            cp["observed_at"],
            trusted_log_did,
            count,
            base,
        )
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError) as exc:
        reason = reason_code(exc, "malformed_status_proof")
        return TaskStatusResult(False, None, "unknown", reason, "none", None, None, 0, base)
