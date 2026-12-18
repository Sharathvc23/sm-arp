"""Signed registration promises and offline conflict challenges."""

from __future__ import annotations

from typing import Any

from sm_arp.identity import Signer

from .task_status import (
    _CHECKPOINT_DOMAIN,
    _DIGEST,
    _bundle,
    _canonical,
    _checkpoint_body,
    _sign,
    _valid_event,
    _verify_signed,
    verify_inclusion,
)
from .task_support import rfc3339

REGISTRATION_FORMAT = "arp.task-status-registration/0.1"
REGISTRATION_DOMAIN = b"ARP task status registration 0.1\x00"
REGISTRATION_KEYS = {
    "format",
    "log_id",
    "agreement",
    "bundle_digest",
    "event_index",
    "accepted_at",
    "inclusion_deadline",
    "signature",
}


def sign_registration(
    *,
    signer: Signer,
    agreement: str,
    bundle_digest: str,
    event_index: int,
    accepted_at: str,
    inclusion_deadline: str,
) -> dict[str, Any]:
    if (
        not isinstance(event_index, int)
        or isinstance(event_index, bool)
        or event_index < 0
        or not isinstance(agreement, str)
        or _DIGEST.fullmatch(agreement) is None
        or not isinstance(bundle_digest, str)
        or _DIGEST.fullmatch(bundle_digest) is None
    ):
        raise ValueError("invalid_registration")
    if rfc3339(inclusion_deadline) < rfc3339(accepted_at):
        raise ValueError("invalid_inclusion_deadline")
    return _sign(
        {
            "format": REGISTRATION_FORMAT,
            "log_id": signer.did,
            "agreement": agreement,
            "bundle_digest": bundle_digest,
            "event_index": event_index,
            "accepted_at": accepted_at,
            "inclusion_deadline": inclusion_deadline,
        },
        signer,
        REGISTRATION_DOMAIN,
    )


def verify_registration(value: Any, *, trusted_log_did: str) -> bool:
    try:
        item = _bundle(value)
        return (
            set(item) == REGISTRATION_KEYS
            and item["format"] == REGISTRATION_FORMAT
            and item["log_id"] == trusted_log_did
            and isinstance(item["event_index"], int)
            and not isinstance(item["event_index"], bool)
            and item["event_index"] >= 0
            and isinstance(item["agreement"], str)
            and isinstance(item["bundle_digest"], str)
            and _DIGEST.fullmatch(item["agreement"]) is not None
            and _DIGEST.fullmatch(item["bundle_digest"]) is not None
            and rfc3339(item["inclusion_deadline"]) >= rfc3339(item["accepted_at"])
            and _verify_signed(item, trusted_log_did, REGISTRATION_DOMAIN)
        )
    except (ValueError, TypeError, KeyError):
        return False


def verify_registration_challenge(
    acknowledgment: Any,
    checkpoint: Any,
    event: Any,
    path: Any,
    *,
    trusted_log_did: str,
) -> str:
    """Return included, conflict, deadline_missed, unresolved, or invalid.

    A conflict proves the operator signed a different event at the assigned
    position. ``deadline_missed`` proves, from the operator's two signatures
    alone, that it dated a checkpoint after the promised deadline whose tree
    still stops short of the promised index. A missing response, or a checkpoint
    below the index dated at or before the deadline, proves no breach by itself.
    """
    try:
        ack = _bundle(acknowledgment)
        cp = _bundle(checkpoint)
        if not verify_registration(ack, trusted_log_did=trusted_log_did):
            return "invalid"
        _checkpoint_body(cp)
        if not _verify_signed(cp, trusted_log_did, _CHECKPOINT_DOMAIN):
            return "invalid"
        index = ack["event_index"]
        if cp["tree_size"] <= index:
            if rfc3339(cp["observed_at"]) > rfc3339(ack["inclusion_deadline"]):
                return "deadline_missed"
            return "unresolved"
        item = _bundle(event)
        if not _valid_event(item, index) or not verify_inclusion(
            _canonical(item),
            index=index,
            size=cp["tree_size"],
            path=path,
            root=cp["log_root"],
        ):
            return "invalid"
        if item["bundle_digest"] == ack["bundle_digest"] and item["agreement"] == ack["agreement"]:
            return "included"
        return "conflict"
    except (ValueError, TypeError, KeyError):
        return "invalid"
