"""Pinned NANDA Index v3 key-anchor discovery for the live receipts demo."""

from __future__ import annotations

import base64
import hashlib
from datetime import UTC, datetime
from urllib.parse import urlsplit

import httpx
import jcs
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

INDEX_ID = "urn:nanda-index:nanda-chapters"
MEDIA_TYPE = "application/ai-agent-card+json"
INTENT_FIELDS = (
    "id",
    "subject_key",
    "next_hop",
    "media_type",
    "nonce",
    "audience",
    "not_after",
    "prev",
)
RECORD_FIELDS = (
    "id",
    "subject_key",
    "next_hop",
    "media_type",
    "anchor",
    "seq",
    "prev",
    "issued_at",
    "expires_at",
    "key_id",
)
STH_FIELDS = ("tree_size", "root_hash", "timestamp", "key_id", "signed_time")


def _jcs(value: object) -> bytes:
    return jcs.canonicalize(value)


def _raw_key(value: str) -> bytes:
    if not value.startswith("u"):
        raise ValueError("invalid_index_key")
    raw = base64.urlsafe_b64decode(value[1:] + "=" * (-len(value[1:]) % 4))
    if len(raw) != 32:
        raise ValueError("invalid_index_key")
    return raw


def subject_key(seed: bytes) -> str:
    raw = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    return "u" + base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def agent_id(seed: bytes, role: str) -> str:
    return f"urn:ai:key:{subject_key(seed)}/receipts-{role}"


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _inclusion(leaf: bytes, index: int, size: int, path: list[bytes]) -> bytes:
    if size == 1:
        if path:
            raise ValueError("invalid_index_path")
        return hashlib.sha256(b"\x00" + leaf).digest()
    if not path:
        raise ValueError("invalid_index_path")
    split = 1 << ((size - 1).bit_length() - 1)
    if index < split:
        return _node(_inclusion(leaf, index, split, path[:-1]), path[-1])
    return _node(path[-1], _inclusion(leaf, index - split, size - split, path[:-1]))


def verify_resolution(
    result: dict, *, expected_id: str, root_key: str, expected_url: str | None = None
) -> str:
    """Verify the pinned root, record, subject intent, inclusion and live pointer.

    This demo pins one root key ID and fails closed on rotation. It does not prove
    latestness; the live resolve endpoint is queried for every call.
    """
    record, sth = result["record"], result["sth"]
    if record["id"] != expected_id or record["key_id"] != "root-1" or sth["key_id"] != "root-1":
        raise ValueError("index_identity_mismatch")
    if record["media_type"] != MEDIA_TYPE or record["anchor"]["type"] != "key":
        raise ValueError("index_pointer_type")
    if record["subject_key"] != expected_id.split("/")[0].removeprefix("urn:ai:key:"):
        raise ValueError("index_subject_mismatch")
    url = record["next_hop"]
    parts = urlsplit(url)
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username
        or parts.password
        or parts.query
        or parts.fragment
    ):
        raise ValueError("unsafe_agent_pointer")
    if expected_url is not None and url != expected_url:
        raise ValueError("unexpected_agent_pointer")
    root = Ed25519PublicKey.from_public_bytes(_raw_key(root_key))
    root.verify(
        base64.b64decode(record["sig"], validate=True),
        b"nanda-index-v3/record:" + _jcs({k: record[k] for k in RECORD_FIELDS}),
    )
    root.verify(
        base64.b64decode(sth["sig"], validate=True),
        b"nanda-index-v3/sth:" + _jcs({k: sth[k] for k in STH_FIELDS}),
    )
    now = datetime.now(UTC)
    if datetime.fromisoformat(record["expires_at"].replace("Z", "+00:00")) <= now:
        raise ValueError("expired_agent_pointer")
    if datetime.fromisoformat(record["issued_at"].replace("Z", "+00:00")) > now:
        raise ValueError("future_agent_pointer")
    leaf = hashlib.sha256(
        _jcs({**{k: record[k] for k in RECORD_FIELDS}, "sig": record["sig"]})
    ).digest()
    size, position = sth["tree_size"], result["leaf_index"]
    if not isinstance(size, int) or not isinstance(position, int) or not 0 <= position < size:
        raise ValueError("invalid_index_position")
    path = [bytes.fromhex(value) for value in result["inclusion_proof"]]
    if _inclusion(leaf, position, size, path) != bytes.fromhex(sth["root_hash"]):
        raise ValueError("index_inclusion_failed")
    evidence = result["evidence"]
    if hashlib.sha256(_jcs(evidence)).hexdigest() != record["anchor"]["proof_ref"]:
        raise ValueError("index_evidence_mismatch")
    intent = evidence["intent"]
    if evidence.get("intent_version") != 2 or intent["audience"] != INDEX_ID:
        raise ValueError("index_intent_version")
    if any(intent[k] != record[k] for k in ("id", "subject_key", "next_hop", "media_type", "prev")):
        raise ValueError("index_intent_mismatch")
    if record["issued_at"] > intent["not_after"]:
        raise ValueError("expired_index_intent")
    subject = Ed25519PublicKey.from_public_bytes(_raw_key(record["subject_key"]))
    subject.verify(
        base64.b64decode(evidence["subject_sig"], validate=True),
        b"nanda-index-v3/intent-v2:" + _jcs({k: intent[k] for k in INTENT_FIELDS}),
    )
    return url


def resolve(
    index_url: str, identifier: str, root_key: str, *, expected_url: str | None = None
) -> str:
    response = httpx.get(
        index_url.rstrip("/") + "/v1/resolve", params={"id": identifier}, timeout=10
    )
    response.raise_for_status()
    return verify_resolution(
        response.json(), expected_id=identifier, root_key=root_key, expected_url=expected_url
    )


def register(index_url: str, seed: bytes, role: str, card_url: str) -> dict:
    identifier = agent_id(seed, role)
    payload = {
        "id": identifier,
        "subject_key": subject_key(seed),
        "next_hop": card_url,
        "media_type": MEDIA_TYPE,
        "anchor_type": "key",
    }
    with httpx.Client(timeout=10) as client:
        response = client.post(index_url.rstrip("/") + "/v1/register", json=payload)
        response.raise_for_status()
        challenge = response.json()["challenge"]
        if (
            any(challenge[k] != payload[k] for k in ("id", "subject_key", "next_hop", "media_type"))
            or challenge["audience"] != INDEX_ID
        ):
            raise ValueError("index_challenge_mismatch")
        body = {k: challenge[k] for k in INTENT_FIELDS}
        signature = Ed25519PrivateKey.from_private_bytes(seed).sign(
            b"nanda-index-v3/intent-v2:" + _jcs(body)
        )
        proved = client.post(
            index_url.rstrip("/") + "/v1/prove",
            json={
                "challenge_id": challenge["challenge_id"],
                "response": {"subject_sig": base64.b64encode(signature).decode()},
            },
        )
        proved.raise_for_status()
        return proved.json()
