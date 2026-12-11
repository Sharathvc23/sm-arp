"""End-to-end signed exchanges across the four demo roles."""

from __future__ import annotations

import base64
import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import jcs
import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from examples.live_receipts import app as demo
from examples.live_receipts.index import (
    INDEX_ID,
    MEDIA_TYPE,
    agent_id,
    subject_key,
    verify_resolution,
)
from sm_arp import Identity
from sm_arp.task_status_feed import SqliteTaskStatusFeed
from sm_arp.task_status_monitor import TaskStatusMonitor


@pytest.mark.parametrize(
    ("case_id", "wrong_part", "expected"),
    [("home", False, "accepted"), ("cafe", True, "rejected"), ("robot", False, "accepted")],
)
def test_four_agent_exchange(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    case_id: str,
    wrong_part: bool,
    expected: str,
) -> None:
    identities = {role: Identity.generate() for role in demo.ROLES}
    monkeypatch.setattr(demo, "DATA_DIR", tmp_path)
    monkeypatch.setattr(demo, "ROLE", "requester")
    monkeypatch.setattr(demo, "identity", identities["requester"])
    monkeypatch.setattr(demo, "TOKEN", "agent-token-for-local-test")
    monkeypatch.setattr(demo, "FEED_TOKEN", "feed-token-for-local-test")
    monkeypatch.setattr(
        demo,
        "PEERS",
        {
            role: {"did": signer.did, "id": role, "url": "https://example.test"}
            for role, signer in identities.items()
        },
    )

    def call(role: str, _path: str, payload: dict) -> dict:
        monkeypatch.setattr(demo, "ROLE", role)
        monkeypatch.setattr(demo, "identity", identities[role])
        try:
            if role == "supplier":
                return demo.supply(demo.SupplyRequest(**payload), "Bearer " + demo.TOKEN)
            if role == "inspector":
                return demo.inspect(demo.InspectRequest(**payload), "Bearer " + demo.TOKEN)
            monitor = TaskStatusMonitor(
                tmp_path / "monitor.sqlite",
                signer=identities["monitor"],
                trusted_log_did=identities["requester"].did,
            )
            feed = SqliteTaskStatusFeed(
                tmp_path / "status.sqlite", trusted_log_did=identities["requester"].did
            )
            attestation = monitor.sync(feed, max_checkpoint_age_seconds=300)
            return {
                "status": monitor.status(),
                "attestation": attestation,
                "publications": monitor.publications()[-1:],
            }
        finally:
            monkeypatch.setattr(demo, "ROLE", "requester")
            monkeypatch.setattr(demo, "identity", identities["requester"])

    monkeypatch.setattr(demo, "_post", call)
    started = demo.run(demo.RunRequest(case_id=case_id, wrong_part=wrong_part))
    story = demo.get_run(started["id"])
    assert started["outcome"] == expected
    assert story["outcome"] == expected
    assert story["checks"]["status"] == "verified"
    assert story["monitor"]["status"]["state"] == "healthy"
    assert story["artifact"]["delivered_sku"] == (
        "WRONG-99" if wrong_part else demo.CASES[case_id]["sku"]
    )


def test_index_resolution_checks_subject_and_log_signatures() -> None:
    root = Ed25519PrivateKey.generate()
    agent = Ed25519PrivateKey.generate()
    seed = agent.private_bytes_raw()
    root_key = (
        "u" + base64.urlsafe_b64encode(root.public_key().public_bytes_raw()).rstrip(b"=").decode()
    )
    identifier = agent_id(seed, "supplier")
    url = "https://supplier.example/.well-known/agent-card.json"
    now = datetime.now(UTC)
    issued = (now - timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    expires = (now + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    intent = {
        "id": identifier,
        "subject_key": subject_key(seed),
        "next_hop": url,
        "media_type": MEDIA_TYPE,
        "nonce": "test-nonce",
        "audience": INDEX_ID,
        "not_after": expires,
        "prev": None,
    }
    evidence = {
        "anchor_type": "key",
        "intent_version": 2,
        "intent": intent,
        "subject_sig": base64.b64encode(
            agent.sign(b"nanda-index-v3/intent-v2:" + jcs.canonicalize(intent))
        ).decode(),
    }
    record = {
        "id": identifier,
        "subject_key": subject_key(seed),
        "next_hop": url,
        "media_type": MEDIA_TYPE,
        "anchor": {
            "type": "key",
            "proof_ref": hashlib.sha256(jcs.canonicalize(evidence)).hexdigest(),
        },
        "seq": 1,
        "prev": None,
        "issued_at": issued,
        "expires_at": expires,
        "key_id": "root-1",
    }
    record["sig"] = base64.b64encode(
        root.sign(b"nanda-index-v3/record:" + jcs.canonicalize(record))
    ).decode()
    leaf = hashlib.sha256(jcs.canonicalize(record)).digest()
    sth = {
        "tree_size": 1,
        "root_hash": hashlib.sha256(b"\x00" + leaf).hexdigest(),
        "timestamp": issued,
        "key_id": "root-1",
        "signed_time": issued,
    }
    sth["sig"] = base64.b64encode(
        root.sign(b"nanda-index-v3/sth:" + jcs.canonicalize(sth))
    ).decode()
    result = {
        "record": record,
        "sth": sth,
        "leaf_index": 0,
        "inclusion_proof": [],
        "evidence": evidence,
    }
    assert verify_resolution(result, expected_id=identifier, root_key=root_key) == url
    replaced = {**result, "record": {**record, "next_hop": "https://attacker.example"}}
    with pytest.raises(InvalidSignature):
        verify_resolution(replaced, expected_id=identifier, root_key=root_key)
    wrong_root = (
        "u" + base64.urlsafe_b64encode(agent.public_key().public_bytes_raw()).rstrip(b"=").decode()
    )
    with pytest.raises(InvalidSignature):
        verify_resolution(result, expected_id=identifier, root_key=wrong_root)
