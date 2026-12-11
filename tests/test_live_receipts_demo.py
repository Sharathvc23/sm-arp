"""End-to-end signed exchanges across the four demo roles."""

from __future__ import annotations

import base64
import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import jcs
import pytest
from a2a.helpers import new_raw_part
from a2a.types import Message, Role, SendMessageRequest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from google.protobuf.json_format import MessageToDict

from examples.live_receipts import a2a_service
from examples.live_receipts import app as demo
from examples.live_receipts.a2a_service import add_routes, agent_card, validate_card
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


@pytest.mark.parametrize("role", demo.ROLES)
def test_a2a_card_has_streaming_interfaces_and_role_skill(role: str) -> None:
    url = f"https://{role}.example"
    card = MessageToDict(agent_card(role, demo.NAMES[role], url))
    validate_card(card, role=role, name=demo.NAMES[role], base_url=url)
    assert card["capabilities"]["streaming"] is True
    assert {item["protocolBinding"] for item in card["supportedInterfaces"]} == {
        "JSONRPC", "HTTP+JSON"
    }
    with pytest.raises(ValueError, match="agent_card_mismatch"):
        validate_card(
            {**card, "capabilities": {"streaming": False}},
            role=role,
            name=demo.NAMES[role],
            base_url=url,
        )


@pytest.mark.asyncio
async def test_a2a_jsonrpc_and_rest_stream_exact_receipt_numbers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = FastAPI()
    signed_result = {"receipt": {"issued_at": 1734000000, "large_counter": 9007199254740993}}
    add_routes(
        service,
        "supplier",
        "Bela",
        "https://supplier.example",
        lambda _role, payload: {**signed_result, "input": payload},
    )
    body = {"operation": "supply", "payload": {"quantity": 9007199254740993}}
    message = Message(
        message_id=str(uuid.uuid4()),
        role=Role.ROLE_USER,
        parts=[new_raw_part(json.dumps(body).encode(), "application/json")],
    )
    params = MessageToDict(SendMessageRequest(message=message))
    transport = httpx.ASGITransport(app=service)
    rpc_stream = ""
    async with httpx.AsyncClient(
        transport=transport, base_url="https://supplier.example"
    ) as client:
        for path, data in (
            (
                "/a2a/v1",
                {
                    "jsonrpc": "2.0",
                    "id": "test",
                    "method": "SendStreamingMessage",
                    "params": params,
                },
            ),
            ("/message:stream", params),
        ):
            response = await client.post(path, json=data, headers={"A2A-Version": "1.0"})
            assert response.status_code == 200, response.text
            assert "text/event-stream" in response.headers["content-type"]
            if path == "/a2a/v1":
                rpc_stream = response.text
            events = [
                json.loads(line[5:].strip())
                for line in response.text.splitlines()
                if line.startswith("data:")
            ]
            assert len(events) >= 4
            if path == "/a2a/v1":
                events = [event["result"] for event in events]
            assert events[0]["task"]["status"]["state"] == "TASK_STATE_SUBMITTED"
            artifact = next(
                event["artifactUpdate"]["artifact"]
                for event in events
                if "artifactUpdate" in event
            )
            assert json.loads(base64.b64decode(artifact["parts"][0]["raw"])) == {
                **signed_result,
                "input": body["payload"],
            }
            assert events[-1]["statusUpdate"]["status"]["state"] == "TASK_STATE_COMPLETED"
    original_client = httpx.Client
    transport = httpx.MockTransport(
        lambda _request: httpx.Response(
            200, headers={"content-type": "text/event-stream"}, text=rpc_stream
        )
    )
    monkeypatch.setattr(
        a2a_service.httpx,
        "Client",
        lambda **kwargs: original_client(transport=transport, **kwargs),
    )
    assert a2a_service.stream_call(
        "https://supplier.example", "test-token", "supply", body["payload"]
    ) == {**signed_result, "input": body["payload"]}


def test_a2a_requires_agent_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(demo, "TOKEN", "test-only-secret")
    from fastapi.testclient import TestClient

    with TestClient(demo.app) as client:
        response = client.post("/a2a/v1", json={})
    assert response.status_code == 401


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
