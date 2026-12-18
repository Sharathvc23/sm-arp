from __future__ import annotations

import base64
import copy
import json
import socket
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sm_arp_task.interop.agent_receipts import canonical, reference, verify_external
from sm_arp_task.task_acceptance import (
    artifact,
    digest,
    export_bundle,
    issue_decision,
    record_delivery,
    verify_exchange,
)
from sm_arp_task.tests.test_task_acceptance import AT, DATA, PROVIDER, REQUESTER, fixture

from sm_arp import chain_link

VECTOR = Path(__file__).parents[4] / "vectors/agent-receipts/0.7.0/upstream-python.json"


def foreign_fixture() -> tuple[dict[str, Any], dict[tuple[str, str], bytes]]:
    v = json.loads(VECTOR.read_text())
    r = v["receipt"]
    return r, {
        (r["issuer"]["id"], r["proof"]["verificationMethod"]): base64.b64decode(v["public_key"])
    }


def resign_foreign(r: dict[str, Any]) -> None:
    signature = Ed25519PrivateKey.from_private_bytes(b"f" * 32).sign(
        canonical(r, include_proof=False)
    )
    r["proof"]["proofValue"] = "u" + base64.urlsafe_b64encode(signature).decode().rstrip("=")


def test_upstream_sdk_fixture_verifies_without_rewriting() -> None:
    r, keys = foreign_fixture()
    before = copy.deepcopy(r)
    result = verify_external(r, keys=keys, expected=reference(r))
    assert result.ok and result.signature == "verified"
    assert result.authority == result.chain == result.custody == "not_checked"
    assert r == before


@pytest.mark.parametrize(
    "mutation,reason",
    [
        ("version", "unsupported_version"),
        ("context", "unsupported_context"),
        ("body", "invalid_signature"),
        ("signature", "invalid_signature"),
        ("method", "untrusted_key"),
        ("proof_type", "malformed_receipt"),
        ("date", "malformed_receipt"),
        ("null", "malformed_receipt"),
        ("newline_id", "malformed_receipt"),
        ("timestamp", "unsupported_timestamp"),
    ],
)
def test_foreign_attacks(mutation: str, reason: str) -> None:
    r, keys = foreign_fixture()
    if mutation == "version":
        r["version"] = "0.6.0"
    if mutation == "context":
        r["@context"].append("https://evil.example/context")
    if mutation == "body":
        r["credentialSubject"]["outcome"]["status"] = "failure"
    if mutation == "signature":
        r["proof"]["proofValue"] = "u" + "A" * 86
    if mutation == "method":
        r["proof"]["verificationMethod"] = "attacker-key"
    if mutation == "proof_type":
        r["proof"]["type"] = "SomeOtherSignature"
    if mutation == "date":
        r["issuanceDate"] = "2026-02-30T00:00:00Z"
    if mutation == "null":
        r["credentialSubject"]["action"]["trusted_timestamp"] = None
    if mutation == "newline_id":
        r["id"] += "\n"
    if mutation == "timestamp":
        r["credentialSubject"]["action"]["trusted_timestamp"] = "AAAA"
        resign_foreign(r)
    result = verify_external(r, keys=keys)
    assert not result.ok and result.reason == reason, result


def test_full_reference_binds_proof_and_metadata() -> None:
    r, keys = foreign_fixture()
    ref = reference(r)
    r["proof"]["created"] = "2026-12-12T00:00:00Z"
    # Proof metadata is not issuer-signed in this foreign format, but our reference binds it.
    assert verify_external(r, keys=keys).ok
    assert verify_external(r, keys=keys, expected=ref).reason == "reference_mismatch"
    ref = reference(r)
    ref["issuer"] = "another-issuer"
    assert not verify_external(r, keys=keys, expected=ref).ok
    assert verify_external(r, keys={}).reason == "untrusted_key"


def high_risk() -> tuple[dict[str, Any], dict[tuple[str, str], bytes], dict[str, Any]]:
    r, keys = foreign_fixture()
    s = r["credentialSubject"]
    s["action"]["risk_level"] = "high"
    s["authorization"] = {"grant_ref": "grant-1", "scopes": ["read"], "granted_at": AT}
    resign_foreign(r)
    grant = {
        "subject": s["principal"]["id"],
        "issuer": "https://auth.example",
        "scopes": ["read"],
        "valid_from": "2026-12-10T00:00:00Z",
        "expires_at": "2026-12-12T00:00:00Z",
        "revocation": "not_revoked",
    }
    return r, keys, grant


@pytest.mark.parametrize(
    "mutation,reason",
    [
        ("subject", "PRINCIPAL_GRANT_MISMATCH"),
        ("scope", "GRANT_SCOPE_EXCEEDED"),
        ("expired", "GRANT_NOT_VALID_AT_ACTION_TIME"),
        ("future", "GRANT_NOT_VALID_AT_ACTION_TIME"),
        ("unknown", "GRANT_VALIDITY_UNRESOLVED"),
        ("revoked_unknown", "GRANT_VALIDITY_UNRESOLVED"),
        ("revoked_before", "GRANT_NOT_VALID_AT_ACTION_TIME"),
        ("malformed", "UNGROUNDED_PRINCIPAL"),
    ],
)
def test_grounded_tier(mutation: str, reason: str) -> None:
    r, keys, g = high_risk()
    if mutation == "subject":
        g["subject"] = "other"
    if mutation == "scope":
        g["scopes"] = ["write"]
    if mutation == "expired":
        g["expires_at"] = AT
    if mutation == "future":
        g["valid_from"] = "2026-12-11T00:00:01Z"
    if mutation == "unknown":
        g["revocation"] = "unknown"
    if mutation == "revoked_unknown":
        g["revocation"] = "revoked"
    if mutation == "revoked_before":
        g["revocation"], g["revoked_at"] = "revoked", AT
    if mutation == "malformed":
        g.pop("valid_from")
    result = verify_external(r, keys=keys, grant_resolver=lambda *_: g)
    assert not result.ok and result.reason == reason, result


def test_authority_is_explicit_and_clock_edges_are_closed_open() -> None:
    r, keys, g = high_risk()
    assert verify_external(r, keys=keys).authority == "not_checked"
    assert not verify_external(r, keys=keys, require_authority=True).ok
    assert (
        verify_external(r, keys=keys, grant_resolver=lambda *_: g).authority
        == "valid_at_claimed_time"
    )
    g["valid_from"] = AT
    assert verify_external(r, keys=keys, grant_resolver=lambda *_: g).ok
    assert not verify_external(r, keys=keys, grant_resolver=lambda *_: g, clock_skew_ms=1).ok
    assert not verify_external(r, keys=keys, clock_skew_ms=-1).ok
    g["revocation"], g["revoked_at"] = "revoked", "2026-12-11T00:00:01Z"
    assert verify_external(r, keys=keys, grant_resolver=lambda *_: g).ok

    def unavailable(*_: str) -> None:
        raise RuntimeError("unavailable")

    assert not verify_external(r, keys=keys, grant_resolver=unavailable).ok


def test_foreign_json_and_network_boundary(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("network is forbidden")

    monkeypatch.setattr(socket, "socket", forbidden)
    r, keys = foreign_fixture()
    assert verify_external(r, keys=keys).ok
    assert not verify_external('{"version":"0.7.0","version":"0.7.0"}', keys=keys).ok
    assert not verify_external({"x": float("nan")}, keys=keys).ok


def test_foreign_success_is_not_acceptance() -> None:
    b, opts = fixture()
    r, keys = foreign_fixture()
    delivery = record_delivery(
        PROVIDER,
        b["agreement"],
        artifacts=[artifact("output", DATA, "text/plain")],
        external_receipts=[reference(r)],
        issued_at=AT,
    )
    bundle = export_bundle(
        b["agreement"], deliveries=[delivery], grants=b["grants"], foreign_receipts=[r]
    )
    opts["expected_delivery"] = chain_link(delivery)
    result = verify_exchange(bundle, foreign_keys=keys, **opts)
    assert result.ok and not result.accepted and result.state == "delivered", result
    assert not verify_exchange(bundle, **opts).ok
    decision = issue_decision(
        REQUESTER,
        b["agreement"],
        delivery,
        decision="accepted",
        results=[{"criterion_id": "check-1", "status": "pass", "evidence_digests": [digest(DATA)]}],
        accepted_artifacts=["output"],
        issued_at=AT,
    )
    bundle["decisions"] = [decision]
    result = verify_exchange(bundle, foreign_keys=keys, **opts)
    assert result.accepted and result.checks["foreign_authority"] == "not_fully_checked", result
    assert not verify_exchange(bundle, foreign_keys=keys, require_foreign_authority=True, **opts).ok
    bundle.pop("foreign_receipts")
    assert verify_exchange(bundle, foreign_keys=keys, **opts).reason == "foreign_evidence_missing"


def test_required_foreign_authority_cannot_be_omitted() -> None:
    b, opts = fixture()
    assert (
        verify_exchange(b, require_foreign_authority=True, **opts).reason
        == "foreign_evidence_required"
    )
    bad_policy: Any = "yes"
    assert not verify_exchange(b, require_foreign_authority=bad_policy, **opts).ok
