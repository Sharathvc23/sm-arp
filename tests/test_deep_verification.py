"""Edges of the math: rejected Ed25519 keys at every verification site, RFC 3339
syntax, authority-chain and direct-grant boundaries, the ledger commitment and its
scores, and the collusion-severance thresholds."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import base58
import jcs
import pytest

from conformance.arp import verify_receipt as harness_verify
from sm_arp import (
    Identity,
    build_action,
    canonical_bytes,
    issue_receipt,
    pubkey_from_did,
    verify_authority_chain,
    verify_direct_grant,
    verify_freshness,
    verify_receipt,
    vrp,
)
from sm_arp.identity import MAX_DID_KEY_CHARS, ed25519_key_problem

NEUTRAL = (1).to_bytes(32, "little")  # the identity point: order 1
CONSTANT_SIG = base64.b64encode(NEUTRAL + bytes(32)).decode()  # R = identity, S = 0
NEUTRAL_DID = "did:key:z" + base58.b58encode(b"\xed\x01" + NEUTRAL).decode()
VECTORS = Path(__file__).parent / "vectors"


def _rejected_keys() -> list[bytes]:
    data = json.loads((VECTORS / "ed25519_rejected_keys.json").read_text("utf-8"))
    return [bytes.fromhex(k) for k in data["small_order"] + data["non_canonical"]]


# ── rejected Ed25519 keys ───────────────────────────────────────────


def test_key_problem_refuses_every_listed_key_and_no_real_key() -> None:
    for key in _rejected_keys():
        assert ed25519_key_problem(key) is not None
    for _ in range(200):
        real = Identity.generate()
        assert ed25519_key_problem(pubkey_from_did(real.did).public_bytes_raw()) is None
    assert ed25519_key_problem(bytes(31)) is not None


def _forged_receipt(i: int) -> dict[str, Any]:
    return {
        "version": "arp/0.1",
        "receipt_id": f"6f1c2a3b-4d5e-4f60-8a7b-{i:012x}",
        "issuer_did": NEUTRAL_DID,
        "principal_did": NEUTRAL_DID,
        "issued_at": "2026-05-21T14:23:01Z",
        "action": {
            "category": "data_shared",
            "human_summary": f"Shared item {os.urandom(4).hex()}.",
            "outcome": "completed",
        },
        "signature": CONSTANT_SIG,
    }


def test_constant_signature_under_the_neutral_key_verifies_nothing() -> None:
    """Before the key check, this one signature verified every receipt body."""
    for i in range(40):
        r = _forged_receipt(i)
        res = verify_receipt(r, pq_policy="classical")
        assert (res.ok, res.stage) == (False, "signature")
        assert "small-order" in res.detail
        assert harness_verify(r).ok is False


def test_constant_witness_signature_does_not_corroborate() -> None:
    me = Identity.generate()
    r = issue_receipt(
        me,
        principal_did=me.did,
        action=build_action(
            category="data_shared", human_summary="x.", counterparty_did=NEUTRAL_DID
        ),
    )
    r["evidence"] = {
        "witness_signatures": [{"witness_did": NEUTRAL_DID, "signature": CONSTANT_SIG}]
    }
    assert vrp.is_corroborated(r) is False


def test_constant_signature_attestation_is_invalid() -> None:
    record: dict[str, Any] = {"id": "agent-1"}
    claim = {
        "attested_by": NEUTRAL_DID,
        "subject": "agent-1",
        "facts_digest": vrp.facts_digest(record),
        "lifecycle": "active",
        "revoked": False,
        "version": 1,
        "as_of": "2026-01-01T00:00:00Z",
    }
    record["attestation"] = {**claim, "signature": CONSTANT_SIG}
    assert vrp.verify_attestation(record).stage == "attestation_invalid"


def test_did_key_length_is_bounded_before_decoding() -> None:
    assert MAX_DID_KEY_CHARS == 64  # an Ed25519 did:key has 56 characters
    long_did = "did:key:z" + "1" * 56  # 65 characters
    with pytest.raises(ValueError, match="the limit is"):
        pubkey_from_did(long_did)


# ── RFC 3339 syntax ─────────────────────────────────────────────────

P, A = Identity.generate(), Identity.generate()


def _grant(expires: str, issued: str = "2026-01-01T00:00:00Z") -> dict[str, Any]:
    return issue_receipt(
        P,
        principal_did=P.did,
        issued_at=issued,
        action=build_action(
            category="authority_granted",
            human_summary="Granted.",
            machine_payload={
                "granted_scope": ["data_shared"],
                "granted_to_did": A.did,
                "grant_expires_at": expires,
            },
        ),
    )


def _action(grant: dict[str, Any], issued: str, category: str = "data_shared") -> dict[str, Any]:
    return issue_receipt(
        A,
        principal_did=P.did,
        issued_at=issued,
        action=build_action(
            category=category, human_summary="Acted.", granted_by_receipt_id=grant["receipt_id"]
        ),
    )


@pytest.mark.parametrize(
    "expires",
    [
        "20260103T000000Z",  # ISO 8601 basic format
        "2026-01-03 00:00:00Z",  # space for T
        "2026-01-03T00:00Z",  # no seconds
        "2026-W01-6T00:00:00Z",  # week date
        "2026-01-03T00:00:00+01",  # hour-only offset
        "2026-01-03T00:00:00,5Z",  # comma fraction
        "2026-01-03",  # date only
    ],
)
def test_grant_expiry_that_is_not_rfc3339_is_malformed(expires: str) -> None:
    grant = _grant(expires)
    act = _action(grant, "2026-01-02T00:00:00Z")
    assert verify_authority_chain(act, {grant["receipt_id"]: grant}).stage == "authority_chain"
    at = datetime(2026, 1, 2, 1, tzinfo=UTC)
    assert verify_direct_grant(act, grant, at=at).ok is False


def test_freshness_refuses_iso8601_forms_that_are_not_rfc3339() -> None:
    issuer = Identity.generate()
    body = {
        "version": "arp/0.1",
        "receipt_id": "0f0f0f0f-0f0f-4f0f-8f0f-0f0f0f0f0f0f",
        "issuer_did": issuer.did,
        "principal_did": issuer.did,
        "issued_at": "20260521T142301Z",
        "action": build_action(category="message_sent", human_summary="Sent it."),
    }
    sig = issuer.sign(canonical_bytes(body, include_signature=False))
    r = {**body, "signature": base64.b64encode(sig).decode()}
    assert verify_freshness(r, now=datetime(2026, 5, 21, 14, 23, 1, tzinfo=UTC)).ok is False


@pytest.mark.parametrize(
    ("expires", "ok"),
    [
        ("2026-01-02T00:00:00Z", False),  # equal to issued_at: expired
        ("2026-01-02T00:00:00.000001Z", True),
        ("2026-01-02T01:00:00+01:00", False),  # the same instant, other offset
        ("2026-01-02T01:00:01+01:00", True),
    ],
)
def test_grant_expiry_is_compared_as_an_instant_and_is_exclusive(expires: str, ok: bool) -> None:
    grant = _grant(expires)
    act = _action(grant, "2026-01-02T00:00:00Z")
    assert verify_authority_chain(act, {grant["receipt_id"]: grant}).ok is ok


def test_wildcard_scope_authorizes_any_category() -> None:
    grant = issue_receipt(
        P,
        principal_did=P.did,
        issued_at="2026-01-01T00:00:00Z",
        action=build_action(
            category="authority_granted",
            human_summary="Granted.",
            machine_payload={
                "granted_scope": ["*"],
                "granted_to_did": A.did,
                "grant_expires_at": "2026-02-01T00:00:00Z",
            },
        ),
    )
    act = _action(grant, "2026-01-02T00:00:00Z", category="payment_sent")
    assert verify_authority_chain(act, {grant["receipt_id"]: grant}).ok is True


def test_direct_grant_interval_bounds() -> None:
    grant = _grant("2026-01-10T00:00:00Z", issued="2026-01-05T00:00:00Z")
    early = _action(grant, "2026-01-04T23:59:59Z")  # before the grant exists
    assert verify_direct_grant(early, grant, at=datetime(2026, 1, 6, tzinfo=UTC)).ok is False
    act = _action(grant, "2026-01-05T00:00:00Z")
    end = datetime(2026, 1, 10, tzinfo=UTC)
    assert verify_direct_grant(act, grant, at=end - timedelta(microseconds=1)).ok is True
    assert verify_direct_grant(act, grant, at=end).ok is False


# ── ledger commitment and scores ────────────────────────────────────


def _valid(_: dict[str, Any]) -> bool:
    return True


def _receipts(n: int) -> list[dict[str, Any]]:
    me = Identity.generate()
    return [
        issue_receipt(
            me,
            principal_did=me.did,
            issued_at=f"2026-01-01T00:00:{i:02d}Z",
            action=build_action(category="purchase", human_summary=f"Bought {i}."),
        )
        for i in range(n)
    ]


@pytest.mark.parametrize(("n", "repeats"), [(3, 1), (5, 3), (1, 1)])
def test_ledger_that_repeats_a_receipt_is_refused(n: int, repeats: int) -> None:
    """The last node of an odd level is duplicated, so repeating the last receipt
    leaves the root unchanged while each repeat adds to the score."""
    rs = _receipts(n)
    led = vrp.build_ledger(subject="s", receipts=rs, is_valid=_valid, as_of="x")
    padded = rs + [rs[-1]] * repeats
    if n > 1:
        assert vrp.behavioral_merkle_root(padded) == led["behavioral_merkle_root"]
    forged = dict(
        led,
        receipts=padded,
        receipt_count=len(padded),
        reputation_score=vrp.reputation_score(padded, is_valid=_valid),
    )
    assert vrp.verify_ledger(forged, is_valid=_valid).stage == "duplicate_receipt"
    with pytest.raises(ValueError, match="more than once"):
        vrp.build_ledger(subject="s", receipts=padded, is_valid=_valid, as_of="x")


@pytest.mark.parametrize(
    "value", [float("nan"), "NaN", "8", True, None, [8.0], float("inf"), 8.000001]
)
def test_published_score_must_be_the_finite_number(value: object) -> None:
    led = vrp.build_ledger(subject="s", receipts=_receipts(2), is_valid=_valid, as_of="x")
    assert led["reputation_score"] == 10.0
    assert vrp.verify_ledger(led, is_valid=_valid).ok is True
    assert vrp.verify_ledger(dict(led, reputation_score=value), is_valid=_valid).stage == (
        "score_mismatch"
    )
    assert vrp.verify_ledger(dict(led, validity_rate=value), is_valid=_valid).ok is False


@pytest.mark.parametrize("value", [float("nan"), None, "0"])
def test_published_zero_score_must_still_be_a_number(value: object) -> None:
    me = Identity.generate()
    r = issue_receipt(
        me,
        principal_did=me.did,
        action=build_action(
            category="other", human_summary="x.", machine_payload={"action_type_label": "x"}
        ),
    )
    led = vrp.build_ledger(subject="s", receipts=[r], is_valid=_valid, as_of="x")
    assert led["reputation_score"] == 0.0
    assert vrp.verify_ledger(dict(led, reputation_score=value), is_valid=_valid).ok is False


@pytest.mark.parametrize(
    "ledger",
    [
        [1],
        {"receipts": [5]},
        {"receipts": [None]},
        {
            "receipts": [{"action": {}, "issued_at": 1}, {"action": {}, "issued_at": "x"}],
            "receipt_count": 2,
        },
    ],
)
def test_hostile_ledger_is_a_verdict_not_an_exception(ledger: Any) -> None:
    res = vrp.verify_ledger(ledger, is_valid=_valid)
    assert res.ok is False


def test_receipt_count_must_be_exact() -> None:
    led = vrp.build_ledger(subject="s", receipts=_receipts(3), is_valid=_valid, as_of="x")
    for count in (2, 4, True):
        assert vrp.verify_ledger(dict(led, receipt_count=count), is_valid=_valid).stage == (
            "count_mismatch"
        )


def test_unknown_category_weighs_nothing() -> None:
    me = Identity.generate()
    r = issue_receipt(
        me, principal_did=me.did, action=build_action(category="custom_x", human_summary="x.")
    )
    assert vrp.reputation_score([r], is_valid=_valid) == 0.0


# ── strongly connected components and severance ───────────────────


def _reference_sccs(graph: dict[str, dict[str, int]]) -> list[list[str]]:
    """SCCs by mutual reachability (transitive closure): independent of Tarjan."""
    reach = {v: {v} | set(graph[v]) for v in graph}
    changed = True
    while changed:
        changed = False
        for v in graph:
            extra = set().union(*(reach[w] for w in reach[v])) - reach[v]
            if extra:
                reach[v] |= extra
                changed = True
    comps = {tuple(sorted(w for w in graph if w in reach[v] and v in reach[w])) for v in graph}
    return sorted((list(c) for c in comps), key=lambda c: (-len(c), c))


def test_sccs_match_a_reference_on_random_graphs() -> None:
    seed = hashlib.sha256(b"scc").digest()
    for t in range(150):
        n = 1 + seed[t % 32] % 9
        names = [f"d{i}" for i in range(n)]
        graph: dict[str, dict[str, int]] = {v: {} for v in names}
        for i, a in enumerate(names):
            for j, b in enumerate(names):
                h = hashlib.sha256(f"{t}:{i}:{j}".encode()).digest()[0]
                if a != b and h < 70:
                    graph[a][b] = 1
        assert vrp._sccs(graph) == _reference_sccs(graph)


def test_sccs_of_a_long_path_do_not_recurse() -> None:
    n = 5000
    graph = {f"n{i:05d}": ({f"n{i + 1:05d}": 1} if i + 1 < n else {}) for i in range(n)}
    assert len(vrp._sccs(graph)) == n


def _ring(names: list[str], edges: int) -> dict[str, dict[str, int]]:
    """A strongly connected component on ``names`` with exactly ``edges`` edges: a
    cycle first, then the other ordered pairs."""
    graph: dict[str, dict[str, int]] = {v: {} for v in names}
    pairs = [(names[i], names[(i + 1) % len(names)]) for i in range(len(names))]
    pairs += [(a, b) for a in names for b in names if a != b and (a, b) not in pairs]
    for a, b in pairs[:edges]:
        graph[a][b] = 1
    return graph


def _with_anchor(other: dict[str, dict[str, int]]) -> dict[str, dict[str, int]]:
    anchor = _ring([f"h{i}" for i in range(8)], 8 * 7)
    return {**anchor, **other}


def test_density_is_edges_over_n_times_n_minus_1() -> None:
    names = [f"r{i}" for i in range(5)]
    assert vrp._internal_density(_ring(names, 16), set(names)) == 0.8
    assert vrp._internal_density(_ring(names, 20), set(names)) == 1.0


def test_dense_ring_threshold_is_inclusive_at_0_8() -> None:
    names = [f"r{i}" for i in range(5)]
    assert vrp._severed_dids(_with_anchor(_ring(names, 16))) == set(names)  # 16/20 = 0.8
    assert vrp._severed_dids(_with_anchor(_ring(names, 15))) == set()  # 0.75


def test_three_member_ring_is_severed_and_pair_needs_both_directions() -> None:
    tri = [f"t{i}" for i in range(3)]
    assert vrp._severed_dids(_with_anchor(_ring(tri, 6))) == set(tri)
    pair = {"p0": {"p1": 1}, "p1": {"p0": 1}}
    assert vrp._severed_dids(_with_anchor(pair)) == {"p0", "p1"}


def test_one_edge_to_the_anchor_is_enough_to_keep_a_ring() -> None:
    names = [f"r{i}" for i in range(4)]
    graph = _with_anchor(_ring(names, 12))
    graph["r0"]["h0"] = 1
    assert vrp._severed_dids(graph) == set()


# ── attestation fields ──────────────────────────────────────────────


def _attested(**claim_overrides: Any) -> dict[str, Any]:
    me = Identity.generate()
    record: dict[str, Any] = {"id": "agent-1"}
    att = vrp.build_attestation(facts_record=record, signing_key_bytes=me.sk_bytes, as_of="x")
    claim = {k: v for k, v in att.items() if k != "signature"}
    claim.update(claim_overrides)
    sig = me.sign(jcs.canonicalize(claim))
    return {**record, "attestation": {**claim, "signature": base64.b64encode(sig).decode()}}


@pytest.mark.parametrize(
    "overrides", [{"version": 1.9}, {"version": "2"}, {"version": True}, {"lifecycle": "unknown"}]
)
def test_signed_attestation_with_an_impossible_field_is_invalid(overrides: dict[str, Any]) -> None:
    assert vrp.verify_attestation(_attested(**overrides), min_version=1).stage == (
        "attestation_invalid"
    )


@pytest.mark.parametrize(
    "record", [[1], {"id": "a", "attestation": [1]}, {"id": "a", "attestation": "x"}]
)
def test_hostile_facts_record_is_a_verdict(record: Any) -> None:
    assert vrp.verify_attestation(record).ok is False
