"""Rules tightened in 0.6.1, one test per rule.

WHO GRANTS   a grant counts only when its principal issued it, or an issuer the
             verifier itself trusts
REVOCATIONS  the ``revocations`` argument cannot silently lose what it was given
CO-SIGNING   hostile requests are refused, never raised on; a replay signs
             nothing new; the log always holds what was co-signed
IDS          an identifier with a trailing newline is not the identifier
"""

from __future__ import annotations

import base64
import copy
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from sm_arp import (
    COSIGN_RESPONSE_TYPE,
    Identity,
    ReceiptLog,
    answer_cosign_request,
    apply_cosign_response,
    attach_witness,
    build_action,
    canonical_bytes,
    cosign_request,
    issue_counterpart,
    issue_receipt,
    receipt_hash,
    verify_authority_chain,
    verify_receipt,
    witness_receipt,
)
from sm_arp.cosign import COSIGN_REFUSAL_REASONS, MAX_RECEIPT_DEPTH
from sm_arp.vrp import cosign_receipt, is_corroborated

PRINCIPAL = Identity.from_seed(b"p" * 32)
AGENT = Identity.from_seed(b"a" * 32)
STRANGER = Identity.from_seed(b"s" * 32)
ALICE = Identity.from_seed(b"A" * 32)
BOB = Identity.from_seed(b"B" * 32)

GRANTED_AT = "2026-03-01T00:00:00Z"
BEFORE = "2026-03-02T00:00:00Z"
ACTED_AT = "2026-03-03T00:00:00Z"


def _grant(issuer: Identity = PRINCIPAL, *, to: Identity = AGENT) -> dict[str, Any]:
    """A grant that names PRINCIPAL as its principal, signed by ``issuer``."""
    return issue_receipt(
        issuer,
        principal_did=PRINCIPAL.did,
        issued_at=GRANTED_AT,
        action=build_action(
            category="authority_granted",
            human_summary="Granted data sharing.",
            machine_payload={
                "granted_to_did": to.did,
                "granted_scope": ["data_shared"],
                "grant_expires_at": "2099-01-01T00:00:00Z",
            },
        ),
    )


def _action(grant: dict[str, Any], *, issuer: Identity = AGENT) -> dict[str, Any]:
    return issue_receipt(
        issuer,
        principal_did=PRINCIPAL.did,
        issued_at=ACTED_AT,
        action=build_action(
            category="data_shared",
            human_summary="Shared the report.",
            granted_by_receipt_id=grant["receipt_id"],
        ),
    )


def _revocation(grant: dict[str, Any]) -> dict[str, Any]:
    return issue_receipt(
        PRINCIPAL,
        principal_did=PRINCIPAL.did,
        issued_at=BEFORE,
        action=build_action(
            category="authority_revoked",
            human_summary="Revoked data sharing.",
            machine_payload={"revokes_receipt_id": grant["receipt_id"]},
        ),
    )


def _payment(**issue: Any) -> dict[str, Any]:
    return issue_receipt(
        ALICE,
        principal_did=ALICE.did,
        issued_at=issue.pop("issued_at", ACTED_AT),
        action=build_action(
            category="payment_sent",
            human_summary="Paid Bob five dollars.",
            counterparty_did=BOB.did,
            amount_cents=-500,
        ),
        **issue,
    )


def _bobs_side(original: dict[str, Any]) -> dict[str, Any]:
    return issue_counterpart(
        BOB,
        original,
        principal_did=BOB.did,
        issued_at=ACTED_AT,
        action=build_action(
            category="payment_received",
            human_summary="Alice paid me five dollars.",
            counterparty_did=ALICE.did,
            amount_cents=500,
        ),
    )


def _yes(_receipt: dict[str, Any]) -> bool:
    return True


def _never(_receipt: dict[str, Any]) -> bool:
    raise AssertionError("confirm must not be asked")


@pytest.fixture
def log(tmp_path: Path) -> ReceiptLog:
    return ReceiptLog(tmp_path / "bob.sqlite")


# ── WHO GRANTS ────────────────────────────────────────────────────────


def test_a_grant_the_agent_wrote_to_itself_authorizes_nothing() -> None:
    """The attack: the agent signs a grant in the principal's name. The grant's
    signature is genuine (the agent's own), so only the issuer rule stops it."""
    forged = _grant(issuer=AGENT)
    assert verify_receipt(forged).ok, "the forged grant is a well-signed receipt"
    action = _action(forged)
    grants = {forged["receipt_id"]: forged}
    for verdict in (
        verify_authority_chain(action, grants),
        verify_receipt(action, grants=grants),
    ):
        assert (verdict.ok, verdict.stage) == (False, "authority_chain")
        assert "was not issued by its principal" in verdict.detail


def test_a_grant_signed_by_a_third_party_authorizes_nothing() -> None:
    forged = _grant(issuer=STRANGER)
    verdict = verify_authority_chain(_action(forged), {forged["receipt_id"]: forged})
    assert (verdict.ok, verdict.stage) == (False, "authority_chain")


def test_the_principals_own_grant_still_authorizes() -> None:
    grant = _grant()
    grants = {grant["receipt_id"]: grant}
    assert verify_authority_chain(_action(grant), grants).ok
    assert verify_receipt(_action(grant), grants=grants).ok


def test_an_issuer_the_verifier_trusts_may_grant_for_a_principal() -> None:
    delegated = _grant(issuer=STRANGER)
    action = _action(delegated)
    grants = {delegated["receipt_id"]: delegated}
    for trusted in ([STRANGER.did], (STRANGER.did,), {STRANGER.did}, frozenset({STRANGER.did})):
        assert verify_authority_chain(action, grants, trusted_grant_issuers=trusted).ok
        assert verify_receipt(action, grants=grants, trusted_grant_issuers=trusted).ok
    # Trusting someone else does not help, and an empty collection trusts no one.
    for trusted in ([AGENT.did], []):
        assert not verify_authority_chain(action, grants, trusted_grant_issuers=trusted).ok


def test_trusted_grant_issuers_is_a_collection_of_dids() -> None:
    grant = _grant()
    action, grants = _action(grant), {grant["receipt_id"]: grant}
    bad: list[Any] = [STRANGER.did, b"did", {STRANGER.did: True}, [STRANGER.did, 7]]
    for value in bad:
        with pytest.raises(TypeError):
            verify_authority_chain(action, grants, trusted_grant_issuers=value)
        with pytest.raises(TypeError):
            verify_receipt(action, grants=grants, trusted_grant_issuers=value)
    with pytest.raises(ValueError, match="no effect without grants"):
        verify_receipt(action, trusted_grant_issuers=[STRANGER.did])


# ── REVOCATIONS ───────────────────────────────────────────────────────


def test_one_revocation_passed_on_its_own_revokes() -> None:
    """A receipt is itself a mapping. Read as "a mapping of receipts" its values
    are strings and objects, and the revocation would be dropped."""
    grant = _grant()
    action, grants = _action(grant), {grant["receipt_id"]: grant}
    revocation = _revocation(grant)
    for held in (revocation, [revocation], (revocation,), {"any key": revocation}):
        for verdict in (
            verify_authority_chain(action, grants, revocations=held),
            verify_receipt(action, grants=grants, revocations=held),
        ):
            assert (verdict.ok, verdict.stage) == (False, "authority_chain"), type(held)
            assert "was revoked" in verdict.detail


def test_revocations_that_would_be_empty_on_a_second_read_are_refused() -> None:
    """A generator reused for a second verification yields nothing there, and the
    revoked grant would pass. Refused up front, on the first use too."""
    grant = _grant()
    action, grants = _action(grant), {grant["receipt_id"]: grant}
    revocation = _revocation(grant)
    one_shots: list[Any] = [
        iter([revocation]),
        (r for r in [revocation]),
        map(copy.deepcopy, [revocation]),
        iter({"k": revocation}.values()),
    ]
    for held in one_shots:
        with pytest.raises(TypeError, match="one-shot iterator"):
            verify_authority_chain(action, grants, revocations=held)
    with pytest.raises(TypeError, match="one-shot iterator"):
        verify_receipt(action, grants=grants, revocations=iter([revocation]))
    # A dict view is not one-shot: it can be read again.
    assert not verify_authority_chain(action, grants, revocations={"k": revocation}.values()).ok


def test_revocations_given_as_text_or_a_number_are_refused() -> None:
    grant = _grant()
    action, grants = _action(grant), {grant["receipt_id"]: grant}
    bad: list[Any] = ["authority_revoked", b"bytes", 7]
    for held in bad:
        with pytest.raises(TypeError):
            verify_authority_chain(action, grants, revocations=held)


def test_no_revocations_and_empty_revocations_both_accept() -> None:
    grant = _grant()
    action, grants = _action(grant), {grant["receipt_id"]: grant}
    empties: list[Any] = [None, [], (), {}]
    for held in empties:
        assert verify_authority_chain(action, grants, revocations=held).ok


# ── CO-SIGNING: hostile requests ──────────────────────────────────────


def test_a_request_with_a_malformed_receipt_is_refused_not_raised(log: ReceiptLog) -> None:
    good = _payment()
    deep: Any = "leaf"
    for _ in range(MAX_RECEIPT_DEPTH + 5):
        deep = {"n": deep}
    very_deep: Any = "leaf"
    for _ in range(50_000):
        very_deep = [very_deep]
    hostile: list[dict[str, Any]] = [
        {**good, "receipt_id": [good["receipt_id"]]},
        {**good, "receipt_id": 7},
        {**good, "receipt_id": ""},
        {**good, "issuer_did": None},
        {**good, "issuer_did": {"did": ALICE.did}},
        {**good, "evidence": []},
        {**good, "evidence": "none"},
        {**good, "evidence": {"witness_signatures": "sig"}},
        {**good, "evidence": {"witness_signatures": {"0": {}}}},
        {**good, "extensions": {"x": deep}},
        {**good, "extensions": {"x": very_deep}},
    ]
    for receipt in hostile:
        result = witness_receipt(receipt, BOB, confirm=_never, log=log)
        assert (result.ok, result.reason, result.witness) == (False, "invalid_receipt", None)
        response = answer_cosign_request(
            {"type": cosign_request(good)["type"], "receipt": receipt},
            BOB,
            confirm=_never,
            log=log,
        )
        assert (response["status"], response["reason"]) == ("refused", "invalid_receipt")
        assert (
            attach_witness(dict(receipt), cosign_receipt(good, signing_key_bytes=b"B" * 32))
            is False
        )
    assert log.get(good["receipt_id"], ALICE.did) is None


def test_a_receipt_signed_with_an_empty_evidence_object_cannot_be_cosigned() -> None:
    """With a co-signature attached, the canonical form drops an ``evidence`` that
    holds nothing else, and the issuer's signature no longer covers those bytes."""
    receipt = _payment()
    receipt["evidence"] = {}
    receipt["signature"] = base64.b64encode(
        ALICE.sign(canonical_bytes(receipt, include_signature=False))
    ).decode("ascii")
    assert verify_receipt(receipt).ok, "the issuer really signed an empty evidence object"

    entry = cosign_receipt(receipt, signing_key_bytes=b"B" * 32)
    by_hand = {**receipt, "evidence": {"witness_signatures": [entry]}}
    assert not verify_receipt(by_hand).ok, "which is why it must not be attached"

    result = witness_receipt(receipt, BOB, confirm=_never)
    assert (result.ok, result.reason) == (False, "invalid_receipt")
    assert attach_witness(receipt, entry) is False
    assert receipt["evidence"] == {} and verify_receipt(receipt).ok


def test_a_forged_second_version_is_invalid_not_a_conflict(log: ReceiptLog) -> None:
    """``conflict`` tells the asker that the witness holds another version. Only
    a receipt the issuer really signed, shown to its real counterparty, earns
    that answer; a forgery learns nothing."""
    first = _payment()
    assert witness_receipt(first, BOB, confirm=_yes, log=log).ok
    forged = copy.deepcopy(first)
    forged["action"]["human_summary"] = "Paid Bob five hundred dollars."
    result = witness_receipt(forged, BOB, confirm=_never, log=log)
    assert (result.ok, result.reason) == (False, "invalid_receipt")


# ── CO-SIGNING: replay ────────────────────────────────────────────────


def test_a_replayed_request_gets_the_same_cosignature_and_no_new_receipt(log: ReceiptLog) -> None:
    receipt = _payment()
    request = cosign_request(receipt)
    issued: list[str] = []

    def counterpart(original: dict[str, Any]) -> dict[str, Any]:
        own = _bobs_side(original)
        issued.append(own["receipt_id"])
        return own

    first = answer_cosign_request(request, BOB, confirm=_yes, log=log, counterpart=counterpart)
    assert first["status"] == "cosigned" and "counterpart" in first
    for _ in range(3):
        again = answer_cosign_request(
            request, BOB, confirm=_never, log=log, counterpart=counterpart
        )
        assert again["status"] == "cosigned"
        assert again["witness"] == first["witness"]
        assert "counterpart" not in again
    assert len(issued) == 1, "the counterparty signed one receipt of its own, not four"


def test_a_cosignature_already_given_is_returned_whatever_the_clock_says(log: ReceiptLog) -> None:
    """The freshness window guards the first decision. Applying it to a retry
    would refuse the issuer the co-signature the log says it was given."""
    receipt = _payment()
    at = datetime(2026, 3, 3, 0, 0, 30, tzinfo=UTC)
    first = witness_receipt(receipt, BOB, confirm=_yes, log=log, now=at)
    assert first.ok and first.fresh
    much_later = datetime(2027, 1, 1, tzinfo=UTC)
    again = witness_receipt(receipt, BOB, confirm=_never, log=log, now=much_later)
    assert again.ok and not again.fresh and again.witness == first.witness
    # A receipt never co-signed is still held to the window.
    other = _payment(issued_at="2026-03-03T00:00:01Z")
    stale = witness_receipt(other, BOB, confirm=_never, log=log, now=much_later)
    assert (stale.ok, stale.reason) == (False, "invalid_receipt")


def test_a_failing_counterpart_callback_does_not_lose_the_cosignature(log: ReceiptLog) -> None:
    receipt = _payment()

    def broken(_original: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("the receipt store is down")

    response = answer_cosign_request(
        cosign_request(receipt), BOB, confirm=_yes, log=log, counterpart=broken
    )
    assert response["status"] == "cosigned" and "counterpart" not in response
    assert apply_cosign_response(receipt, response).ok
    assert is_corroborated(receipt)


def test_a_counterpart_callback_cannot_change_what_is_answered(log: ReceiptLog) -> None:
    receipt = _payment()
    before = copy.deepcopy(receipt)

    def meddling(original: dict[str, Any]) -> Any:
        original["action"]["human_summary"] = "Something else."
        return "not a receipt"

    response = answer_cosign_request(
        cosign_request(receipt), BOB, confirm=_yes, log=log, counterpart=meddling
    )
    assert response["status"] == "cosigned" and "counterpart" not in response
    assert receipt == before


def test_retry_after_seconds_is_a_non_negative_whole_number() -> None:
    request = cosign_request(_payment())
    bad: list[Any] = [-1, 1.5, "60", True]
    for value in bad:
        with pytest.raises(ValueError, match="retry_after_seconds"):
            answer_cosign_request(request, BOB, confirm=_yes, retry_after_seconds=value)
    response = answer_cosign_request(request, BOB, confirm=lambda _r: None, retry_after_seconds=0)
    assert (response["status"], response["retry_after_seconds"]) == ("pending", 0)


# ── CO-SIGNING: the record ────────────────────────────────────────────


def test_the_logged_copy_carries_the_cosignature(log: ReceiptLog) -> None:
    receipt = _payment()
    result = witness_receipt(receipt, BOB, confirm=_yes, log=log)
    held = log.get(receipt["receipt_id"], ALICE.did)
    assert held is not None and receipt_hash(held) == receipt_hash(receipt)
    assert result.witness in held["evidence"]["witness_signatures"]
    assert is_corroborated(held)
    assert "evidence" not in receipt, "the caller's receipt is not changed"


def test_a_receipt_logged_before_it_was_cosigned_gains_the_cosignature(log: ReceiptLog) -> None:
    receipt = _payment()
    log.append(copy.deepcopy(receipt))
    held = log.get(receipt["receipt_id"], ALICE.did)
    assert held is not None and not is_corroborated(held)
    result = witness_receipt(receipt, BOB, confirm=_yes, log=log)
    assert result.ok and result.fresh
    held = log.get(receipt["receipt_id"], ALICE.did)
    assert held is not None and is_corroborated(held)


def test_an_entry_under_the_signer_did_alias_is_recognised(log: ReceiptLog) -> None:
    """Readers accept ``signer_did`` for ``witness_did`` (spec §5.1)."""
    receipt = _payment()
    entry = cosign_receipt(receipt, signing_key_bytes=b"B" * 32)
    alias = {"signer_did": entry["witness_did"], "signature": entry["signature"]}
    assert attach_witness(receipt, alias) is True
    assert receipt["evidence"]["witness_signatures"] == [entry], "stored under witness_did"
    assert is_corroborated(receipt)


# ── CO-SIGNING: responses ─────────────────────────────────────────────


def test_a_refusal_reason_outside_the_registry_is_reported_as_plain_refused() -> None:
    receipt = _payment()
    base = {
        "type": COSIGN_RESPONSE_TYPE,
        "receipt_id": receipt["receipt_id"],
        "receipt_hash": receipt_hash(receipt),
        "status": "refused",
    }
    for reason in COSIGN_REFUSAL_REASONS:
        assert apply_cosign_response(receipt, {**base, "reason": reason}).reason == reason
    odd: list[Any] = ["<script>", "cosigned", "x" * 10_000, 7, None, ["declined"]]
    for reason in odd:
        outcome = apply_cosign_response(receipt, {**base, "reason": reason})
        assert (outcome.status, outcome.reason) == ("refused", "refused")
    assert "evidence" not in receipt


def test_an_oversized_signature_is_not_a_cosignature() -> None:
    receipt = _payment()
    entry = cosign_receipt(receipt, signing_key_bytes=b"B" * 32)
    padded = {**entry, "signature": entry["signature"] + "=" * 100_000}
    assert attach_witness(receipt, padded) is False
    receipt["evidence"] = {"witness_signatures": [padded]}
    assert is_corroborated(receipt) is False


def test_is_corroborated_never_raises_on_junk() -> None:
    good = _payment()
    junk: list[Any] = [
        None,
        "receipt",
        [],
        {},
        {"action": "payment_sent"},
        {**good, "action": None},
        {**good, "evidence": []},
        {**good, "evidence": {"witness_signatures": "sig"}},
        {**good, "evidence": {"witness_signatures": [None, 7, [], {}, {"witness_did": 7}]}},
        {**good, "evidence": {"witness_signatures": [{"witness_did": BOB.did, "signature": 7}]}},
        {**good, "issued_at": float("nan"), "evidence": {"witness_signatures": [{}]}},
    ]
    for receipt in junk:
        assert is_corroborated(receipt) is False


# ── the counterparty's own receipt ────────────────────────────────────


def test_a_counterpart_is_not_issued_for_an_original_that_does_not_verify() -> None:
    original = _payment()
    assert _bobs_side(original)
    tampered = copy.deepcopy(original)
    tampered["action"]["human_summary"] = "Paid Bob nothing."
    with pytest.raises(ValueError, match="the original does not verify"):
        _bobs_side(tampered)


# ── IDS ───────────────────────────────────────────────────────────────


def test_an_identifier_with_a_trailing_newline_is_refused_at_issue() -> None:
    rid = "0b9d5f5e-3c1a-4d2e-8f6a-7b8c9d0e1f2a"
    assert (
        issue_receipt(
            ALICE,
            principal_did=ALICE.did,
            receipt_id=rid,
            issued_at=ACTED_AT,
            action=build_action(category="message_sent", human_summary="Hello."),
        )["receipt_id"]
        == rid
    )
    for bad_id, bad_instant in ((rid + "\n", ACTED_AT), (rid, ACTED_AT + "\n")):
        with pytest.raises(ValueError):
            issue_receipt(
                ALICE,
                principal_did=ALICE.did,
                receipt_id=bad_id,
                issued_at=bad_instant,
                action=build_action(category="message_sent", human_summary="Hello."),
            )
