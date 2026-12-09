"""``cosign.md`` §2 and §3 — a co-signer that checks, records, and answers.

CHECKS      a receipt that does not verify, or names someone else, is not signed
JUDGMENT    the application's confirm decides; nothing is signed without it
RECORD      what is co-signed is in the log before the signature leaves
CONFLICT    a second version of a receipt already seen is refused
EXCHANGE    request → response → the issuer's receipt gains the co-signature
HOSTILE     junk requests and responses never raise and never change a receipt
"""

from __future__ import annotations

import copy
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from sm_arp import (
    COSIGN_REQUEST_TYPE,
    COSIGN_RESPONSE_TYPE,
    Identity,
    ReceiptLog,
    answer_cosign_request,
    apply_cosign_response,
    attach_witness,
    build_action,
    cosign_request,
    issue_receipt,
    receipt_hash,
    verify_receipt,
    witness_receipt,
)
from sm_arp.vrp import cosign_receipt, is_corroborated

ALICE = Identity.from_seed(b"A" * 32)
BOB = Identity.from_seed(b"B" * 32)
CAROL = Identity.from_seed(b"C" * 32)
ISSUED = "2026-03-03T00:00:00Z"


def _receipt(
    *, counterparty: Identity | None = BOB, issuer: Identity = ALICE, **issue: Any
) -> dict[str, Any]:
    return issue_receipt(
        issuer,
        principal_did=issuer.did,
        issued_at=issue.pop("issued_at", ISSUED),
        action=build_action(
            category="payment_sent",
            human_summary="Paid Bob five dollars.",
            counterparty_did=counterparty.did if counterparty else None,
            amount_cents=-500,
        ),
        **issue,
    )


def _yes(_receipt: dict[str, Any]) -> bool:
    return True


def _never(_receipt: dict[str, Any]) -> bool:
    raise AssertionError("confirm must not be asked")


@pytest.fixture
def log(tmp_path: Path) -> ReceiptLog:
    return ReceiptLog(tmp_path / "bob.sqlite")


# ── CHECKS ────────────────────────────────────────────────────────────


def test_a_confirmed_receipt_is_cosigned_and_the_cosignature_corroborates() -> None:
    receipt = _receipt()
    result = witness_receipt(receipt, BOB, confirm=_yes)
    assert (result.ok, result.reason) == (True, "cosigned")
    assert result.witness == cosign_receipt(receipt, signing_key_bytes=b"B" * 32)
    assert not is_corroborated(receipt), "witness_receipt does not touch the receipt"
    assert attach_witness(receipt, result.witness) and is_corroborated(receipt)


def test_a_receipt_that_does_not_verify_is_not_signed() -> None:
    tampered = _receipt()
    tampered["action"]["amount"]["cents"] = -50_000
    result = witness_receipt(tampered, BOB, confirm=_never)
    assert (result.ok, result.reason, result.witness) == (False, "invalid_receipt", None)
    assert result.detail.startswith("signature:")

    not_receipts: list[Any] = [None, "receipt", [], {}, {"version": "arp/0.1"}]
    for junk in not_receipts:
        result = witness_receipt(junk, BOB, confirm=_never)
        assert (result.ok, result.reason) == (False, "invalid_receipt")


def test_verify_options_reach_the_verifier() -> None:
    """``now=`` makes the co-signer refuse a receipt that is stale or forward-dated."""
    receipt = _receipt()
    late = datetime(2026, 3, 3, 1, 0, 0, tzinfo=UTC)
    stale = witness_receipt(receipt, BOB, confirm=_never, now=late)
    assert (stale.reason, stale.detail.split(":")[0]) == ("invalid_receipt", "freshness")
    on_time = datetime(2026, 3, 3, 0, 1, 0, tzinfo=UTC)
    assert witness_receipt(receipt, BOB, confirm=_yes, now=on_time).ok


def test_only_the_named_counterparty_cosigns() -> None:
    for receipt, signer in (
        (_receipt(), CAROL),  # names Bob
        (_receipt(counterparty=None), BOB),  # names nobody
        (_receipt(counterparty=ALICE), ALICE),  # names its own issuer
    ):
        result = witness_receipt(receipt, signer, confirm=_never)
        assert (result.ok, result.reason, result.witness) == (False, "not_counterparty", None)


# ── JUDGMENT ──────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("answer", "reason"),
    [(False, "declined"), (None, "pending"), (0, "declined"), ("yes", "declined")],
)
def test_only_true_cosigns(answer: Any, reason: str, log: ReceiptLog) -> None:
    result = witness_receipt(_receipt(), BOB, confirm=lambda _r: answer, log=log)
    assert (result.ok, result.reason, result.witness) == (False, reason, None)
    assert log.count() == 0, "nothing is recorded for a receipt that was not co-signed"


def test_confirm_sees_the_receipt_it_is_asked_about() -> None:
    receipt = _receipt()
    seen: list[dict[str, Any]] = []

    def confirm(r: dict[str, Any]) -> bool:
        seen.append(r)
        return bool(r["action"]["amount"]["cents"] == -500)

    assert witness_receipt(receipt, BOB, confirm=confirm).ok
    assert seen == [receipt]


# ── RECORD ────────────────────────────────────────────────────────────


def test_what_is_cosigned_is_in_the_log_with_the_cosignature(log: ReceiptLog) -> None:
    receipt = _receipt()
    result = witness_receipt(receipt, BOB, confirm=_yes, log=log)
    held = log.get(receipt["receipt_id"], ALICE.did)
    assert held is not None and receipt_hash(held) == receipt_hash(receipt)
    assert held["evidence"]["witness_signatures"] == [result.witness]
    assert is_corroborated(held)


def test_asking_again_returns_the_same_cosignature_without_asking_confirm(
    log: ReceiptLog,
) -> None:
    receipt = _receipt()
    first = witness_receipt(receipt, BOB, confirm=_yes, log=log)
    again = witness_receipt(receipt, BOB, confirm=_never, log=log)
    assert again.ok and again.witness == first.witness
    assert log.count() == 1


def test_a_cosignature_already_on_the_receipt_is_kept_in_the_log(log: ReceiptLog) -> None:
    """Carol also witnessed it. Her entry is detached evidence and is stored too."""
    receipt = _receipt()
    carol = cosign_receipt(receipt, signing_key_bytes=b"C" * 32)
    receipt["evidence"] = {"witness_signatures": [carol]}
    result = witness_receipt(receipt, BOB, confirm=_yes, log=log)
    held = log.get(receipt["receipt_id"], ALICE.did)
    assert held is not None
    assert held["evidence"]["witness_signatures"] == [carol, result.witness]


# ── CONFLICT ──────────────────────────────────────────────────────────


def test_a_second_version_of_a_receipt_already_cosigned_is_refused(log: ReceiptLog) -> None:
    rid = "11111111-1111-4111-8111-111111111111"
    first = _receipt(receipt_id=rid)
    assert witness_receipt(first, BOB, confirm=_yes, log=log).ok

    second = issue_receipt(
        ALICE,
        principal_did=ALICE.did,
        issued_at=ISSUED,
        receipt_id=rid,
        action=build_action(
            category="payment_sent",
            human_summary="Paid Bob five hundred dollars.",
            counterparty_did=BOB.did,
            amount_cents=-50_000,
        ),
    )
    assert verify_receipt(second).ok, "each version verifies on its own"
    result = witness_receipt(second, BOB, confirm=_yes, log=log)
    assert (result.ok, result.reason, result.witness) == (False, "conflict", None)
    assert result.detail == "the log holds another receipt under this receipt_id"
    held = log.get(rid, ALICE.did)
    assert held is not None and receipt_hash(held) == receipt_hash(first)


def test_two_receipts_claiming_the_same_predecessor_are_refused(log: ReceiptLog) -> None:
    prev = "sha256:" + "ab" * 32
    assert witness_receipt(_receipt(previous_receipt_hash=prev), BOB, confirm=_yes, log=log).ok
    fork = witness_receipt(_receipt(previous_receipt_hash=prev), BOB, confirm=_yes, log=log)
    assert (fork.ok, fork.reason) == (False, "conflict")
    assert fork.detail.startswith("fork:")


# ── EXCHANGE ──────────────────────────────────────────────────────────


def test_request_response_and_apply(log: ReceiptLog) -> None:
    receipt = _receipt()
    before = receipt_hash(receipt)
    request = cosign_request(receipt)
    assert request == {"type": COSIGN_REQUEST_TYPE, "receipt": receipt}

    response = answer_cosign_request(request, BOB, confirm=_yes, log=log)
    assert response == {
        "type": COSIGN_RESPONSE_TYPE,
        "receipt_hash": before,
        "status": "cosigned",
        "witness": cosign_receipt(receipt, signing_key_bytes=b"B" * 32),
    }

    outcome = apply_cosign_response(receipt, response)
    assert outcome.ok and outcome.status == "cosigned" and outcome.counterpart is None
    assert is_corroborated(receipt) and verify_receipt(receipt).ok
    assert receipt_hash(receipt) == before, "a co-signature does not change the hash"
    # Applying the same response twice adds nothing.
    assert apply_cosign_response(receipt, response).ok
    assert len(receipt["evidence"]["witness_signatures"]) == 1


def test_pending_then_asked_again(log: ReceiptLog) -> None:
    """The asynchronous path: the first answer is "not yet", the same request
    later gets the co-signature."""
    receipt = _receipt()
    request = cosign_request(receipt)
    waiting = answer_cosign_request(
        request, BOB, confirm=lambda _r: None, log=log, retry_after_seconds=60
    )
    assert waiting == {
        "type": COSIGN_RESPONSE_TYPE,
        "receipt_hash": receipt_hash(receipt),
        "status": "pending",
        "retry_after_seconds": 60,
    }
    outcome = apply_cosign_response(receipt, waiting)
    assert (outcome.status, outcome.retry_after_seconds) == ("pending", 60)
    assert "evidence" not in receipt

    # Bob's human approves out of band; Bob's agent records the decision.
    assert witness_receipt(receipt, BOB, confirm=_yes, log=log).ok
    later = answer_cosign_request(request, BOB, confirm=_never, log=log)
    assert apply_cosign_response(receipt, later).ok and is_corroborated(receipt)


@pytest.mark.parametrize(
    ("make", "reason"),
    [
        (lambda: _receipt(counterparty=CAROL), "not_counterparty"),
        (lambda: {**_receipt(), "issued_at": "2020-01-01T00:00:00Z"}, "invalid_receipt"),
    ],
)
def test_a_refusal_names_its_reason_and_leaves_the_receipt_valid(make: Any, reason: str) -> None:
    receipt = make()
    response = answer_cosign_request(cosign_request(receipt), BOB, confirm=_never)
    assert (response["status"], response["reason"]) == ("refused", reason)
    assert "witness" not in response
    good = _receipt()
    refused = {**response, "receipt_hash": receipt_hash(good)}
    outcome = apply_cosign_response(good, refused)
    assert (outcome.status, outcome.reason) == ("refused", reason)
    assert verify_receipt(good).ok and not is_corroborated(good)


def test_a_declined_receipt_is_valid_and_uncorroborated() -> None:
    receipt = _receipt()
    response = answer_cosign_request(cosign_request(receipt), BOB, confirm=lambda _r: False)
    assert (response["status"], response["reason"]) == ("refused", "declined")
    assert apply_cosign_response(receipt, response).status == "refused"
    assert verify_receipt(receipt).ok and not is_corroborated(receipt)


# ── HOSTILE ───────────────────────────────────────────────────────────


_NOT_REQUESTS: list[Any] = [
    None,
    "cosign",
    [],
    {},
    {"type": "something/else", "receipt": {}},
    {"type": COSIGN_REQUEST_TYPE},
    {"type": COSIGN_REQUEST_TYPE, "receipt": None},
    {"type": COSIGN_REQUEST_TYPE, "receipt": "r"},
    {"type": COSIGN_REQUEST_TYPE, "receipt": []},
    {"type": COSIGN_REQUEST_TYPE, "receipt": 3},
]


@pytest.mark.parametrize("request_", _NOT_REQUESTS)
def test_a_malformed_request_is_refused_not_raised(request_: Any) -> None:
    response = answer_cosign_request(request_, BOB, confirm=_never)
    assert response == {
        "type": COSIGN_RESPONSE_TYPE,
        "status": "refused",
        "reason": "malformed_request",
    }


def test_a_request_whose_receipt_cannot_be_hashed_is_refused_without_a_hash() -> None:
    receipt = {**_receipt(), "extensions": {"example.org.weight": float("nan")}}
    response = answer_cosign_request(cosign_request(receipt), BOB, confirm=_never)
    assert response["status"] == "refused" and response["reason"] == "invalid_receipt"
    assert "receipt_hash" not in response


def test_a_cosignature_by_anyone_but_the_counterparty_is_not_attached() -> None:
    """Carol's signature over the receipt is real. She is not who the receipt names."""
    receipt = _receipt()
    carol = cosign_receipt(receipt, signing_key_bytes=b"C" * 32)
    forged = {
        "type": COSIGN_RESPONSE_TYPE,
        "receipt_hash": receipt_hash(receipt),
        "status": "cosigned",
        "witness": carol,
    }
    outcome = apply_cosign_response(receipt, forged)
    assert (outcome.status, outcome.reason) == ("invalid_response", "bad_witness")
    # Carol's signature relabelled as Bob's does not verify under Bob's key.
    relabelled = {**forged, "witness": {**carol, "witness_did": BOB.did}}
    assert apply_cosign_response(receipt, relabelled).status == "invalid_response"
    assert "evidence" not in receipt and not is_corroborated(receipt)


def test_a_response_about_another_receipt_is_not_applied() -> None:
    mine, other = _receipt(), _receipt()
    response = answer_cosign_request(cosign_request(other), BOB, confirm=_yes)
    outcome = apply_cosign_response(mine, response)
    assert (outcome.status, outcome.reason) == ("invalid_response", "wrong_receipt")
    assert "evidence" not in mine


def test_junk_responses_never_raise_and_never_change_the_receipt() -> None:
    receipt = _receipt()
    pristine = copy.deepcopy(receipt)
    h = receipt_hash(receipt)
    base = {"type": COSIGN_RESPONSE_TYPE, "receipt_hash": h}
    not_responses: list[Any] = [
        None,
        "cosigned",
        [],
        {},
        {"type": "something/else"},
        base,
        {**base, "status": "delighted"},
        {**base, "status": "cosigned"},
        {**base, "status": "cosigned", "witness": None},
        {**base, "status": "cosigned", "witness": "sig"},
        {**base, "status": "cosigned", "witness": {"witness_did": BOB.did}},
        {**base, "status": "cosigned", "witness": {"witness_did": BOB.did, "signature": 7}},
        {**base, "status": "cosigned", "witness": {"witness_did": BOB.did, "signature": "AA=="}},
        {"type": COSIGN_RESPONSE_TYPE, "status": "cosigned", "witness": {}},
    ]
    for junk in not_responses:
        outcome = apply_cosign_response(receipt, junk)
        assert outcome.status == "invalid_response" and not outcome.ok, junk
        assert receipt == pristine

    # An unknown reason or a nonsense retry hint is reported in a safe form.
    odd = apply_cosign_response(receipt, {**base, "status": "refused", "reason": ["x"]})
    assert (odd.status, odd.reason) == ("refused", "refused")
    hint = apply_cosign_response(
        receipt, {**base, "status": "pending", "retry_after_seconds": "soon"}
    )
    assert (hint.status, hint.retry_after_seconds) == ("pending", None)
    assert receipt == pristine


def test_attach_witness_refuses_evidence_it_cannot_extend() -> None:
    receipt = _receipt()
    entry = cosign_receipt(receipt, signing_key_bytes=b"B" * 32)
    for bad in ("evidence", ["evidence"]):
        broken = {**receipt, "evidence": bad}
        assert not attach_witness(broken, entry)
        assert broken["evidence"] == bad
    assert not attach_witness("receipt", entry)  # type: ignore[arg-type]
    # Extra members on an entry are not carried onto the receipt.
    assert attach_witness(receipt, {**entry, "note": "hello"})
    assert receipt["evidence"]["witness_signatures"] == [entry]
