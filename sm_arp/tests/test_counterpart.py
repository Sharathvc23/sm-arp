"""``cosign.md`` §4 — the counterparty's own receipt, linked to the original by hash.

PAIR        two receipts that mirror each other verify as a pair
LINK        the link must name, and hash to, the receipt the verifier holds
MIRROR      parties, categories and amounts must be each other's opposite
COMPATIBLE  a verifier that ignores the extension still accepts the receipt
HOSTILE     a malformed link is a verdict, never an error
"""

from __future__ import annotations

from typing import Any

import pytest

from sm_arp import (
    COUNTERPART_KEY,
    Identity,
    answer_cosign_request,
    apply_cosign_response,
    build_action,
    chain_link,
    cosign_request,
    counterpart_link,
    counterpart_of,
    is_counterpart,
    issue_counterpart,
    issue_receipt,
    receipt_hash,
    verify_counterpart,
    verify_receipt,
)
from sm_arp.cosign import cited_digest
from sm_arp.tests.unchecked import issue_unchecked
from sm_arp.vrp import cosign_receipt

ALICE = Identity.from_seed(b"A" * 32)
BOB = Identity.from_seed(b"B" * 32)
CAROL = Identity.from_seed(b"C" * 32)
ALICE_HUMAN = Identity.from_seed(b"a" * 32)
BOB_HUMAN = Identity.from_seed(b"b" * 32)


def _original(category: str = "payment_sent", cents: int | None = -500) -> dict[str, Any]:
    return issue_receipt(
        ALICE,
        principal_did=ALICE_HUMAN.did,
        issued_at="2026-03-03T00:00:00Z",
        action=build_action(
            category=category,
            human_summary="Paid Bob five dollars.",
            counterparty_did=BOB.did,
            amount_cents=cents,
        ),
    )


def _mirror(
    category: str = "payment_received",
    cents: int | None = 500,
    *,
    counterparty: Identity = ALICE,
    currency: str = "USD",
) -> dict[str, Any]:
    return build_action(
        category=category,
        human_summary="Received five dollars from Alice.",
        counterparty_did=counterparty.did,
        amount_cents=cents,
        currency=currency,
    )


def _linked(
    original: dict[str, Any],
    action: dict[str, Any] | None = None,
    *,
    issuer: Identity = BOB,
    link: Any = None,
) -> dict[str, Any]:
    """A signed receipt carrying a counterpart link, built without the checks
    ``issue_counterpart`` and ``issue_receipt`` apply, so the verifier is what is
    under test."""
    return issue_unchecked(
        issuer,
        principal_did=BOB_HUMAN.did,
        issued_at="2026-03-03T00:00:05Z",
        action=action or _mirror(),
        extensions={COUNTERPART_KEY: counterpart_link(original) if link is None else link},
    )


def _fails(receipt: dict[str, Any], original: dict[str, Any], fragment: str) -> None:
    verdict = verify_counterpart(receipt, original)
    assert (verdict.ok, verdict.stage) == (False, "counterpart"), verdict
    assert fragment in verdict.detail, verdict.detail


# ── PAIR ──────────────────────────────────────────────────────────────


def test_a_mirrored_pair_verifies() -> None:
    original = _original()
    counterpart = issue_counterpart(BOB, original, principal_did=BOB_HUMAN.did, action=_mirror())
    assert counterpart_of(counterpart) == {
        "v": 1,
        "receipt_hash": receipt_hash(original),
        "receipt_id": original["receipt_id"],
        "issuer_did": ALICE.did,
    }
    assert is_counterpart(counterpart) and not is_counterpart(original)
    assert verify_counterpart(counterpart, original).ok
    # Each human gets a record signed by their own agent.
    assert (original["principal_did"], counterpart["principal_did"]) == (
        ALICE_HUMAN.did,
        BOB_HUMAN.did,
    )


def test_the_link_survives_the_original_being_cosigned() -> None:
    original = _original()
    counterpart = issue_counterpart(BOB, original, principal_did=BOB_HUMAN.did, action=_mirror())
    original["evidence"] = {
        "witness_signatures": [cosign_receipt(original, signing_key_bytes=b"B" * 32)]
    }
    assert verify_counterpart(counterpart, original).ok


@pytest.mark.parametrize(
    ("category", "mirror"),
    [
        ("purchase", "payment_received"),
        ("payment_sent", "payment_received"),
        ("payment_received", "payment_sent"),
        ("payment_received", "purchase"),
        ("message_sent", "message_received"),
        ("message_received", "message_sent"),
        ("attestation_issued", "attestation_received"),
        ("attestation_received", "attestation_issued"),
        ("appointment_booked", "appointment_booked"),
        ("data_shared", "record_filed"),
    ],
)
def test_category_pairs(category: str, mirror: str) -> None:
    """The last two are categories with no defined mirror: anything goes."""
    original = _original(category, cents=None)
    assert verify_counterpart(_linked(original, _mirror(mirror, None)), original).ok


def test_one_side_may_leave_the_amount_out() -> None:
    original = _original()
    assert verify_counterpart(_linked(original, _mirror(cents=None)), original).ok
    bare = _original(cents=None)
    assert verify_counterpart(_linked(bare, _mirror(cents=500)), bare).ok


def test_the_exchange_carries_and_checks_a_counterpart() -> None:
    original = _original()

    def own_record(received: dict[str, Any]) -> dict[str, Any]:
        return issue_counterpart(BOB, received, principal_did=BOB_HUMAN.did, action=_mirror())

    response = answer_cosign_request(
        cosign_request(original), BOB, confirm=lambda _r: True, counterpart=own_record
    )
    outcome = apply_cosign_response(original, response)
    assert outcome.ok and outcome.counterpart == response["counterpart"]
    assert outcome.counterpart_problem is None

    # A counterpart that does not hold up is reported, and the co-signature stays.
    fresh = _original()
    wrong = answer_cosign_request(
        cosign_request(fresh),
        BOB,
        confirm=lambda _r: True,
        counterpart=lambda _r: response["counterpart"],
    )
    outcome = apply_cosign_response(fresh, wrong)
    assert outcome.ok and outcome.counterpart is None
    assert outcome.counterpart_problem == "counterpart: the link names another receipt"
    again = apply_cosign_response(fresh, {**wrong, "counterpart": "receipt"})
    assert again.ok and again.counterpart_problem == "counterpart is not an object"


# ── LINK ──────────────────────────────────────────────────────────────


def test_the_link_must_hash_to_the_original_the_verifier_holds() -> None:
    original, other = _original(), _original()
    _fails(_linked(original), other, "names another receipt")

    # Same id and issuer, different content: only the hash tells them apart.
    rewritten = issue_receipt(
        ALICE,
        principal_did=ALICE_HUMAN.did,
        issued_at="2026-03-03T00:00:00Z",
        receipt_id=original["receipt_id"],
        action=build_action(
            category="payment_sent",
            human_summary="Paid Bob fifty dollars.",
            counterparty_did=BOB.did,
            amount_cents=-500,
        ),
    )
    _fails(_linked(original), rewritten, "not the hash of the original")


def test_both_receipts_must_verify() -> None:
    original = _original()
    counterpart = _linked(original)

    forged_original = {**original, "principal_did": CAROL.did}
    _fails(counterpart, forged_original, "the original does not verify: signature")

    tampered = {**counterpart, "principal_did": CAROL.did}
    verdict = verify_counterpart(tampered, original)
    assert (verdict.ok, verdict.stage) == (False, "signature")


def test_a_receipt_without_the_link_is_not_a_counterpart() -> None:
    original = _original()
    plain = issue_receipt(BOB, principal_did=BOB_HUMAN.did, action=_mirror())
    _fails(plain, original, "carries no counterpart link")


def test_a_counterpart_cannot_be_the_original_of_another() -> None:
    original = _original()
    counterpart = _linked(original)
    third = issue_receipt(
        ALICE,
        principal_did=ALICE_HUMAN.did,
        action=build_action(
            category="payment_sent",
            human_summary="Paid Bob five dollars.",
            counterparty_did=BOB.did,
            amount_cents=-500,
        ),
        extensions={COUNTERPART_KEY: counterpart_link(counterpart)},
    )
    _fails(third, counterpart, "the original is itself a counterpart")


# ── MIRROR ────────────────────────────────────────────────────────────


def test_the_parties_must_mirror() -> None:
    original = _original()
    # Carol was not the counterparty of the original.
    _fails(
        _linked(original, issuer=CAROL),
        original,
        "does not name this receipt's issuer as its counterparty",
    )
    # Bob's receipt names Carol, not Alice.
    _fails(
        _linked(original, _mirror(counterparty=CAROL)),
        original,
        "does not name the original's issuer as its counterparty",
    )
    # Alice links a second receipt of her own to her first.
    self_dealt = issue_receipt(
        ALICE,
        principal_did=ALICE_HUMAN.did,
        action=_mirror(counterparty=ALICE),
        extensions={COUNTERPART_KEY: counterpart_link(original)},
    )
    _fails(self_dealt, original, "different issuers")


def test_the_categories_must_mirror() -> None:
    original = _original("payment_sent")
    _fails(
        _linked(original, _mirror("message_received")),
        original,
        "'message_received' is not the counterpart of 'payment_sent'",
    )
    _fails(_linked(original, _mirror("payment_sent", 500)), original, "not the counterpart")


@pytest.mark.parametrize(
    ("cents", "currency", "fragment"),
    [
        (400, "USD", "do not add up to zero"),
        (-500, "USD", "do not add up to zero"),
        (500, "EUR", "different currencies"),
    ],
)
def test_the_amounts_must_mirror(cents: int, currency: str, fragment: str) -> None:
    original = _original()
    _fails(_linked(original, _mirror(cents=cents, currency=currency)), original, fragment)


def test_a_malformed_amount_on_either_side_is_a_verdict() -> None:
    """A signed receipt can carry anything as ``action.amount``. Receipt
    verification rejects the receipt before the two amounts are compared."""
    bad_amounts: list[Any] = [
        "five dollars",
        500,
        {"currency": "USD"},
        {"currency": "USD", "cents": "500"},
        {"currency": "USD", "cents": None},
        {"currency": "USD", "cents": True},
        {"currency": "USD", "cents": 500.5},
        {"currency": 840, "cents": 500},
    ]
    for bad in bad_amounts:
        original = _original()
        mine = _mirror(cents=None)
        mine["amount"] = bad
        verdict = verify_counterpart(_linked(original, mine), original)
        assert not verdict.ok and "action.amount" in verdict.detail, verdict

        theirs = build_action(
            category="payment_sent", human_summary="Paid Bob.", counterparty_did=BOB.did
        )
        theirs["amount"] = bad
        odd_original = issue_unchecked(ALICE, principal_did=ALICE_HUMAN.did, action=theirs)
        verdict = verify_counterpart(_linked(odd_original), odd_original)
        assert not verdict.ok and "action.amount" in verdict.detail, verdict


def test_cents_written_with_a_decimal_point_are_the_same_number() -> None:
    """``500.0`` and ``500`` are one JSON number and one canonical form. A verifier
    in a language with a single number type cannot tell them apart, so this one
    does not either; the reference checks in ``conformance/`` agree."""
    from conformance.arp.cosign import verify_pair

    original = _original()
    mine = _mirror(cents=None)
    mine["amount"] = {"currency": "USD", "cents": 500.0}
    receipt = _linked(original, mine)
    assert verify_counterpart(receipt, original).ok
    assert verify_pair(receipt, original)[0]
    mine["amount"] = {"currency": "USD", "cents": 499.0}
    off_by_one = _linked(original, mine)
    _fails(off_by_one, original, "do not add up to zero")
    assert not verify_pair(off_by_one, original)[0]


def test_a_receipt_in_its_issuers_chain_can_be_half_of_a_pair() -> None:
    """The pair rule asks that both receipts verify (their signatures). Neither
    verifier is handed the predecessor, and neither needs it."""
    from conformance.arp.cosign import verify_pair

    first = _original()
    chained = issue_receipt(
        ALICE,
        principal_did=ALICE_HUMAN.did,
        issued_at="2026-03-03T00:00:01Z",
        previous_receipt_hash=chain_link(first),
        action=build_action(
            category="payment_sent",
            human_summary="Paid Bob five dollars, again.",
            counterparty_did=BOB.did,
            amount_cents=-500,
        ),
    )
    assert chained.get("previous_receipt_hash")
    receipt = _linked(chained, _mirror())
    assert verify_counterpart(receipt, chained).ok
    accepted, detail = verify_pair(receipt, chained)
    assert accepted, detail


def test_issue_counterpart_refuses_to_issue_what_would_not_verify() -> None:
    original = _original()
    with pytest.raises(ValueError, match="do not add up to zero"):
        issue_counterpart(BOB, original, principal_did=BOB_HUMAN.did, action=_mirror(cents=1))
    with pytest.raises(ValueError, match="the original does not verify"):
        issue_counterpart(
            BOB,
            {**original, "issued_at": "2020-01-01T00:00:00Z"},
            principal_did=BOB_HUMAN.did,
            action=_mirror(),
        )
    with pytest.raises(ValueError, match="already has"):
        issue_counterpart(
            BOB,
            original,
            principal_did=BOB_HUMAN.did,
            action=_mirror(),
            extensions={COUNTERPART_KEY: {}},
        )
    kept = issue_counterpart(
        BOB,
        original,
        principal_did=BOB_HUMAN.did,
        action=_mirror(),
        extensions={"example.org.invoice": "INV-7"},
    )
    assert kept["extensions"]["example.org.invoice"] == "INV-7"


# ── COMPATIBLE ────────────────────────────────────────────────────────


def test_a_verifier_that_ignores_the_extension_accepts_the_receipt() -> None:
    """The link is an ``extensions`` member (spec §12.1). Even one that would fail
    ``verify_counterpart`` leaves the receipt a valid ``arp/0.1`` receipt."""
    original = _original()
    for link in (None, {"v": 99}, "nonsense"):
        receipt = _linked(original, link=link)
        assert verify_receipt(receipt).ok
        assert verify_receipt(receipt, mode="tolerant").ok


def test_the_link_is_inside_the_signed_body() -> None:
    original, other = _original(), _original()
    counterpart = _linked(original)
    counterpart["extensions"][COUNTERPART_KEY] = counterpart_link(other)
    assert verify_receipt(counterpart).stage == "signature"


# ── HOSTILE ───────────────────────────────────────────────────────────


def test_a_malformed_link_is_a_verdict_not_an_error() -> None:
    original = _original()
    good = counterpart_link(original)
    for link, fragment in [
        ("nonsense", "exactly v, receipt_hash"),
        ([], "exactly v, receipt_hash"),
        ({}, "exactly v, receipt_hash"),
        ({**good, "note": "extra"}, "exactly v, receipt_hash"),
        ({k: v for k, v in good.items() if k != "issuer_did"}, "exactly v, receipt_hash"),
        ({**good, "v": 2}, "unsupported link version 2"),
        ({**good, "v": True}, "unsupported link version True"),
        ({**good, "v": "1"}, "unsupported link version '1'"),
        ({**good, "receipt_hash": good["receipt_hash"].upper()}, "64 lowercase hex"),
        ({**good, "receipt_hash": "sha256:" + good["receipt_hash"].upper()}, "64 lowercase hex"),
        ({**good, "receipt_hash": "sha512:" + good["receipt_hash"]}, "64 lowercase hex"),
        ({**good, "receipt_hash": 7}, "64 lowercase hex"),
        ({**good, "v": 1.0}, "unsupported link version 1.0"),
        ({**good, "receipt_id": [original["receipt_id"]]}, "receipt_id and issuer_did are strings"),
        ({**good, "issuer_did": None}, "receipt_id and issuer_did are strings"),
    ]:
        receipt = _linked(original, link=link)
        _fails(receipt, original, fragment)
        assert is_counterpart(receipt)
        assert counterpart_of(receipt) == (link if isinstance(link, dict) else None)

    not_receipts: list[Any] = [None, "receipt", [], {}]
    for junk in not_receipts:
        assert not is_counterpart(junk) and counterpart_of(junk) is None
        assert not verify_counterpart(junk, original).ok
        assert not verify_counterpart(_linked(original), junk).ok


def test_the_link_may_cite_the_original_by_its_chain_link() -> None:
    """cosign.md §3.4: ``sha256:<hex>``, the spelling spec.md §6.4 gives every
    citation of a receipt, is read beside the digits alone."""
    original = _original()
    good = counterpart_link(original)
    receipt = _linked(original, link={**good, "receipt_hash": "sha256:" + good["receipt_hash"]})
    verdict = verify_counterpart(receipt, original)
    assert verdict.ok, verdict
    assert cited_digest("sha256:" + good["receipt_hash"]) == good["receipt_hash"]
    assert cited_digest(good["receipt_hash"]) == good["receipt_hash"]
    for bad in (
        None,
        7,
        "",
        "sha256:",
        "SHA256:" + good["receipt_hash"],
        good["receipt_hash"][:-1],
    ):
        assert cited_digest(bad) is None
