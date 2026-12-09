"""``sm-rep/0.3``: the subject's own receipts, and a pair counted once.

Groups:
  SAME     - with nothing new in the ledger, 0.3 scores what 0.2 scores
  SUBJECT  - a receipt earns only in the ledger of its issuer or principal
  PAIR     - a receipt carrying the counterpart link earns nothing, adds no edge
  LEDGER   - build_ledger / verify_ledger under the new method
  NAMES    - the method name, and what older code does with it
"""

from __future__ import annotations

from typing import Any

import pytest

from sm_arp import (
    COUNTERPART_KEY,
    Identity,
    attach_witness,
    build_action,
    issue_counterpart,
    issue_receipt,
    verify_receipt,
    vrp,
    witness_receipt,
)

ALICE = Identity.from_seed(b"A" * 32)
BOB = Identity.from_seed(b"B" * 32)
CAROL = Identity.from_seed(b"C" * 32)
DAVE = Identity.from_seed(b"D" * 32)
ALICE_HUMAN = Identity.from_seed(b"a" * 32)
BOB_HUMAN = Identity.from_seed(b"b" * 32)

V3 = vrp.SCORING_METHOD_V3
AS_OF = "2026-03-04T00:00:00Z"
_SEQ = iter(range(10_000))


def _valid(receipt: dict[str, Any]) -> bool:
    return verify_receipt(receipt).ok


def _cosign(receipt: dict[str, Any], witness: Identity) -> dict[str, Any]:
    result = witness_receipt(receipt, witness, confirm=lambda _r: True)
    assert result.ok, result
    assert attach_witness(receipt, result.witness)
    return receipt


def _paid(
    issuer: Identity = ALICE,
    to: Identity = BOB,
    *,
    principal: Identity | None = None,
    cosigned: bool = True,
) -> dict[str, Any]:
    """``issuer`` records paying ``to`` (weight 5). Co-signed by ``to`` unless told not to."""
    n = next(_SEQ)
    receipt = issue_receipt(
        issuer,
        principal_did=(principal or issuer).did,
        issued_at=f"2026-03-03T00:{n // 60:02d}:{n % 60:02d}Z",
        action=build_action(
            category="payment_sent",
            human_summary=f"Paid five dollars ({n}).",
            counterparty_did=to.did,
            amount_cents=-500,
        ),
    )
    return _cosign(receipt, to) if cosigned else receipt


def _counterpart(original: dict[str, Any], issuer: Identity = BOB) -> dict[str, Any]:
    """``issuer``'s own record of ``original``, co-signed by the original's issuer."""
    receipt = issue_counterpart(
        issuer,
        original,
        principal_did=issuer.did,
        issued_at="2026-03-03T12:00:00Z",
        action=build_action(
            category="payment_received",
            human_summary="Received five dollars.",
            counterparty_did=original["issuer_did"],
            amount_cents=500,
        ),
    )
    return _cosign(receipt, ALICE if original["issuer_did"] == ALICE.did else BOB)


def _score(receipts: list[dict[str, Any]], subject: Identity | str) -> float:
    did = subject if isinstance(subject, str) else subject.did
    return vrp.reputation_score_v3(receipts, subject=did, is_valid=_valid)


def _rate(receipts: list[dict[str, Any]], subject: Identity | str) -> float:
    did = subject if isinstance(subject, str) else subject.did
    return vrp.corroboration_rate_v3(receipts, subject=did, is_valid=_valid)


# ── SAME ──────────────────────────────────────────────────────────────


def test_a_ledger_of_the_subjects_own_originals_scores_as_under_0_2() -> None:
    receipts = [_paid(), _paid(to=CAROL), _paid(cosigned=False)]
    assert _score(receipts, ALICE) == vrp.reputation_score_v2(receipts, is_valid=_valid) == 10.0
    assert _rate(receipts, ALICE) == vrp.corroboration_rate(receipts, is_valid=_valid) == 2 / 3


def test_an_uncorroborated_or_invalid_receipt_earns_nothing() -> None:
    forged = _paid()
    forged["action"]["human_summary"] = "Paid five hundred dollars."
    receipts = [_paid(cosigned=False), forged]
    assert _score(receipts, ALICE) == 0.0
    # One receipt could earn (the valid one); it is not corroborated.
    assert _rate(receipts, ALICE) == 0.0
    assert vrp.validity_rate(receipts, is_valid=_valid) == 0.5


def test_an_empty_ledger_scores_zero() -> None:
    assert _score([], ALICE) == 0.0
    assert _rate([], ALICE) == 0.0


# ── SUBJECT ───────────────────────────────────────────────────────────


def test_another_agents_receipts_earn_nothing_in_this_ledger() -> None:
    """The 0.2 method scores them: a ledger about Dave that lists Alice's
    corroborated receipts gives Dave their weight."""
    receipts = [_paid(), _paid(), _paid()]
    assert vrp.reputation_score_v2(receipts, is_valid=_valid) == 15.0
    assert _score(receipts, DAVE) == 0.0
    assert _rate(receipts, DAVE) == 0.0
    assert _score(receipts, ALICE) == 15.0


def test_the_counterparty_does_not_earn_from_a_receipt_it_only_co_signed() -> None:
    """Bob keeps the receipts he co-signed. They are Alice's work, not his."""
    receipts = [_paid(), _paid()]
    assert _score(receipts, BOB) == 0.0


def test_a_receipt_earns_for_its_principal() -> None:
    """A ledger about a principal lists what its agents did for it."""
    receipts = [_paid(principal=ALICE_HUMAN), _paid(to=CAROL, principal=ALICE_HUMAN)]
    assert _score(receipts, ALICE_HUMAN) == 10.0
    assert _score(receipts, ALICE) == 10.0
    assert _score(receipts, BOB_HUMAN) == 0.0


def test_a_mixed_ledger_scores_only_the_subjects_part() -> None:
    mine = [_paid(), _paid(to=CAROL)]
    theirs = [_paid(issuer=CAROL, to=DAVE), _paid(issuer=DAVE, to=CAROL)]
    assert _score(mine + theirs, ALICE) == 10.0
    assert _rate(mine + theirs, ALICE) == 1.0


@pytest.mark.parametrize("subject", ["", None, 7, [ALICE.did], {"did": ALICE.did}, True])
def test_a_subject_that_is_not_a_did_string_matches_nothing(subject: Any) -> None:
    receipts = [_paid()]
    assert vrp.reputation_score_v3(receipts, subject=subject, is_valid=_valid) == 0.0
    assert vrp.corroboration_rate_v3(receipts, subject=subject, is_valid=_valid) == 0.0


def test_a_receipt_without_a_principal_does_not_match_a_missing_subject() -> None:
    """``None == None`` must not make a receipt everybody's."""
    receipt = _paid()
    stripped = {k: v for k, v in receipt.items() if k != "principal_did"}
    assert vrp.reputation_score_v3([stripped], subject=None, is_valid=lambda _r: True) == 0.0


# ── PAIR ──────────────────────────────────────────────────────────────


def test_a_counterpart_earns_nothing_for_its_issuer() -> None:
    original = _paid()
    counterpart = _counterpart(original)
    assert vrp.is_corroborated(counterpart)
    # Under 0.2 Bob's record of Alice's payment is five more points.
    assert vrp.reputation_score_v2([counterpart], is_valid=_valid) == 5.0
    assert _score([counterpart], BOB) == 0.0
    # It could not earn, so it is not part of the corroboration rate either.
    assert _rate([counterpart], BOB) == 0.0
    assert _rate([counterpart, _paid(issuer=BOB, to=CAROL)], BOB) == 1.0


def test_a_pair_in_one_ledger_counts_once() -> None:
    original = _paid()
    pair = [original, _counterpart(original)]
    assert vrp.reputation_score_v2(pair, is_valid=_valid) == 10.0
    assert _score(pair, ALICE) == 5.0
    assert _score(pair, BOB) == 0.0


def test_recording_both_sides_does_not_look_like_collusion() -> None:
    """Alice pays Bob; both record it. Under 0.2 the two edges make a mutual-only
    pair next to an unrelated larger group, and both receipts are severed."""
    original = _paid()
    pair = [original, _counterpart(original)]
    others = [
        _paid(issuer=CAROL, to=DAVE),
        _paid(issuer=DAVE, to=ALICE_HUMAN),
        _paid(issuer=ALICE_HUMAN, to=CAROL),
    ]
    assert vrp.reputation_score_v2(pair + others, is_valid=_valid) == 15.0  # the pair: severed
    assert _score(pair + others, ALICE) == 5.0


def test_two_agents_that_really_vouch_for_each_other_are_still_severed() -> None:
    """Without the link these are two claims, not one interaction recorded twice."""
    mutual = [_paid(), _paid(issuer=BOB, to=ALICE)]
    others = [
        _paid(issuer=CAROL, to=DAVE),
        _paid(issuer=DAVE, to=ALICE_HUMAN),
        _paid(issuer=ALICE_HUMAN, to=CAROL),
    ]
    assert _score(mutual + others, ALICE) == 0.0
    assert _score(mutual + others, BOB) == 0.0


@pytest.mark.parametrize("link", [None, {}, [], "x", 0, {"v": 99}])
def test_a_broken_link_still_marks_a_counterpart(link: Any) -> None:
    """A receipt cannot earn weight by damaging its own link."""
    receipt = issue_receipt(
        BOB,
        principal_did=BOB.did,
        issued_at="2026-03-03T12:00:00Z",
        action=build_action(
            category="payment_received", human_summary="x", counterparty_did=ALICE.did
        ),
        extensions={COUNTERPART_KEY: link},
    )
    _cosign(receipt, ALICE)
    assert vrp.reputation_score_v2([receipt], is_valid=_valid) == 5.0
    assert _score([receipt], BOB) == 0.0


def test_the_link_key_is_the_one_the_cosign_module_writes() -> None:
    assert vrp._COUNTERPART_KEY == COUNTERPART_KEY


@pytest.mark.parametrize("extensions", [None, [], "x", {"other.key": 1}])
def test_extensions_without_the_key_do_not_mark_a_counterpart(extensions: Any) -> None:
    receipt = dict(_paid())
    receipt["extensions"] = extensions
    assert not vrp._carries_counterpart_link(receipt)


# ── LEDGER ────────────────────────────────────────────────────────────


def _ledger(receipts: list[dict[str, Any]], subject: Identity = ALICE) -> dict[str, Any]:
    return vrp.build_ledger(
        subject=subject.did, receipts=receipts, is_valid=_valid, as_of=AS_OF, method=V3
    )


def test_a_0_3_ledger_builds_and_verifies() -> None:
    original = _paid()
    ledger = _ledger([original, _counterpart(original), _paid(cosigned=False)])
    assert ledger["scoring_method"] == "sm-rep/0.3"
    assert ledger["reputation_score"] == 5.0
    assert ledger["corroboration_rate"] == 0.5
    assert ledger["validity_rate"] == 1.0
    verdict = vrp.verify_ledger(ledger, is_valid=_valid, expected_method=V3)
    assert verdict.ok and verdict.method == "sm-rep/0.3", verdict


def test_changing_the_subject_of_a_ledger_is_caught() -> None:
    """Dave takes Alice's ledger and writes his name on it."""
    ledger = _ledger([_paid(), _paid()])
    ledger["subject"] = DAVE.did
    verdict = vrp.verify_ledger(ledger, is_valid=_valid)
    assert (verdict.ok, verdict.stage) == (False, "score_mismatch"), verdict


def test_a_score_computed_with_the_0_2_formula_is_caught() -> None:
    original = _paid()
    receipts = [original, _counterpart(original)]
    ledger = _ledger(receipts)
    ledger["reputation_score"] = vrp.reputation_score_v2(receipts, is_valid=_valid)
    verdict = vrp.verify_ledger(ledger, is_valid=_valid)
    assert (verdict.ok, verdict.stage) == (False, "score_mismatch"), verdict


def test_relabelling_a_0_3_ledger_as_0_2_is_caught() -> None:
    original = _paid()
    ledger = _ledger([original, _counterpart(original)])
    ledger["scoring_method"] = "sm-rep/0.2"
    verdict = vrp.verify_ledger(ledger, is_valid=_valid)
    assert (verdict.ok, verdict.stage) == (False, "score_mismatch"), verdict


def test_a_caller_that_expects_another_method_is_told() -> None:
    ledger = _ledger([_paid()])
    for expected in ("sm-rep/0.2", "nanda-rep/0.2", "sm-rep/0.1"):
        verdict = vrp.verify_ledger(ledger, is_valid=_valid, expected_method=expected)
        assert (verdict.ok, verdict.stage) == (False, "method_mismatch"), verdict
    other = vrp.build_ledger(
        subject=ALICE.did, receipts=[_paid()], is_valid=_valid, as_of=AS_OF, method="sm-rep/0.2"
    )
    verdict = vrp.verify_ledger(other, is_valid=_valid, expected_method=V3)
    assert (verdict.ok, verdict.stage) == (False, "method_mismatch"), verdict


@pytest.mark.parametrize("subject", ["", None, 7, [ALICE.did]])
def test_a_0_3_ledger_needs_a_subject(subject: Any) -> None:
    with pytest.raises(ValueError, match="subject"):
        vrp.build_ledger(subject=subject, receipts=[], is_valid=_valid, as_of=AS_OF, method=V3)
    ledger = _ledger([_paid()])
    ledger["subject"] = subject
    verdict = vrp.verify_ledger(ledger, is_valid=_valid)
    assert (verdict.ok, verdict.stage) == (False, "not_recomputable"), verdict
    del ledger["subject"]
    verdict = vrp.verify_ledger(ledger, is_valid=_valid)
    assert (verdict.ok, verdict.stage) == (False, "not_recomputable"), verdict


def test_a_0_3_ledger_must_publish_its_corroboration_rate() -> None:
    ledger = _ledger([_paid()])
    del ledger["corroboration_rate"]
    verdict = vrp.verify_ledger(ledger, is_valid=_valid)
    assert (verdict.ok, verdict.stage) == (False, "score_mismatch"), verdict


def test_the_facet_carries_the_method_and_the_rate() -> None:
    facet = vrp.facet_from_ledger(_ledger([_paid()]), ledger_uri="https://example.org/ledger")
    assert facet["scoring_method"] == "sm-rep/0.3" and facet["corroboration_rate"] == 1.0


# ── NAMES ─────────────────────────────────────────────────────────────


def test_the_method_has_one_name() -> None:
    assert V3 == "sm-rep/0.3"
    assert vrp.is_known_scoring_method(V3)
    assert not vrp.is_known_scoring_method("nanda-rep/0.3")
    assert vrp.canonical_scoring_method(V3) == V3
    assert V3 not in vrp.SCORING_METHOD_ALIASES.values()


def test_code_that_asks_for_the_0_2_method_does_not_get_0_3() -> None:
    """``is_corroborated_method`` selects the 0.2 formula. It stays false for 0.3
    so that no caller applies that formula to a 0.3 ledger."""
    assert not vrp.is_corroborated_method(V3)
    assert vrp.is_pair_aware_method(V3)
    assert not vrp.is_pair_aware_method("sm-rep/0.2")
    assert not vrp.is_pair_aware_method(None)
    assert vrp.publishes_corroboration_rate(V3)
    assert vrp.publishes_corroboration_rate("nanda-rep/0.2")
    assert not vrp.publishes_corroboration_rate("sm-rep/0.1")


def test_the_defaults_are_unchanged() -> None:
    assert vrp.SCORING_METHOD == "nanda-rep/0.1"
    assert vrp.SCORING_METHOD_V2 == "nanda-rep/0.2"
    ledger = vrp.build_ledger(subject=ALICE.did, receipts=[_paid()], is_valid=_valid, as_of=AS_OF)
    assert ledger["scoring_method"] == "nanda-rep/0.1"
