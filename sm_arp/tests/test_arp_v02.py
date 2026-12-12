"""``arp/0.2`` in the library (``spec/arp/0.2/spec.md``).

CORPUS      every arp/0.2 vector gets the verdict it documents, and the
            reference harness and the library agree on each
VERSION     issue_receipt writes the version asked for; verify_receipt applies
            that version's rules and refuses a version it does not know
PRINCIPAL   a grant or revocation is issued by its principal, with no exception
GRANT       a purchase, payment or commitment needs a held, valid grant
UNCHANGED   nothing above touches an arp/0.1 receipt
TWO AGENTS  an arp/0.2 purchase is co-signed and paired, its grant sent along
"""

from __future__ import annotations

import base64
import copy
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from sm_arp import (
    ARP_VERSION,
    ARP_VERSION_0_2,
    AUTHORITY_CATEGORIES,
    HIGH_STAKES_CATEGORIES,
    MAX_CARRIED_GRANTS,
    SUPPORTED_VERSIONS,
    Identity,
    ReceiptLog,
    answer_cosign_request,
    apply_cosign_response,
    build_action,
    canonical_bytes,
    carried_grants,
    chain_link,
    cosign_request,
    issue_counterpart,
    issue_receipt,
    verify_authority_chain,
    verify_counterpart,
    verify_direct_grant,
    verify_receipt,
    verify_signature,
    witness_receipt,
)
from sm_arp.vrp import is_corroborated

VECTORS = sorted((Path(__file__).resolve().parents[2] / "vectors" / "arp" / "0.2").glob("*.json"))
COSIGN_VECTORS = sorted(
    (Path(__file__).resolve().parents[2] / "vectors" / "arp" / "0.2-cosign").glob("*.json")
)
EXPECTED_STAGE = {
    "verify_pass": "accepted",
    "schema_fail": "structure",
    "authority_fail": "authority_chain",
}

PRINCIPAL = Identity.from_seed(b"P" * 32)  # a person
AGENT = Identity.from_seed(b"A" * 32)  # the agent that acts for PRINCIPAL
SHOP_OWNER = Identity.from_seed(b"O" * 32)  # another person
SHOP = Identity.from_seed(b"S" * 32)  # the agent that acts for SHOP_OWNER
MALLORY = Identity.from_seed(b"M" * 32)
GRANTED, ACTED, LATER = "2026-06-01T09:00:00Z", "2026-06-10T12:00:00Z", "2026-07-01T09:00:00Z"
V02 = ARP_VERSION_0_2


def _held(v: dict[str, Any]) -> dict[str, Any]:
    held: dict[str, Any] = {}
    if "grants" in v:
        held["grants"] = {g["receipt_id"]: g for g in v["grants"]}
    if "revocations" in v:
        held["revocations"] = v["revocations"]
    return held


def _index(*grants: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {g["receipt_id"]: g for g in grants}


def _grant(
    *,
    by: Identity = PRINCIPAL,
    principal: Identity = PRINCIPAL,
    to: Identity = AGENT,
    scope: tuple[str, ...] = ("purchase", "payment_sent"),
    expires: str = "2027-01-01T00:00:00Z",
    version: str = V02,
) -> dict[str, Any]:
    return issue_receipt(
        by,
        principal_did=principal.did,
        issued_at=GRANTED,
        version=version,
        action=build_action(
            category="authority_granted",
            human_summary="Authorized my agent to buy and pay for me.",
            machine_payload={
                "granted_to_did": to.did,
                "granted_scope": list(scope),
                "grant_expires_at": expires,
            },
        ),
    )


def _revocation(grant: dict[str, Any], *, by: Identity = PRINCIPAL, at: str) -> dict[str, Any]:
    return issue_receipt(
        by,
        principal_did=grant["principal_did"],
        issued_at=at,
        version=V02,
        action=build_action(
            category="authority_revoked",
            human_summary="Withdrew my agent's authority.",
            machine_payload={"revokes_receipt_id": grant["receipt_id"]},
        ),
    )


def _purchase(
    grant: dict[str, Any] | None,
    *,
    by: Identity = AGENT,
    principal: Identity = PRINCIPAL,
    version: str = V02,
    category: str = "purchase",
    **issue: Any,
) -> dict[str, Any]:
    return issue_receipt(
        by,
        principal_did=principal.did,
        issued_at=ACTED,
        version=version,
        action=build_action(
            category=category,
            human_summary="Bought a paperback for $23.99.",
            counterparty_did=SHOP.did,
            amount_cents=-2399,
            granted_by_receipt_id=grant["receipt_id"] if grant else None,
        ),
        **issue,
    )


def _signed_as(issuer: Identity, receipt: dict[str, Any], **changes: Any) -> dict[str, Any]:
    """``receipt`` with ``changes`` applied and signed again by ``issuer``: what
    someone who does not use this library to issue could put on the wire."""
    body = {k: v for k, v in copy.deepcopy(receipt).items() if k != "signature"}
    body.update(changes)
    body["signature"] = base64.b64encode(
        issuer.sign(canonical_bytes(body, include_signature=False))
    ).decode()
    return body


# ── CORPUS ────────────────────────────────────────────────────────────


@pytest.mark.parametrize("path", VECTORS, ids=lambda p: p.stem)
def test_vector_gets_its_documented_verdict(path: Path) -> None:
    v = json.loads(path.read_text())
    result = verify_receipt(v["receipt"], mode=v["verifier_mode"], **_held(v))
    assert result.stage == EXPECTED_STAGE[v["expected_outcome"]], result.detail
    assert result.ok is (v["expected_outcome"] == "verify_pass")


@pytest.mark.parametrize("path", VECTORS, ids=lambda p: p.stem)
def test_library_and_harness_agree(path: Path) -> None:
    # Imported here, like every harness import in this directory: `pytest`
    # collects this file before the repository root is on sys.path.
    import conformance.arp as harness

    v = json.loads(path.read_text())
    held = _held(v)
    assert (
        verify_receipt(v["receipt"], **held).ok is harness.verify_receipt(v["receipt"], **held).ok
    )


def test_corpus_is_present() -> None:
    assert len(VECTORS) == 35


def test_library_and_harness_name_the_same_categories_and_versions() -> None:
    import conformance.arp as harness

    assert HIGH_STAKES_CATEGORIES == harness.HIGH_STAKES_CATEGORIES
    assert AUTHORITY_CATEGORIES == harness.AUTHORITY_CATEGORIES
    assert SUPPORTED_VERSIONS == harness.SUPPORTED_VERSIONS == (ARP_VERSION, V02)
    assert (ARP_VERSION, V02) == ("arp/0.1", "arp/0.2")


# ── VERSION ───────────────────────────────────────────────────────────


def test_issue_receipt_writes_0_1_unless_asked() -> None:
    plain = issue_receipt(
        AGENT,
        principal_did=PRINCIPAL.did,
        action=build_action(category="message_sent", human_summary="x"),
    )
    assert plain["version"] == "arp/0.1"
    asked = issue_receipt(
        AGENT,
        principal_did=PRINCIPAL.did,
        version=V02,
        action=build_action(category="message_sent", human_summary="x"),
    )
    assert asked["version"] == "arp/0.2"
    assert verify_receipt(plain).ok and verify_receipt(asked).ok


@pytest.mark.parametrize(
    "version", ["arp/0.3", "arp/0.0", "0.2", "arp/0.2\n", "", None, 2, b"arp/0.2"]
)
def test_issue_receipt_refuses_a_version_it_does_not_know(version: Any) -> None:
    with pytest.raises(ValueError, match="version"):
        issue_receipt(
            AGENT,
            principal_did=PRINCIPAL.did,
            version=version,
            action=build_action(category="other", human_summary="x"),
        )


@pytest.mark.parametrize(
    "version", ["arp/0.3", "arp/0.0", "arp/0.2\n", "ARP/0.2", "", None, 0.2, ["arp/0.2"]]
)
def test_verify_refuses_a_version_it_does_not_know(version: Any) -> None:
    receipt = _signed_as(AGENT, _purchase(None, version="arp/0.1"), version=version)
    result = verify_receipt(receipt)
    assert (result.ok, result.stage) == (False, "structure")
    assert "unsupported version" in result.detail


def test_issue_receipt_does_not_issue_a_0_2_receipt_no_verifier_would_accept() -> None:
    with pytest.raises(ValueError, match="must name its grant"):
        _purchase(None)
    with pytest.raises(ValueError, match="must be issued by its principal"):
        _grant(by=AGENT)
    with pytest.raises(ValueError, match="must be issued by its principal"):
        _revocation(_grant(), by=AGENT, at=LATER)
    assert _purchase(None, version="arp/0.1")["version"] == "arp/0.1"  # 0.1: no such rule


def test_the_version_is_under_the_signature() -> None:
    receipt = _purchase(_grant())
    relabelled = dict(receipt, version="arp/0.1")
    assert verify_receipt(relabelled).stage == "signature"


# ── PRINCIPAL ─────────────────────────────────────────────────────────


def test_grant_or_revocation_by_another_key_fails_at_the_authority_stage() -> None:
    forged_grant = _signed_as(AGENT, _grant(), issuer_did=AGENT.did)
    forged_revocation = _signed_as(AGENT, _revocation(_grant(), at=LATER), issuer_did=AGENT.did)
    for forged in (forged_grant, forged_revocation):
        assert verify_signature(forged).ok  # the agent really signed it
        result = verify_receipt(forged)
        assert (result.ok, result.stage) == (False, "authority_chain")
        assert "must be issued by its principal" in result.detail
        assert verify_receipt(forged, grants={}).stage == "authority_chain"


def test_the_delegate_exception_does_not_apply_to_0_2() -> None:
    """``trusted_grant_issuers`` lets an arp/0.1 verifier accept a grant a named
    delegate issued for the principal. arp/0.2 has no such exception."""
    by_delegate_v01 = _signed_as(MALLORY, _grant(version="arp/0.1"), issuer_did=MALLORY.did)
    held: dict[str, Any] = {
        "grants": _index(by_delegate_v01),
        "trusted_grant_issuers": {MALLORY.did},
    }

    old_action = _purchase(by_delegate_v01, version="arp/0.1")
    assert verify_receipt(old_action, **held).ok

    new_action = _purchase(by_delegate_v01)
    result = verify_receipt(new_action, **held)
    assert (result.stage, "was not issued by its principal" in result.detail) == (
        "authority_chain",
        True,
    )
    assert not verify_authority_chain(new_action, **held).ok


# ── GRANT ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize("category", sorted(HIGH_STAKES_CATEGORIES))
def test_high_stakes_action_needs_a_held_valid_grant(category: str) -> None:
    grant = _grant(scope=(category,))
    action = _purchase(grant, category=category)
    assert verify_receipt(action, grants=_index(grant)).ok
    other = _index(_grant(scope=("message_sent",)))
    for held in (None, {}, other):
        result = verify_receipt(action, grants=held)
        assert (result.ok, result.stage) == (False, "authority_chain"), held
    bare = _signed_as(AGENT, _purchase(None, version="arp/0.1", category=category), version=V02)
    for held in (None, _index(grant)):
        result = verify_receipt(bare, grants=held)
        assert (result.stage, "must name its grant" in result.detail) == ("authority_chain", True)


def test_without_grants_the_rejection_says_what_is_missing() -> None:
    grant = _grant()
    result = verify_receipt(_purchase(grant))
    assert result.stage == "authority_chain"
    assert grant["receipt_id"] in result.detail and "no grants were supplied" in result.detail


def test_verify_signature_still_answers_who_signed() -> None:
    assert verify_signature(_purchase(_grant())).ok


def test_other_categories_need_no_grant() -> None:
    message = issue_receipt(
        AGENT,
        principal_did=PRINCIPAL.did,
        version=V02,
        action=build_action(category="message_sent", human_summary="hello"),
    )
    assert verify_receipt(message).ok
    assert verify_receipt(message, grants={}).ok


def test_optional_reference_is_checked_only_when_grants_are_held() -> None:
    grant = _grant(scope=("purchase",))
    message = _purchase(grant, category="message_sent")
    assert verify_receipt(message).ok
    assert verify_receipt(message, grants=_index(grant)).stage == "authority_chain"  # scope
    assert verify_receipt(message, grants=_index(_grant(scope=("*",)))).stage == "authority_chain"


def test_grant_must_be_the_principals_for_this_agent_in_scope_and_in_time() -> None:
    wrong = {
        "another grantee": _grant(to=MALLORY),
        "another principal": _grant(by=SHOP_OWNER, principal=SHOP_OWNER),
        "out of scope": _grant(scope=("message_sent",)),
        "expired": _grant(expires="2026-06-05T00:00:00Z"),
        "expired, as instants": _grant(expires="2026-06-10T13:00:00+02:00"),
    }
    for why, grant in wrong.items():
        action = _purchase(grant)
        assert verify_receipt(action, grants=_index(grant)).stage == "authority_chain", why
    good = _grant()
    assert verify_receipt(_purchase(good), grants=_index(good)).ok


def test_altered_grant_is_refused() -> None:
    grant = _grant(scope=("message_sent",))
    widened = copy.deepcopy(grant)
    widened["action"]["machine_payload"]["granted_scope"] = ["purchase"]
    result = verify_receipt(_purchase(grant), grants=_index(widened))
    assert (result.stage, "signature" in result.detail) == ("authority_chain", True)


def test_an_0_1_grant_from_the_principal_satisfies_a_0_2_action() -> None:
    old = _grant(version="arp/0.1")
    assert verify_receipt(_purchase(old), grants=_index(old)).ok


def test_revocation_by_the_principal_before_the_action() -> None:
    grant = _grant()
    action = _purchase(grant)
    before = _revocation(grant, at="2026-06-05T09:00:00Z")
    after = _revocation(grant, at=LATER)
    by_agent = _signed_as(AGENT, before, issuer_did=AGENT.did)
    held = _index(grant)
    assert verify_receipt(action, grants=held, revocations=[before]).stage == "authority_chain"
    assert verify_receipt(action, grants=held, revocations=[after]).ok
    assert verify_receipt(action, grants=held, revocations=[by_agent]).ok
    assert verify_receipt(action, grants=held, revocations=[]).ok


def test_standalone_authority_check_applies_the_0_2_rules() -> None:
    grant = _grant()
    assert verify_authority_chain(_purchase(grant), _index(grant)).ok
    assert not verify_authority_chain(_purchase(grant), {}).ok
    bare = _signed_as(AGENT, _purchase(None, version="arp/0.1"), version=V02)
    assert not verify_authority_chain(bare, _index(grant)).ok
    forged = _signed_as(AGENT, grant, issuer_did=AGENT.did)
    assert not verify_authority_chain(forged, {}).ok


def test_authority_is_checked_after_the_signature_and_before_the_chain() -> None:
    grant = _grant()
    tampered = _purchase(grant)
    tampered["action"]["human_summary"] = "Bought a car."
    assert verify_receipt(tampered).stage == "signature"
    chained = _purchase(grant, previous_receipt_hash="sha256:" + "0" * 64)
    assert verify_receipt(chained, check_chain=True).stage == "authority_chain"
    assert verify_receipt(chained, check_chain=True, grants=_index(grant)).stage == "hash_chain"


# ── UNCHANGED ─────────────────────────────────────────────────────────


def test_0_1_receipts_are_verified_as_before() -> None:
    bare = _purchase(None, version="arp/0.1")
    assert verify_receipt(bare).ok
    assert verify_receipt(bare, grants={}).ok  # standing authority: nothing to check
    by_agent = _signed_as(AGENT, _grant(version="arp/0.1"), issuer_did=AGENT.did)
    assert verify_receipt(by_agent).ok  # a claim, which §4.5 step 3a refuses when it is used
    cites = _purchase(by_agent, version="arp/0.1")
    assert verify_receipt(cites).ok
    assert verify_receipt(cites, grants=_index(by_agent)).stage == "authority_chain"


def test_caller_argument_errors_are_unchanged() -> None:
    action = _purchase(_grant())
    with pytest.raises(ValueError):
        verify_receipt(action, revocations=[])
    with pytest.raises(ValueError):
        verify_receipt(action, trusted_grant_issuers={MALLORY.did})


def test_a_0_2_chain_links_and_a_log_keeps_0_2_receipts(tmp_path: Path) -> None:
    grant = _grant()
    first = _purchase(grant)
    second = issue_receipt(
        AGENT,
        principal_did=PRINCIPAL.did,
        version=V02,
        previous_receipt_hash=chain_link(first),
        action=build_action(category="message_sent", human_summary="Asked about delivery."),
    )
    assert verify_receipt(second, prior=first, check_chain=True).ok
    log = ReceiptLog(tmp_path / "log.db")
    for receipt in (first, second):
        log.append(receipt)
    assert log.get(first["receipt_id"]) == first
    assert log.count() == 2


# ── TWO AGENTS ────────────────────────────────────────────────────────


def _yes(_receipt: dict[str, Any]) -> bool:
    return True


def test_purchase_is_cosigned_and_paired_with_grants_sent_along(tmp_path: Path) -> None:
    """The whole exchange, with what each side holds kept apart.

    The buyer's agent holds the buyer's grant. The shop's agent holds the shop
    owner's grant. Each learns the other's grant only from the message that
    carries it, and each checks it."""
    buyer_grant = _grant()
    shop_grant = _grant(by=SHOP_OWNER, principal=SHOP_OWNER, to=SHOP, scope=("payment_received",))
    purchase = _purchase(buyer_grant)

    request = cosign_request(purchase, grants=[buyer_grant])
    request = json.loads(json.dumps(request))  # over the wire

    def shop_side(original: dict[str, Any]) -> dict[str, Any]:
        return issue_counterpart(
            SHOP,
            original,
            principal_did=SHOP_OWNER.did,
            version=V02,
            issued_at=ACTED,
            action=build_action(
                category="payment_received",
                human_summary="Received $23.99 for a paperback.",
                counterparty_did=AGENT.did,
                amount_cents=2399,
                granted_by_receipt_id=shop_grant["receipt_id"],
            ),
            verify_options={"grants": {**carried_grants(request), **_index(shop_grant)}},
        )

    response = answer_cosign_request(
        request,
        SHOP,
        confirm=_yes,
        log=ReceiptLog(tmp_path / "shop.db"),
        counterpart=shop_side,
        counterpart_grants=[shop_grant],
    )
    response = json.loads(json.dumps(response))
    assert response["status"] == "cosigned"
    assert [g["receipt_id"] for g in response["grants"]] == [shop_grant["receipt_id"]]

    outcome = apply_cosign_response(purchase, response, grants=_index(buyer_grant))
    assert outcome.ok and outcome.counterpart_problem is None
    assert is_corroborated(purchase)
    counterpart = outcome.counterpart
    assert counterpart is not None and counterpart["version"] == V02
    both = _index(buyer_grant, shop_grant)
    assert verify_counterpart(counterpart, purchase, grants=both).ok
    assert verify_receipt(purchase, grants=both).ok


def test_cosigner_refuses_a_0_2_purchase_without_its_grant() -> None:
    grant = _grant()
    purchase = _purchase(grant)
    assert answer_cosign_request(cosign_request(purchase), SHOP, confirm=_yes)["reason"] == (
        "invalid_receipt"
    )
    held = answer_cosign_request(cosign_request(purchase), SHOP, confirm=_yes, grants=_index(grant))
    assert held["status"] == "cosigned"


@pytest.mark.parametrize(
    "bad",
    ["forged", "another_grantee", "out_of_scope", "expired", "unrelated"],
)
def test_cosigner_checks_the_grant_a_request_carries(bad: str) -> None:
    good = _grant()
    carried = {
        "forged": _signed_as(AGENT, good, issuer_did=AGENT.did),
        "another_grantee": _grant(to=MALLORY),
        "out_of_scope": _grant(scope=("message_sent",)),
        "expired": _grant(expires="2026-06-05T00:00:00Z"),
        "unrelated": _grant(by=SHOP_OWNER, principal=SHOP_OWNER, to=AGENT),
    }[bad]
    purchase = _purchase(carried)
    response = answer_cosign_request(cosign_request(purchase, grants=[carried]), SHOP, confirm=_yes)
    assert (response["status"], response["reason"]) == ("refused", "invalid_receipt")


def test_revocation_comes_from_the_cosigner_not_the_request() -> None:
    grant = _grant()
    purchase = _purchase(grant)
    revoked = _revocation(grant, at="2026-06-05T09:00:00Z")
    request = cosign_request(purchase, grants=[grant])
    assert answer_cosign_request(request, SHOP, confirm=_yes)["status"] == "cosigned"
    refused = answer_cosign_request(request, SHOP, confirm=_yes, revocations=[revoked])
    assert (refused["status"], refused["reason"]) == ("refused", "invalid_receipt")


def test_holding_revocations_and_no_grants_never_lets_the_sender_make_it_raise() -> None:
    """``verify_receipt(revocations=...)`` without ``grants`` is a caller error.
    A co-signer that holds revocations and relies on carried grants must not hit
    it just because a request carries none."""
    grant = _grant()
    revoked = _revocation(grant, at="2026-06-05T09:00:00Z")
    purchase = _purchase(grant)
    without = answer_cosign_request(cosign_request(purchase), SHOP, confirm=_yes, revocations=[])
    assert (without["status"], without["reason"]) == ("refused", "invalid_receipt")
    empty = {**cosign_request(purchase), "grants": []}
    assert answer_cosign_request(empty, SHOP, confirm=_yes, revocations=[revoked])["reason"] == (
        "invalid_receipt"
    )
    old = _purchase(None, version="arp/0.1")  # names no grant: nothing to check
    assert (
        answer_cosign_request(cosign_request(old), SHOP, confirm=_yes, revocations=[revoked])[
            "status"
        ]
        == "cosigned"
    )
    cites = _purchase(grant, version="arp/0.1")  # names one the co-signer cannot see
    assert answer_cosign_request(
        cosign_request(cites), SHOP, confirm=_yes, trusted_grant_issuers={MALLORY.did}
    )["reason"] == ("invalid_receipt")
    assert apply_cosign_response(purchase, {"type": "x"}, revocations=[revoked]).status == (
        "invalid_response"
    )


def test_a_grant_the_cosigner_holds_is_not_replaced_by_a_carried_one() -> None:
    """Same ``receipt_id``, different content: the co-signer's own copy is used."""
    held = _grant(scope=("message_sent",))
    carried = _signed_as(PRINCIPAL, held)
    carried_wide = copy.deepcopy(held)
    carried_wide["action"]["machine_payload"]["granted_scope"] = ["purchase"]
    carried_wide = _signed_as(PRINCIPAL, carried_wide)
    assert carried == held  # signing is deterministic
    purchase = _purchase(held)
    request = cosign_request(purchase, grants=[carried_wide])
    assert answer_cosign_request(request, SHOP, confirm=_yes)["status"] == "cosigned"
    kept = answer_cosign_request(request, SHOP, confirm=_yes, grants=_index(held))
    assert (kept["status"], kept["reason"]) == ("refused", "invalid_receipt")


@pytest.mark.parametrize(
    "grants",
    [
        "grant",
        {"a": 1},
        7,
        None,
        [None],
        ["x"],
        [{}],
        [{"receipt_id": 7}],
        [{"receipt_id": ""}],
        [{"receipt_id": "a"}, {"receipt_id": "a"}],
        [{"receipt_id": str(i)} for i in range(MAX_CARRIED_GRANTS + 1)],
    ],
    ids=repr,
)
def test_malformed_carried_grants(grants: object) -> None:
    grant = _grant()
    purchase = _purchase(grant)
    request = {**cosign_request(purchase), "grants": grants}
    response = answer_cosign_request(request, SHOP, confirm=_yes, grants=_index(grant))
    assert (response["status"], response["reason"]) == ("refused", "malformed_request")
    assert carried_grants(request) == {}
    if grants is not None:
        with pytest.raises(ValueError):
            cosign_request(purchase, grants=grants)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            answer_cosign_request(
                cosign_request(purchase),
                SHOP,
                confirm=_yes,
                counterpart_grants=grants,  # type: ignore[arg-type]
            )


@pytest.mark.parametrize("message", [None, "x", [], {}, {"grants": []}], ids=repr)
def test_carried_grants_of_a_message_without_any(message: object) -> None:
    assert carried_grants(message) == {}


def test_an_empty_grants_member_changes_nothing() -> None:
    """It does not switch on the optional arp/0.1 authority check."""
    old = _purchase(_grant(version="arp/0.1"), version="arp/0.1")
    request = {**cosign_request(old), "grants": []}
    assert cosign_request(old, grants=[]) == cosign_request(old)
    assert answer_cosign_request(request, SHOP, confirm=_yes)["status"] == "cosigned"


def test_carried_grants_are_hostile_data_and_never_raise() -> None:
    grant = _grant()
    purchase = _purchase(grant)
    deep: Any = "x"
    for _ in range(5000):
        deep = [deep]
    for hostile in (
        {"receipt_id": grant["receipt_id"]},
        {"receipt_id": grant["receipt_id"], "action": "x"},
        {**grant, "signature": 7},
        {**grant, "issuer_did": ["x"]},
        {**grant, "extensions": {"deep": deep}},
        {
            **grant,
            "action": {**grant["action"], "machine_payload": {"granted_scope": float("nan")}},
        },
    ):
        response = answer_cosign_request(
            {**cosign_request(purchase), "grants": [hostile]}, SHOP, confirm=_yes
        )
        assert (response["status"], response["reason"]) == ("refused", "invalid_receipt")


def test_counterpart_grants_travel_only_with_a_counterpart() -> None:
    grant = _grant()
    purchase = _purchase(grant)
    shop_grant = _grant(by=SHOP_OWNER, principal=SHOP_OWNER, to=SHOP)
    response = answer_cosign_request(
        cosign_request(purchase, grants=[grant]),
        SHOP,
        confirm=_yes,
        counterpart_grants=[shop_grant],
    )
    assert response["status"] == "cosigned" and "grants" not in response
    declined = answer_cosign_request(
        cosign_request(purchase, grants=[grant]),
        SHOP,
        confirm=lambda _r: False,
        counterpart=lambda _r: {"x": 1},
        counterpart_grants=[shop_grant],
    )
    assert "grants" not in declined and "counterpart" not in declined


def _pair() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    buyer_grant = _grant()
    shop_grant = _grant(by=SHOP_OWNER, principal=SHOP_OWNER, to=SHOP, scope=("payment_received",))
    purchase = _purchase(buyer_grant)
    counterpart = issue_counterpart(
        SHOP,
        purchase,
        principal_did=SHOP_OWNER.did,
        version=V02,
        issued_at=ACTED,
        action=build_action(
            category="payment_received",
            human_summary="Received $23.99.",
            counterparty_did=AGENT.did,
            amount_cents=2399,
            granted_by_receipt_id=shop_grant["receipt_id"],
        ),
        verify_options={"grants": _index(buyer_grant, shop_grant)},
    )
    return purchase, counterpart, buyer_grant, shop_grant


def test_issue_counterpart_needs_the_grants_of_both_receipts() -> None:
    purchase, counterpart, buyer_grant, shop_grant = _pair()
    assert counterpart["version"] == V02

    def attempt(**kw: Any) -> None:
        issue_counterpart(
            SHOP,
            purchase,
            principal_did=SHOP_OWNER.did,
            version=V02,
            action=counterpart["action"],
            **kw,
        )

    with pytest.raises(ValueError, match="the original does not verify"):
        attempt()
    with pytest.raises(ValueError, match="not a counterpart"):
        attempt(verify_options={"grants": _index(buyer_grant)})  # own grant not held
    with pytest.raises(ValueError, match="the original does not verify"):
        attempt(verify_options={"grants": _index(shop_grant)})


def test_a_0_1_counterpart_of_a_0_2_original_and_the_reverse() -> None:
    buyer_grant = _grant()
    purchase = _purchase(buyer_grant)
    received = build_action(
        category="payment_received",
        human_summary="Received $23.99.",
        counterparty_did=AGENT.did,
        amount_cents=2399,
    )
    old_side = issue_counterpart(
        SHOP,
        purchase,
        principal_did=SHOP_OWNER.did,
        action=received,
        verify_options={"grants": _index(buyer_grant)},
    )
    assert old_side["version"] == "arp/0.1"
    assert verify_counterpart(old_side, purchase, grants=_index(buyer_grant)).ok
    assert not verify_counterpart(old_side, purchase).ok

    old_purchase = _purchase(None, version="arp/0.1")
    with pytest.raises(ValueError, match="must name its grant"):
        issue_counterpart(
            SHOP, old_purchase, principal_did=SHOP_OWNER.did, action=received, version=V02
        )


def test_issuer_applies_a_response_with_its_own_grant() -> None:
    purchase, counterpart, buyer_grant, shop_grant = _pair()

    def response(**members: Any) -> dict[str, Any]:
        fresh = copy.deepcopy(purchase)
        answered = answer_cosign_request(
            cosign_request(fresh, grants=[buyer_grant]),
            SHOP,
            confirm=_yes,
            counterpart=lambda _r: counterpart,
            counterpart_grants=[shop_grant],
        )
        answered.update(members)
        return answered

    complete = apply_cosign_response(
        copy.deepcopy(purchase), response(), grants=_index(buyer_grant)
    )
    assert complete.counterpart == counterpart

    # Without the issuer's own grant the co-signature is kept and the counterpart is not.
    alone = copy.deepcopy(purchase)
    no_grant = apply_cosign_response(alone, response())
    assert no_grant.ok and is_corroborated(alone)
    assert no_grant.counterpart is None and "authority_chain" in (
        no_grant.counterpart_problem or ""
    )

    # The shop's grant missing from the response: its counterpart cannot be checked.
    stripped = response()
    del stripped["grants"]
    missing = apply_cosign_response(copy.deepcopy(purchase), stripped, grants=_index(buyer_grant))
    assert missing.ok and missing.counterpart is None

    # A malformed grants member costs the counterpart, never the co-signature.
    target = copy.deepcopy(purchase)
    junk = apply_cosign_response(target, response(grants="x"), grants=_index(buyer_grant))
    assert junk.ok and is_corroborated(target) and junk.counterpart is None
    assert "grants" in (junk.counterpart_problem or "")


# ── WHICH VERSIONS A VERIFIER ACCEPTS ─────────────────────────────────


def test_the_issuer_chooses_the_version_so_the_verifier_can_insist() -> None:
    """An agent with no grant issues its purchase as arp/0.1. It verifies, as it
    always has. A verifier that relies on the arp/0.2 rules says so."""
    no_grant = _purchase(None, version="arp/0.1")
    assert verify_receipt(no_grant).ok
    insisted = verify_receipt(no_grant, accept_versions=("arp/0.2",))
    assert (insisted.ok, insisted.stage) == (False, "structure")
    assert "not one this verifier accepts" in insisted.detail

    grant = _grant()
    granted = _purchase(grant)
    assert verify_receipt(granted, grants=_index(grant), accept_versions=["arp/0.2"]).ok
    assert verify_receipt(granted, grants=_index(grant), accept_versions={"arp/0.1"}).stage == (
        "structure"
    )
    assert verify_receipt(granted, grants=_index(grant), accept_versions=SUPPORTED_VERSIONS).ok


def test_a_cosigner_can_insist_on_0_2() -> None:
    no_grant = _purchase(None, version="arp/0.1")
    request = cosign_request(no_grant)
    assert answer_cosign_request(request, SHOP, confirm=_yes)["status"] == "cosigned"
    refused = answer_cosign_request(request, SHOP, confirm=_yes, accept_versions=("arp/0.2",))
    assert (refused["status"], refused["reason"]) == ("refused", "invalid_receipt")


@pytest.mark.parametrize("versions", [(), [], ("arp/0.3",), ("arp/0.2", "arp/9"), (None,), (2,)])
def test_accept_versions_that_could_accept_nothing_is_a_caller_error(versions: Any) -> None:
    with pytest.raises(ValueError, match="accept_versions"):
        verify_receipt(_purchase(None, version="arp/0.1"), accept_versions=versions)


@pytest.mark.parametrize("versions", ["arp/0.2", b"arp/0.2", {"arp/0.2": True}])
def test_accept_versions_as_text_or_a_mapping_is_a_caller_error(versions: Any) -> None:
    with pytest.raises(TypeError, match="accept_versions"):
        verify_receipt(_purchase(None, version="arp/0.1"), accept_versions=versions)


def test_a_malformed_receipt_is_still_reported_as_malformed() -> None:
    result = verify_receipt({"version": ["arp/0.2"]}, accept_versions=("arp/0.2",))
    assert (result.ok, result.stage) == (False, "structure")


# ── THE GRANT IS A RECEIPT (spec 0.2 §4 item 2) ───────────────────────


@pytest.mark.parametrize("version", ["arp/0.3", "nonsense", None])
@pytest.mark.parametrize("action_version", ["arp/0.1", "arp/0.2"])
def test_grant_of_an_unknown_version_authorizes_nothing(version: Any, action_version: str) -> None:
    """A principal-signed object of a version this library does not implement
    may carry limits it would not see. For an arp/0.1 action too."""
    grant = _signed_as(PRINCIPAL, _grant(), version=version)
    action = _purchase(grant, version=action_version)
    result = verify_receipt(action, grants=_index(grant))
    assert (result.stage, "not a valid receipt" in result.detail) == ("authority_chain", True)
    assert not verify_authority_chain(action, _index(grant)).ok


@pytest.mark.parametrize("member", ["issued_at", "principal_did", "version"])
def test_grant_missing_a_required_member_authorizes_nothing(member: str) -> None:
    whole = _grant(version="arp/0.1")
    body = {k: v for k, v in whole.items() if k not in ("signature", member)}
    body["signature"] = base64.b64encode(
        PRINCIPAL.sign(canonical_bytes(body, include_signature=False))
    ).decode()
    action = _purchase(whole, version="arp/0.1")
    result = verify_receipt(action, grants={whole["receipt_id"]: body})
    assert (result.ok, result.stage) == (False, "authority_chain")


def test_an_0_2_grant_is_judged_by_0_2_even_for_an_0_1_action() -> None:
    """A delegate cannot issue an arp/0.2 grant (§3). Listing the delegate in
    trusted_grant_issuers does not make that grant valid for an arp/0.1 action."""
    by_delegate_v02 = _signed_as(MALLORY, _grant(), issuer_did=MALLORY.did)
    by_delegate_v01 = _signed_as(MALLORY, _grant(version="arp/0.1"), issuer_did=MALLORY.did)
    trusted = {MALLORY.did}
    for grant, accepted in ((by_delegate_v02, False), (by_delegate_v01, True)):
        action = _purchase(grant, version="arp/0.1")
        result = verify_receipt(action, grants=_index(grant), trusted_grant_issuers=trusted)
        assert result.ok is accepted, result.detail


@pytest.mark.parametrize("outcome", ["failed", "pending", "partial", "reversed"])
def test_grant_that_did_not_complete_authorizes_no_0_2_action(outcome: str) -> None:
    grant = _grant()
    grant["action"]["outcome"] = outcome
    grant = _signed_as(PRINCIPAL, grant)
    result = verify_receipt(_purchase(grant), grants=_index(grant))
    assert (result.stage, "did not complete" in result.detail) == ("authority_chain", True)


def test_authority_chain_needs_an_index() -> None:
    """``None`` used to raise by accident. It must not read as "holds none"."""
    grant = _grant(version="arp/0.1")
    action = _purchase(grant, version="arp/0.1")
    for not_an_index in (None, [grant], "x"):
        with pytest.raises(TypeError, match="grants"):
            verify_authority_chain(action, not_an_index)  # type: ignore[arg-type]
    assert verify_authority_chain(action, _index(grant)).ok
    assert not verify_authority_chain(action, {}).ok


def test_standalone_authority_check_refuses_a_0_2_receipt_with_an_unreadable_category() -> None:
    junk = {"version": "arp/0.2", "action": {"category": ["purchase"]}}
    assert not verify_authority_chain(junk, {}).ok


# ── verify_direct_grant ───────────────────────────────────────────────

AT = datetime(2026, 6, 11, tzinfo=UTC)


def test_direct_grant_accepts_a_0_2_purchase_with_its_grant() -> None:
    grant = _grant(scope=("purchase",))
    assert verify_direct_grant(_purchase(grant), grant, at=AT).ok
    old = _grant(scope=("purchase",), version="arp/0.1")
    assert verify_direct_grant(_purchase(old, version="arp/0.1"), old, at=AT).ok
    assert verify_direct_grant(_purchase(old), old, at=AT).ok  # 0.2 action, 0.1 grant


def test_direct_grant_still_applies_the_0_2_rules() -> None:
    grant = _grant(scope=("purchase",))
    other = _grant(scope=("purchase",))
    assert not verify_direct_grant(_purchase(other), grant, at=AT).ok  # names another grant
    forged = _signed_as(AGENT, grant, issuer_did=AGENT.did)
    assert not verify_direct_grant(_purchase(forged), forged, at=AT).ok
    # An agent-issued arp/0.2 grant presented as the "action" under a grant for that category.
    meta = _grant(scope=("authority_granted",))
    self_grant = _signed_as(
        AGENT,
        _grant(),
        issuer_did=AGENT.did,
        action={**_grant()["action"], "granted_by_receipt_id": meta["receipt_id"]},
    )
    assert not verify_direct_grant(self_grant, meta, at=AT).ok


# ── CO-SIGN: vectors, the allow-list switch, pins ─────────────────────


@pytest.mark.parametrize("path", COSIGN_VECTORS, ids=lambda p: p.stem)
def test_cosign_request_vector_through_the_library(path: Path) -> None:
    from conformance.arp.cosign import check_cosign_request

    v = json.loads(path.read_text())
    held: dict[str, Any] = {}
    if "held_grants" in v:
        held["grants"] = {g["receipt_id"]: g for g in v["held_grants"]}
    if "held_revocations" in v:
        held["revocations"] = v["held_revocations"]
    receiver = Identity.from_seed(base64.b64decode(v["private_keys"]["counterparty"]))
    response = answer_cosign_request(v["request"], receiver, confirm=_yes, **held)
    got = "accepted" if response["status"] == "cosigned" else response["reason"]
    assert got == v["expected"]
    assert check_cosign_request(v["request"], **held)[0] == got


def test_accept_carried_grants_false_makes_the_held_index_the_only_one() -> None:
    held, unseen = _grant(), _grant()
    index = _index(held)
    for version in ("arp/0.1", "arp/0.2"):
        purchase = _purchase(unseen, version=version)
        request = cosign_request(purchase, grants=[unseen])
        assert answer_cosign_request(request, SHOP, confirm=_yes, grants=index)["status"] == (
            "cosigned"
        )
        closed = answer_cosign_request(
            request, SHOP, confirm=_yes, grants=index, accept_carried_grants=False
        )
        assert (closed["status"], closed["reason"]) == ("refused", "invalid_receipt"), version
    own = cosign_request(_purchase(held), grants=[held])
    assert answer_cosign_request(
        own, SHOP, confirm=_yes, grants=index, accept_carried_grants=False
    )["status"] == ("cosigned")
    # Ignored means ignored: a malformed member is not looked at either.
    junk = {**cosign_request(_purchase(held)), "grants": "x"}
    assert answer_cosign_request(
        junk, SHOP, confirm=_yes, grants=index, accept_carried_grants=False
    )["status"] == ("cosigned")


def test_accept_carried_grants_false_on_a_response() -> None:
    purchase, counterpart, buyer_grant, shop_grant = _pair()
    response = answer_cosign_request(
        cosign_request(purchase, grants=[buyer_grant]),
        SHOP,
        confirm=_yes,
        counterpart=lambda _r: counterpart,
        counterpart_grants=[shop_grant],
    )
    closed = apply_cosign_response(
        copy.deepcopy(purchase), response, grants=_index(buyer_grant), accept_carried_grants=False
    )
    assert closed.ok and closed.counterpart is None
    known = apply_cosign_response(
        copy.deepcopy(purchase),
        response,
        grants=_index(buyer_grant, shop_grant),
        accept_carried_grants=False,
    )
    assert known.counterpart == counterpart


@pytest.mark.parametrize("flag", [None, 0, 1, "no"])
def test_accept_carried_grants_must_be_a_bool(flag: Any) -> None:
    purchase = _purchase(_grant())
    with pytest.raises(ValueError, match="accept_carried_grants"):
        answer_cosign_request(
            cosign_request(purchase), SHOP, confirm=_yes, accept_carried_grants=flag
        )
    with pytest.raises(ValueError, match="accept_carried_grants"):
        apply_cosign_response(purchase, {}, accept_carried_grants=flag)


def test_a_replayed_request_is_answered_from_the_log_without_its_grant(tmp_path: Path) -> None:
    """Documented on witness_receipt: the co-signature already left, so a replay
    returns the same bytes and verifies nothing again."""
    grant = _grant()
    purchase = _purchase(grant)
    log = ReceiptLog(tmp_path / "shop.db")
    first = witness_receipt(purchase, SHOP, confirm=_yes, log=log, grants=_index(grant))
    again = witness_receipt(purchase, SHOP, confirm=lambda _r: False, log=log)
    assert first.ok and first.fresh and again.ok and not again.fresh
    assert again.witness == first.witness


def test_only_a_cosigned_receipt_pins_a_post_quantum_key() -> None:
    from sm_signing import InMemoryBindingStore

    from sm_arp.tests.pq_support import pq_signer, require_pq

    require_pq()

    def grant_and_purchase(counterparty: Identity) -> tuple[dict[str, Any], dict[str, Any]]:
        grant = issue_receipt(
            PRINCIPAL,
            principal_did=PRINCIPAL.did,
            issued_at=GRANTED,
            version=V02,
            pq_signer=pq_signer(),
            action=_grant()["action"],
        )
        purchase = issue_receipt(
            AGENT,
            principal_did=PRINCIPAL.did,
            issued_at=ACTED,
            version=V02,
            pq_signer=pq_signer(),
            action=build_action(
                category="purchase",
                human_summary="Bought a paperback.",
                counterparty_did=counterparty.did,
                granted_by_receipt_id=grant["receipt_id"],
            ),
        )
        return grant, purchase

    def answer(purchase: dict[str, Any], grant: dict[str, Any], confirm: Any) -> tuple[str, Any]:
        store = InMemoryBindingStore()
        response = answer_cosign_request(
            cosign_request(purchase, grants=[grant]),
            SHOP,
            confirm=confirm,
            pq_binding_store=store,
            pq_pin_new=True,
            pq_trust_inline_pub=True,
        )
        return response["status"], store

    for_someone_else = grant_and_purchase(MALLORY)
    for_the_shop = grant_and_purchase(SHOP)
    for purchase_and_grant, confirm in (
        (for_someone_else, _yes),  # refused: not the counterparty
        (for_the_shop, lambda _r: False),  # declined
        (for_the_shop, lambda _r: None),  # pending
    ):
        grant, purchase = purchase_and_grant
        status, store = answer(purchase, grant, confirm)
        assert status != "cosigned"
        assert store.get(AGENT.did) is None and store.get(PRINCIPAL.did) is None

    grant, purchase = for_the_shop
    status, store = answer(purchase, grant, _yes)
    assert status == "cosigned"
    assert store.get(AGENT.did) is not None and store.get(PRINCIPAL.did) is not None
