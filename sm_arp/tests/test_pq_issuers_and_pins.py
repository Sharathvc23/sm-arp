"""A trusted ML-DSA key is trusted for one issuer, and a pin is written last.

Spec: ``spec/arp/0.1/pq-signatures.md`` §5.1 (keys per issuer), §5.2, §5.5
(dependencies), §6.3 (pinning). Needs the ``pq`` extra.

The attacker is the one ``pq-required`` exists for: someone who can produce
Ed25519 signatures in another identity's name. Here they also hold an ML-DSA key
of their own that the verifier legitimately trusts, because they are an
ordinary issuer too.

WAYS TO GET A WRONG ANSWER WITHOUT AN EXCEPTION (each has a test)
  1. a receipt, a grant or an original in issuer B's name accepted under
     ``pq-required`` because it is signed with issuer A's trusted key
                                    -> ``test_a_key_trusted_for_*``
  2. a key that only the receipt vouches for pinned by ``pq_pin_new``
                                    -> ``test_an_inline_key_is_never_pinned_*``
  3. a resolver that has no key for the issuer read as "no resolver", so the
     receipt's own key is reported as verified
                                    -> ``test_an_unknown_key_is_not_an_inline_key``
  4. a pin written by a receipt that a later stage rejects
                                    -> ``test_a_rejected_receipt_leaves_no_pin``
"""

from __future__ import annotations

import copy
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import pytest

from sm_arp import (
    Identity,
    VerifyResult,
    build_action,
    chain_link,
    issue_receipt,
    verify_authority_chain,
    verify_direct_grant,
    verify_receipt,
    verify_reversal,
)
from sm_arp.tests.pq_support import kid_of, pq_signer, require_pq, resolver_for

if TYPE_CHECKING:
    from sm_signing import BindingStore, Signer


@pytest.fixture(autouse=True)
def needs_pq() -> None:
    require_pq()


def _store() -> BindingStore:
    from sm_signing import InMemoryBindingStore

    return InMemoryBindingStore()


def _issue(issuer: Identity, pq: Signer | Sequence[Signer] | None, **kw: Any) -> dict[str, Any]:
    kw.setdefault("action", build_action(category="message_sent", human_summary="Sent it."))
    kw.setdefault("principal_did", issuer.did)
    kw.setdefault("issued_at", "2026-12-01T10:00:00Z")
    return issue_receipt(issuer, pq_signer=pq, **kw)


def _grant(principal: Identity, pq: Signer, grantee: Identity, **kw: Any) -> dict[str, Any]:
    payload = {
        "granted_to_did": grantee.did,
        "granted_scope": ["purchase"],
        "grant_expires_at": kw.pop("expires", "2027-01-01T00:00:00Z"),
    }
    action = build_action(
        category="authority_granted", human_summary="Granted.", machine_payload=payload
    )
    return _issue(principal, pq, action=action, issued_at="2026-11-30T10:00:00Z", **kw)


def _act(agent: Identity, pq: Signer, grant: dict[str, Any], **kw: Any) -> dict[str, Any]:
    action = build_action(
        category="purchase", human_summary="Bought it.", granted_by_receipt_id=grant["receipt_id"]
    )
    return _issue(agent, pq, action=action, principal_did=grant["principal_did"], **kw)


AT = datetime(2026, 12, 1, 12, tzinfo=UTC)


# ── 1. a key is trusted for one issuer ───────────────────────────────────────


def test_a_key_trusted_for_one_issuer_does_not_verify_another_issuers_receipt() -> None:
    """Two issuers, each with its own trusted ML-DSA key. A receipt in B's name
    (Ed25519 by B) signed with A's ML-DSA key is not verified by A's key."""
    a, b = Identity.generate(), Identity.generate()
    pq_a, pq_b = pq_signer(), pq_signer()
    both = resolver_for((a, pq_a), (b, pq_b))
    forged = _issue(b, pq_a)

    # The resolver holds B's key, which is not the key that signed: rejected,
    # under `auto` as well.
    for policy in ("auto", "pq-required"):
        res = verify_receipt(forged, pq_policy=policy, pq_key_resolver=both)
        assert (res.ok, res.stage, res.pq_reason) == (False, "pq_signature", "kid-mismatch")
        assert res.pq_key_source == "resolver"
    # A bare lookup that only holds A's key under A: nothing is trusted for B.
    only_a = resolver_for((a, pq_a), exact=True)
    required = verify_receipt(forged, pq_policy="pq-required", pq_key_resolver=only_a)
    assert (required.ok, required.pq_status, required.pq_reason) == (
        False,
        "not-checked",
        "key-untrusted",
    )
    auto = verify_receipt(forged, pq_key_resolver=only_a)
    assert auto.ok and (auto.pq_status, auto.pq_reason) == ("not-checked", "key-untrusted")
    # A key pinned for A does not make it B's.
    store = _store()
    store.pin(a.did, pq_a.alg, kid_of(pq_a))
    assert not verify_receipt(
        forged, pq_policy="pq-required", pq_key_resolver=only_a, pq_binding_store=store
    ).ok
    # B's genuine receipt verifies under B's key.
    for policy in ("auto", "pq-required"):
        genuine = verify_receipt(_issue(b, pq_b), pq_policy=policy, pq_key_resolver=both)
        assert genuine.ok and (genuine.pq_status, genuine.pq_key_source) == ("verified", "resolver")


def test_a_key_trusted_for_the_agent_does_not_vouch_for_a_grant_in_the_principals_name() -> None:
    """The agent forges a grant from the principal and signs its container with
    the agent's own, trusted, ML-DSA key."""
    principal, agent = Identity.generate(), Identity.generate()
    pq_p, pq_ag = pq_signer(), pq_signer()
    trusted = resolver_for((principal, pq_p), (agent, pq_ag))
    forged = _grant(principal, pq_ag, agent)
    action = _act(agent, pq_ag, forged)
    grants = {forged["receipt_id"]: forged}

    for policy in ("auto", "pq-required"):
        kw: dict[str, Any] = {"pq_policy": policy, "pq_key_resolver": trusted}
        res = verify_receipt(action, grants=grants, **kw)
        assert (res.ok, res.stage) == (False, "authority_chain"), policy
        assert [(d.role, d.pq_reason) for d in res.pq_dependencies] == [("grant", "kid-mismatch")]
        assert not verify_authority_chain(action, grants, **kw).ok
        assert not verify_direct_grant(action, forged, at=AT, **kw).ok
    # The genuine grant authorizes the same action.
    genuine = _grant(principal, pq_p, agent)
    action = _act(agent, pq_ag, genuine)
    res = verify_receipt(
        action,
        grants={genuine["receipt_id"]: genuine},
        pq_policy="pq-required",
        pq_key_resolver=trusted,
    )
    assert res.ok and [(d.role, d.pq_status) for d in res.pq_dependencies] == [
        ("grant", "verified")
    ]


def test_a_key_trusted_for_another_issuer_does_not_authenticate_an_original() -> None:
    owner, other = Identity.generate(), Identity.generate()
    pq_owner, pq_other = pq_signer(), pq_signer()
    trusted = resolver_for((owner, pq_owner), (other, pq_other))
    original = _issue(owner, pq_other)  # Ed25519 by owner, ML-DSA by the other issuer
    undo = build_action(category="message_sent", human_summary="Undone.", outcome="reversed")
    undo["reversal_of_receipt_id"] = original["receipt_id"]
    reversal = _issue(owner, pq_owner, action=undo)
    held = {original["receipt_id"]: original}
    for policy in ("auto", "pq-required"):
        kw: dict[str, Any] = {"pq_policy": policy, "pq_key_resolver": trusted}
        assert verify_receipt(reversal, originals=held, **kw).stage == "reversal"
        assert verify_reversal(reversal, held, **kw).stage == "reversal"


# ── 2. pinning: only a trusted key, and only when asked ──────────────────────


def test_an_inline_key_is_never_pinned_without_explicit_trust() -> None:
    """§6.3, four steps: a forged receipt carrying the forger's key in ``pub``,
    under ``auto`` with ``pq_pin_new``, pins nothing; the genuine issuer's
    receipt is still accepted afterwards; with ``pq_trust_inline_pub`` the pin is
    written (trust on first use); with a resolver the resolver's key is pinned."""
    issuer = Identity.generate()
    genuine_key, forger_key = pq_signer(), pq_signer()
    forged, genuine = _issue(issuer, forger_key), _issue(issuer, genuine_key)

    store = _store()
    res = verify_receipt(forged, pq_binding_store=store, pq_pin_new=True)
    assert res.ok and (res.pq_status, res.pq_key_source) == ("verified", "inline")
    assert store.get(issuer.did) is None
    assert verify_receipt(genuine, pq_binding_store=store, pq_pin_new=True).ok
    assert store.get(issuer.did) is None  # the genuine key is inline here too

    tofu = _store()
    assert verify_receipt(
        forged, pq_binding_store=tofu, pq_pin_new=True, pq_trust_inline_pub=True
    ).ok
    pinned = tofu.get(issuer.did)
    assert pinned is not None and pinned.kid == kid_of(forger_key)

    enrolled = _store()
    trusted = resolver_for((issuer, genuine_key))
    assert verify_receipt(
        genuine, pq_key_resolver=trusted, pq_binding_store=enrolled, pq_pin_new=True
    ).ok
    pinned = enrolled.get(issuer.did)
    assert pinned is not None and pinned.kid == kid_of(genuine_key)
    # From now on the forger's receipt is refused under `auto`.
    later = verify_receipt(forged, pq_binding_store=enrolled)
    assert (later.ok, later.pq_reason) == (False, "binding-mismatch")


def test_an_unknown_key_is_not_an_inline_key() -> None:
    """A resolver that answers ``None`` for this issuer does not hand the decision
    to the receipt's own ``pub``."""
    issuer, stranger = Identity.generate(), Identity.generate()
    pq = pq_signer()
    r = _issue(issuer, pq)
    elsewhere = resolver_for((stranger, pq))  # this very key, for another issuer

    auto = verify_receipt(r, pq_key_resolver=elsewhere)
    assert auto.ok and (auto.pq_status, auto.pq_reason, auto.pq_key_source) == (
        "not-checked",
        "key-untrusted",
        "inline",
    )
    assert auto.pq_verified is None
    required = verify_receipt(r, pq_policy="pq-required", pq_key_resolver=elsewhere)
    assert (required.ok, required.pq_reason) == (False, "key-untrusted")
    # Explicit trust on first use restores the inline key, under both policies.
    for policy in ("auto", "pq-required"):
        opted = verify_receipt(
            r, pq_policy=policy, pq_key_resolver=elsewhere, pq_trust_inline_pub=True
        )
        assert opted.ok and (opted.pq_status, opted.pq_key_source) == ("verified", "inline")
    # Nothing is pinned from it.
    store = _store()
    assert verify_receipt(r, pq_key_resolver=elsewhere, pq_binding_store=store, pq_pin_new=True).ok
    assert store.get(issuer.did) is None
    # Without a resolver, `auto` still reports the inline key as before.
    plain = verify_receipt(r)
    assert plain.ok and (plain.pq_status, plain.pq_key_source) == ("verified", "inline")


# ── 3. pin last ──────────────────────────────────────────────────────────────


def _rejections(
    agent: Identity, pq_ag: Signer, principal: Identity, pq_p: Signer, third: Identity
) -> list[tuple[str, Callable[..., VerifyResult]]]:
    """Receipts whose signatures all verify under trusted keys, each rejected by a
    later stage."""
    stale = _issue(agent, pq_ag, issued_at="2020-01-01T00:00:00Z")
    first = _issue(agent, pq_ag)
    broken = _issue(agent, pq_ag, previous_receipt_hash="sha256:" + "0" * 64)
    grant = _grant(principal, pq_p, agent)
    expired = _grant(principal, pq_p, agent, expires="2026-11-30T11:00:00Z")
    not_a_grant = _issue(third, pq_signer())
    undo = build_action(category="message_sent", human_summary="Undone.", outcome="reversed")
    undo["reversal_of_receipt_id"] = grant["receipt_id"]
    wrong_issuer_reversal = _issue(agent, pq_ag, action=undo)
    return [
        ("stale", lambda **kw: verify_receipt(stale, now=AT, **kw)),
        ("hash chain", lambda **kw: verify_receipt(broken, prior=first, check_chain=True, **kw)),
        ("missing grant", lambda **kw: verify_receipt(_act(agent, pq_ag, grant), grants={}, **kw)),
        (
            "expired grant",
            lambda **kw: verify_receipt(
                _act(agent, pq_ag, expired), grants={expired["receipt_id"]: expired}, **kw
            ),
        ),
        (
            "not a grant",
            lambda **kw: verify_receipt(
                _act(agent, pq_ag, not_a_grant),
                grants={not_a_grant["receipt_id"]: not_a_grant},
                **kw,
            ),
        ),
        (
            "reversal of another issuer's receipt",
            lambda **kw: verify_receipt(
                wrong_issuer_reversal, originals={grant["receipt_id"]: grant}, **kw
            ),
        ),
        (
            "direct grant out of window",
            lambda **kw: verify_direct_grant(
                _act(agent, pq_ag, expired), expired, at=datetime(2027, 6, 1, tzinfo=UTC), **kw
            ),
        ),
    ]


def test_a_rejected_receipt_leaves_no_pin() -> None:
    agent, principal, third = Identity.generate(), Identity.generate(), Identity.generate()
    pq_ag, pq_p = pq_signer(), pq_signer()
    trusted = resolver_for((agent, pq_ag), (principal, pq_p))
    for name, run in _rejections(agent, pq_ag, principal, pq_p, third):
        for policy in ("auto", "pq-required"):
            for inline in (False, True):
                store = _store()
                res = run(
                    pq_policy=policy,
                    pq_key_resolver=trusted,
                    pq_binding_store=store,
                    pq_pin_new=True,
                    pq_trust_inline_pub=inline,
                )
                assert not res.ok, (name, policy)
                for who in (agent, principal, third):
                    assert store.get(who.did) is None, (name, policy, who)

    # The same verifications, accepted, do pin: the action's issuer and the
    # grant's, each with the key the resolver holds for it.
    grant = _grant(principal, pq_p, agent)
    action = _act(agent, pq_ag, grant)
    store = _store()
    assert verify_receipt(
        action,
        grants={grant["receipt_id"]: grant},
        pq_policy="pq-required",
        pq_key_resolver=trusted,
        pq_binding_store=store,
        pq_pin_new=True,
    ).ok
    agent_pin, principal_pin = store.get(agent.did), store.get(principal.did)
    assert agent_pin is not None and agent_pin.kid == kid_of(pq_ag)
    assert principal_pin is not None and principal_pin.kid == kid_of(pq_p)


def test_replaying_an_old_receipt_does_not_lock_the_issuer_out() -> None:
    """An old genuine receipt, signed with the issuer's previous key, is rejected
    as stale and must not pin that key."""
    issuer = Identity.generate()
    old_key, new_key = pq_signer(), pq_signer()
    old = _issue(issuer, old_key, issued_at="2025-01-01T00:00:00Z")
    new = _issue(issuer, new_key, issued_at="2026-12-01T12:00:00Z")
    both = resolver_for((issuer, old_key), (issuer, new_key), exact=True)
    store = _store()
    kw: dict[str, Any] = {"pq_key_resolver": both, "pq_binding_store": store, "pq_pin_new": True}
    assert verify_receipt(old, now=AT, **kw).stage == "freshness"
    assert store.get(issuer.did) is None
    assert verify_receipt(new, now=AT, **kw).ok
    pinned = store.get(issuer.did)
    assert pinned is not None and pinned.kid == kid_of(new_key)


def test_a_pin_needs_every_entry_verified_under_a_trusted_key() -> None:
    """Two entries: one under a key the resolver holds for the issuer, one under a
    key only ``pub`` vouches for. Accepted under ``auto``; nothing is pinned."""
    issuer = Identity.generate()
    known, unknown = pq_signer("ml-dsa-44"), pq_signer("ml-dsa-87")
    r = _issue(issuer, [known, unknown])
    store = _store()
    res = verify_receipt(
        r,
        pq_key_resolver=resolver_for((issuer, known), exact=True),
        pq_binding_store=store,
        pq_pin_new=True,
    )
    assert res.ok and (res.pq_status, res.pq_key_source) == ("verified", "resolver")
    assert store.get(issuer.did) is None


def test_hash_chain_link_is_unchanged_by_staging() -> None:
    """Staging pins changes no verdict: the link to a hybrid predecessor is the
    same with and without ``pq_pin_new``."""
    issuer = Identity.generate()
    pq = pq_signer()
    first = _issue(issuer, pq)
    second = _issue(issuer, pq, previous_receipt_hash=chain_link(copy.deepcopy(first)))
    trusted = resolver_for((issuer, pq))
    plain = verify_receipt(second, prior=first, check_chain=True, pq_key_resolver=trusted)
    staged = verify_receipt(
        second,
        prior=first,
        check_chain=True,
        pq_key_resolver=trusted,
        pq_binding_store=_store(),
        pq_pin_new=True,
    )
    assert plain == staged and plain.ok
