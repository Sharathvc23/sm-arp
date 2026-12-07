"""Trust on first use never overrides an enrolled signer, and nothing is pinned
without a verified Ed25519 signature.

Spec: ``spec/arp/0.1/pq-signatures.md`` §5.1 (keys, ``PQKeyNotEnrolledError``),
§6.3 (pins, pinning, and what a concurrent writer can leave). Needs the
``pq`` extra.

The attacker can produce Ed25519 signatures in the issuer's name and holds an
ML-DSA key of their own, which they put in the receipt's ``pub``. The verifier
has opted in to trust on first use (``pq_trust_inline_pub=True``) for issuers it
has never heard of.

WAYS TO GET A WRONG ANSWER WITHOUT AN EXCEPTION (each has a test)
  1. the attacker's key accepted under ``pq-required`` for an issuer the
     resolver holds keys for, because the resolver answered "not this kid"
                                    -> ``test_an_inline_key_never_overrides_*``
  2. the attacker's key pinned for that issuer
                                    -> same tests, ``store.get(...) is None``
  3. the attacker's key accepted for a pinned issuer
                                    -> ``test_an_inline_key_never_overrides_a_pin``
  4. a pin written from a receipt whose Ed25519 signature was never checked
                                    -> ``test_nothing_is_pinned_without_*``
  5. a race leaving a pin behind that the docs do not account for
                                    -> ``test_a_concurrent_pin_*``
"""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING, Any

import pytest

from sm_arp import (
    Identity,
    PQKeyNotEnrolledError,
    build_action,
    issue_receipt,
    verify_receipt,
    verify_signature,
)
from sm_arp import pq as _pq
from sm_arp.receipts import _canonical_for
from sm_arp.tests.pq_support import kid_of, pin, pq_signer, require_pq, resolver_for

if TYPE_CHECKING:
    from sm_signing import BindingStore, Signer


@pytest.fixture(autouse=True)
def needs_pq() -> None:
    require_pq()


def _store() -> BindingStore:
    from sm_signing import InMemoryBindingStore

    return InMemoryBindingStore()


def _issue(issuer: Identity, pq: Signer | None, **kw: Any) -> dict[str, Any]:
    kw.setdefault("action", build_action(category="message_sent", human_summary="Sent it."))
    kw.setdefault("principal_did", issuer.did)
    kw.setdefault("issued_at", "2026-12-01T10:00:00Z")
    return issue_receipt(issuer, pq_signer=pq, **kw)


def _enrolled_resolver(issuer: Identity, key: Signer) -> Any:
    """An exact-lookup resolver that follows the contract: for an issuer it holds
    keys for, a ``kid`` that is none of them raises ``PQKeyNotEnrolledError``."""

    def resolve(issuer_did: str, alg: str, kid: str) -> bytes | None:
        if issuer_did != issuer.did:
            return None
        if kid == kid_of(key):
            return bytes(key.public_key_bytes())
        raise PQKeyNotEnrolledError(f"{kid} is not a key of {issuer_did}")

    # It keeps the contract, so it may say so (pq-signatures.md §5.1).
    resolve.__sm_pq_issuer_aware__ = True  # type: ignore[attr-defined]
    return resolve


# ── §12: an inline key never overrides an enrolled signer ────────────────────


def test_an_inline_key_never_overrides_a_signer_the_resolver_knows() -> None:
    issuer, enrolled, attacker = Identity.generate(), pq_signer(), pq_signer()
    forged = _issue(issuer, attacker)
    resolver = _enrolled_resolver(issuer, enrolled)

    for policy in ("auto", "pq-required"):
        store = _store()
        res = verify_receipt(
            forged,
            pq_policy=policy,
            pq_key_resolver=resolver,
            pq_binding_store=store,
            pq_trust_inline_pub=True,
            pq_pin_new=True,
        )
        assert (res.pq_status, res.pq_reason, res.pq_key_source) == (
            "not-checked",
            "key-untrusted",
            "inline",
        ), policy
        assert "pq_trust_inline_pub does not apply" in res.pq_detail
        assert res.pq_verified is None
        assert res.ok is (policy == "auto"), policy
        if not res.ok:
            assert res.stage == "pq_signature"
        assert store.get(issuer.did) is None, policy

    # The genuine receipt is verified under the enrolled key, and pinned.
    store = _store()
    genuine = verify_receipt(
        _issue(issuer, enrolled),
        pq_policy="pq-required",
        pq_key_resolver=resolver,
        pq_binding_store=store,
        pq_trust_inline_pub=True,
        pq_pin_new=True,
    )
    assert genuine.ok and (genuine.pq_status, genuine.pq_key_source) == ("verified", "resolver")
    assert genuine.pq_verified is True
    pinned = store.get(issuer.did)
    assert pinned is not None and pinned.kid == kid_of(enrolled)


def test_trust_on_first_use_still_applies_to_an_unknown_issuer() -> None:
    known, stranger = Identity.generate(), Identity.generate()
    known_key, stranger_key = pq_signer(), pq_signer()
    resolver = _enrolled_resolver(known, known_key)
    store = _store()
    res = verify_receipt(
        _issue(stranger, stranger_key),
        pq_policy="pq-required",
        pq_key_resolver=resolver,
        pq_binding_store=store,
        pq_trust_inline_pub=True,
        pq_pin_new=True,
    )
    assert res.ok and (res.pq_status, res.pq_key_source) == ("verified", "inline")
    # Trust on first use is reported as what it is: no trusted key signed.
    assert res.pq_verified is None
    pinned = store.get(stranger.did)
    assert pinned is not None and pinned.kid == kid_of(stranger_key)

    # Without the switch the same key is not trusted, and not pinned.
    store = _store()
    res = verify_receipt(
        _issue(stranger, stranger_key),
        pq_policy="pq-required",
        pq_key_resolver=resolver,
        pq_binding_store=store,
        pq_pin_new=True,
    )
    assert not res.ok and res.pq_reason == "key-untrusted"
    assert store.get(stranger.did) is None


def test_a_resolver_that_answers_with_the_enrolled_key_rejects_under_both_policies() -> None:
    """The other legitimate resolver: asked about an unknown kid of a known
    issuer, it returns the issuer's key. The entry then fails (``kid-mismatch``),
    with or without trust on first use."""
    issuer, enrolled, attacker = Identity.generate(), pq_signer(), pq_signer()
    forged = _issue(issuer, attacker)
    for policy in ("auto", "pq-required"):
        store = _store()
        res = verify_receipt(
            forged,
            pq_policy=policy,
            pq_key_resolver=resolver_for((issuer, enrolled)),
            pq_binding_store=store,
            pq_trust_inline_pub=True,
            pq_pin_new=True,
        )
        assert not res.ok and res.stage == "pq_signature", policy
        assert res.pq_status == "failed", policy
        assert store.get(issuer.did) is None, policy


def test_an_inline_key_never_overrides_a_pin() -> None:
    issuer, enrolled, attacker = Identity.generate(), pq_signer(), pq_signer()
    forged = _issue(issuer, attacker)
    for policy in ("auto", "pq-required"):
        store = _store()
        pin(store, issuer, enrolled)
        res = verify_receipt(
            forged,
            pq_policy=policy,
            pq_binding_store=store,
            pq_trust_inline_pub=True,
            pq_pin_new=True,
        )
        assert not res.ok and res.stage == "pq_signature", policy
        assert res.pq_reason == "binding-mismatch" and res.pq_pin_required, policy
        still = store.get(issuer.did)
        assert still is not None and still.kid == kid_of(enrolled), policy


def test_a_resolver_that_raises_anything_else_still_rejects() -> None:
    issuer, pq = Identity.generate(), pq_signer()

    def broken(issuer_did: str, alg: str, kid: str) -> bytes | None:
        raise KeyError(kid)

    # Marked issuer-aware, so that trust on first use is allowed to reach it.
    broken.__sm_pq_issuer_aware__ = True  # type: ignore[attr-defined]
    res = verify_receipt(_issue(issuer, pq), pq_key_resolver=broken, pq_trust_inline_pub=True)
    assert not res.ok and res.pq_reason == "resolver-error"


# ── nothing is pinned without a verified Ed25519 signature ───────────────────


def _unsigned(victim: Identity, attacker: Signer) -> dict[str, Any]:
    """A receipt in ``victim``'s name, whose ML-DSA signature is valid under the
    attacker's key and whose Ed25519 signature is all zero bytes."""
    receipt = _issue(victim, attacker)
    receipt["signature"] = base64.b64encode(b"\0" * 64).decode()
    return receipt


def test_nothing_is_pinned_without_a_verified_ed25519_signature() -> None:
    victim, attacker = Identity.generate(), pq_signer()
    fake = _unsigned(victim, attacker)
    for verify in (verify_signature, verify_receipt):
        store = _store()
        res = verify(fake, pq_binding_store=store, pq_trust_inline_pub=True, pq_pin_new=True)
        assert not res.ok and res.stage == "signature" and res.classical_ok is False
        assert store.get(victim.did) is None


def test_the_low_level_check_never_pins() -> None:
    victim, attacker = Identity.generate(), pq_signer()
    fake = _unsigned(victim, attacker)
    present, container = _pq.find_container(fake)
    store = _store()
    with pytest.raises(ValueError, match="never pins"):
        _pq.check(
            present,
            container,
            _canonical_for(fake),
            policy="auto",
            resolver=None,
            binding_store=store,
            subject=victim.did,
            trust_inline_pub=True,
            pin_new=True,
        )
    with pytest.raises(ValueError, match="PinStage"):
        _pq._check(
            present,
            container,
            _canonical_for(fake),
            policy="auto",
            resolver=None,
            binding_store=store,
            subject=victim.did,
            trust_inline_pub=True,
            pin_new=True,
        )
    assert store.get(victim.did) is None
    # Without pin_new it only reports, and the report is about the container alone.
    checked = _pq.check(
        present,
        container,
        _canonical_for(fake),
        policy="auto",
        resolver=None,
        binding_store=store,
        subject=victim.did,
        trust_inline_pub=True,
    )
    assert checked.status == "verified" and store.get(victim.did) is None


# ── a concurrent writer during the commit (documented behaviour) ─────────────


def _grant_and_action(principal: Identity, pq_p: Signer, agent: Identity, pq_ag: Signer) -> Any:
    payload = {
        "granted_to_did": agent.did,
        "granted_scope": ["purchase"],
        "grant_expires_at": "2027-01-01T00:00:00Z",
    }
    grant = _issue(
        principal,
        pq_p,
        action=build_action(
            category="authority_granted", human_summary="Granted.", machine_payload=payload
        ),
        issued_at="2026-11-30T10:00:00Z",
    )
    action = _issue(
        agent,
        pq_ag,
        action=build_action(
            category="purchase",
            human_summary="Bought it.",
            granted_by_receipt_id=grant["receipt_id"],
        ),
        principal_did=principal.did,
    )
    return grant, action


class _RacingStore:
    """A binding store in which another writer pins ``victim`` to ``other`` the
    moment this verification writes a pin for some other issuer."""

    def __init__(self, victim: Identity, other: Signer) -> None:
        self.inner = _store()
        self.victim, self.other = victim, other
        self.fired = False

    def get(self, subject: str) -> Any:
        return self.inner.get(subject)

    def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:
        written = self.inner.pin(subject, alg, kid, pub=pub)
        if not self.fired and subject != self.victim.did:
            self.fired = True
            pin(self.inner, self.victim, self.other)
        return written


def test_a_concurrent_pin_is_a_rejection_and_never_two_keys_for_one_issuer() -> None:
    """Documented in ``PinStage.commit`` and spec §6.3: the result is a
    rejection, the issuer the other writer pinned keeps that writer's key, and
    the pin already written for the other issuer stays."""
    agent, principal = Identity.generate(), Identity.generate()
    pq_ag, pq_p, other = pq_signer(), pq_signer(), pq_signer()
    grant, action = _grant_and_action(principal, pq_p, agent, pq_ag)
    store = _RacingStore(principal, other)
    res = verify_receipt(
        action,
        grants={grant["receipt_id"]: grant},
        pq_policy="pq-required",
        pq_key_resolver=resolver_for((agent, pq_ag), (principal, pq_p)),
        pq_binding_store=store,
        pq_pin_new=True,
    )
    assert store.fired
    assert not res.ok and res.stage == "pq_signature" and res.pq_reason == "binding-mismatch"
    principal_pin = store.get(principal.did)
    assert principal_pin is not None and principal_pin.kid == kid_of(other)
    agent_pin = store.get(agent.did)
    assert agent_pin is not None and agent_pin.kid == kid_of(pq_ag)
