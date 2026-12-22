"""Which ML-DSA key a verified signature is allowed to rest on.

Spec: ``spec/arp/0.1/pq-signatures.md`` §5.1 (where the key comes from), §5.2
(the trusted-key rule of ``pq-required``), §5.6 (limits, no exceptions), §6.3
(the binding store). Needs the ``pq`` extra (see ``pq_support``), except the last
section, which is about its absence.

The attacker throughout is the one the extension exists for: someone who can
forge the issuer's Ed25519 signature and holds no ML-DSA key of the issuer's.
Everything in a receipt is theirs to write, the container and its ``pub``
included.

Analysis done before the tests were written.

ASSUMPTIONS the code under test makes
  * the Ed25519 signature verified under the key ``issuer_did`` names, and that
    ``issuer_did`` is the identity a pin is looked up under;
  * the resolver and the binding store are the verifier's own and are the only
    sources of a key it trusts;
  * a store may hold pins made earlier, by an administrator or by enrolment.

GAPS it must not have
  * ``pq-required`` satisfied by a key the receipt brought with it;
  * a ``pub`` that overrides the key the verifier's resolver has for that ``kid``;
  * a pin created as a side effect of verifying;
  * a pinned issuer whose receipts are accepted without the pinned key's
    signature because the container was removed or cannot be checked;
  * a second spelling of an ``issuer_did`` treated as a second, unpinned issuer;
  * input sizes that make a verifier decode megabytes, or a resolver failure that
    escapes as an exception or is read as "no key".

WAYS TO GET A WRONG ANSWER WITHOUT AN EXCEPTION (each has a test)
  1. ``ok=True`` under ``pq-required`` for a receipt whose container was made by
     the forger's own key           -> ``test_attacker_supplied_pub_*``
  2. ``ok=True`` under ``auto`` for a pinned issuer's receipt with the container
     stripped                       -> ``test_pinned_issuer_*``
  3. a store that holds a key after a verification that was not asked to pin
                                    -> ``test_no_function_pins_unless_asked``

Order: forgeries and failures first, the accepted paths last.
"""

from __future__ import annotations

import copy
import sys
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, cast

import pytest

from sm_arp import (
    PQ_EXTENSION_KEY,
    PQ_KEY_SOURCES,
    Identity,
    PQKeyResolver,
    VerifyResult,
    bounded_json,
    build_action,
    issue_receipt,
    pq_available,
    verify_authority_chain,
    verify_direct_grant,
    verify_receipt,
    verify_reversal,
    verify_signature,
)
from sm_arp.pq import PQ_POLICIES
from sm_arp.tests.pq_support import (
    NON_CLASSICAL_POLICIES,
    container,
    entry,
    forge,
    kid_of,
    pin,
    pq_signer,
    pub_of,
    require_pq,
    resign,
    resolver_for,
)

if TYPE_CHECKING:
    from sm_signing import BindingStore, Signer


@pytest.fixture
def needs_pq() -> None:
    require_pq()


@pytest.fixture
def issuer() -> Identity:
    return Identity.generate()


@pytest.fixture
def pq(needs_pq: None) -> Signer:
    """The issuer's genuine ML-DSA key."""
    return pq_signer()


@pytest.fixture
def attacker(needs_pq: None) -> Signer:
    """An ML-DSA key the forger made for itself."""
    return pq_signer()


def _action(summary: str = "Paid the electricity bill.", **kw: Any) -> dict[str, Any]:
    return build_action(category="message_sent", human_summary=summary, **kw)


def _issue(issuer: Identity, pq: Signer | Sequence[Signer] | None, **kw: Any) -> dict[str, Any]:
    kw.setdefault("action", _action())
    return issue_receipt(issuer, principal_did=issuer.did, pq_signer=pq, **kw)


def _rejected(res: VerifyResult, reason: str, status: str = "failed") -> None:
    assert res.ok is False, res
    assert res.stage == "pq_signature", res
    assert res.classical_ok is True, res
    assert (res.pq_status, res.pq_reason) == (status, reason), res
    assert res.pq_verified is (False if status == "failed" else None)


class SpyStore:
    """A binding store that records every call made to it."""

    def __init__(self) -> None:
        from sm_signing import InMemoryBindingStore

        self._inner = InMemoryBindingStore()
        self.gets: list[str] = []
        self.pins: list[tuple[str, str]] = []

    def get(self, subject: str) -> Any:
        self.gets.append(subject)
        return self._inner.get(subject)

    def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:
        self.pins.append((subject, kid))
        return self._inner.pin(subject, alg, kid, pub=pub)


def _spy() -> tuple[SpyStore, BindingStore]:
    spy = SpyStore()
    return spy, cast("BindingStore", spy)


# ── 1. `pq-required` needs a key the verifier trusts ────────────────────────


def test_attacker_supplied_pub_without_a_resolver(issuer: Identity, attacker: Signer) -> None:
    """The forger signs with the issuer's Ed25519 key and a fresh ML-DSA key of
    its own, and puts that key in ``pub``. Every check on the receipt itself
    passes. ``pq-required`` must reject it: nothing the verifier trusts vouches
    for the key."""
    forged = _issue(issuer, attacker)
    for verify in (verify_receipt, verify_signature):
        res = verify(forged, pq_policy="pq-required")
        _rejected(res, "key-untrusted", "not-checked")
        assert res.pq_key_source == "inline" and res.pq_present is True
        assert "pub" in res.detail
    # `auto` is the migration policy and accepts it, but does not hide whose key it is.
    seen = verify_receipt(forged)
    assert seen.ok and (seen.pq_status, seen.pq_key_source) == ("verified", "inline")
    # A wrong signature under an in-object key still fails: `pq-required` is never
    # more lenient than `auto`.
    broken = forge(forged, issuer, lambda r: r["action"].__setitem__("human_summary", "x"))
    for policy in NON_CLASSICAL_POLICIES:
        _rejected(verify_receipt(broken, pq_policy=policy), "bad-signature")


def test_attacker_supplied_pub_with_a_resolver(
    issuer: Identity, pq: Signer, attacker: Signer
) -> None:
    """A verifier that knows the issuer's genuine key. The forger's ``kid`` is not
    that key, so the receipt fails, under ``auto`` as well; with a resolver that
    is a bare lookup the forger's key merely stays untrusted."""
    trusted = resolver_for((issuer, pq))
    forged = _issue(issuer, attacker)
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_receipt(forged, pq_policy=policy, pq_key_resolver=trusted)
        _rejected(res, "kid-mismatch")
        assert res.pq_key_source == "resolver"
    _rejected(
        verify_receipt(
            forged, pq_policy="pq-required", pq_key_resolver=resolver_for((issuer, pq), exact=True)
        ),
        "key-untrusted",
        "not-checked",
    )
    # The forger cannot borrow the genuine `kid` either: the key behind it is the
    # resolver's, and the forger's signature does not verify under that key.
    borrowed = forge(forged, issuer, lambda r: entry(r).__setitem__("kid", kid_of(pq)))
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_receipt(borrowed, pq_policy=policy, pq_key_resolver=trusted)
        _rejected(res, "key-conflict")
        assert res.pq_key_source == "resolver"

    # Nor by leaving `pub` out, so that only the resolver's key is in play.
    def borrow_without_pub(r: dict[str, Any]) -> None:
        entry(r)["kid"] = kid_of(pq)
        del entry(r)["pub"]

    hidden = forge(forged, issuer, borrow_without_pub)
    for policy in NON_CLASSICAL_POLICIES:
        _rejected(
            verify_receipt(hidden, pq_policy=policy, pq_key_resolver=trusted), "bad-signature"
        )
    # The genuine receipt, same verifier: verified, and the key is the resolver's.
    genuine = verify_receipt(_issue(issuer, pq), pq_policy="pq-required", pq_key_resolver=trusted)
    assert genuine.ok and (genuine.pq_status, genuine.pq_key_source) == ("verified", "resolver")


def test_a_second_entry_under_the_attackers_key_does_not_help(
    issuer: Identity, pq: Signer, attacker: Signer
) -> None:
    """Several entries: one under a key the forger made is not "at least one
    verified entry", and one under a trusted key is."""
    lookup = resolver_for((issuer, pq), exact=True)
    both = _issue(issuer, [attacker, pq])
    res = verify_receipt(both, pq_policy="pq-required", pq_key_resolver=lookup)
    assert res.ok and res.pq_key_source == "resolver"
    only_theirs = _issue(issuer, [attacker, pq_signer("ml-dsa-87")])
    _rejected(
        verify_receipt(only_theirs, pq_policy="pq-required", pq_key_resolver=lookup),
        "key-untrusted",
        "not-checked",
    )
    # The reference resolver answers for the issuer whatever `kid` is asked: an
    # entry under a key it does not hold for this issuer fails the receipt.
    for receipt in (both, only_theirs):
        for policy in NON_CLASSICAL_POLICIES:
            _rejected(
                verify_receipt(
                    receipt, pq_policy=policy, pq_key_resolver=resolver_for((issuer, pq))
                ),
                "kid-mismatch",
            )


def test_trusting_inline_keys_is_an_explicit_opt_in(issuer: Identity, attacker: Signer) -> None:
    """``pq_trust_inline_pub=True`` restores "some ML-DSA key signed this". It
    accepts the forgery, which is exactly why it is off by default, and it still
    reports the key as the receipt's own."""
    forged = _issue(issuer, attacker)
    assert not verify_receipt(forged, pq_policy="pq-required").ok
    assert not verify_receipt(forged, pq_policy="pq-required", pq_trust_inline_pub=False).ok
    res = verify_receipt(forged, pq_policy="pq-required", pq_trust_inline_pub=True)
    assert res.ok and (res.pq_status, res.pq_reason, res.pq_key_source) == (
        "verified",
        "verified",
        "inline",
    )
    # It trusts a key, not a failure.
    broken = forge(forged, issuer, lambda r: r["action"].__setitem__("human_summary", "x"))
    _rejected(
        verify_receipt(broken, pq_policy="pq-required", pq_trust_inline_pub=True), "bad-signature"
    )
    # And it does not conjure a key for the small form.
    small = _issue(issuer, attacker, include_pq_pub=False)
    _rejected(
        verify_receipt(small, pq_policy="pq-required", pq_trust_inline_pub=True),
        "key-unavailable",
        "not-checked",
    )


# ── 2. the resolver is always asked, and its key wins ───────────────────────


def test_the_resolver_is_consulted_even_when_pub_is_present(issuer: Identity, pq: Signer) -> None:
    r = _issue(issuer, pq)
    assert "pub" in entry(r)
    asked: list[tuple[str, str, str]] = []

    def resolve(issuer_did: str, alg: str, kid: str) -> bytes | None:
        asked.append((issuer_did, alg, kid))
        return bytes(pq.public_key_bytes())

    for policy in NON_CLASSICAL_POLICIES:
        res = verify_receipt(r, pq_policy=policy, pq_key_resolver=resolve)
        assert res.ok and res.pq_key_source == "resolver"
    assert asked == [(issuer.did, "ml-dsa-65", kid_of(pq))] * 2
    # Not under `classical`: the container is ignored, and so is the resolver.
    assert verify_receipt(r, pq_policy="classical", pq_key_resolver=resolve).ok
    assert len(asked) == 2


def test_a_resolver_that_disagrees_with_pub_rejects(
    issuer: Identity, pq: Signer, attacker: Signer
) -> None:
    """``pub`` never overrides the resolver. The receipt names the genuine ``kid``
    and carries another key; the resolver has the genuine key for that ``kid``."""

    def swap_pub(r: dict[str, Any]) -> None:
        entry(r)["pub"] = pub_of(attacker)

    conflicted = forge(_issue(issuer, pq), issuer, swap_pub)
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_receipt(
            conflicted, pq_policy=policy, pq_key_resolver=resolver_for((issuer, pq))
        )
        _rejected(res, "key-conflict")
        assert res.pq_key_source == "resolver"
        # Without the resolver the same receipt fails on its own inconsistency.
        _rejected(verify_receipt(conflicted, pq_policy=policy), "kid-mismatch")
    # A resolver that answers with a key that is not the one `kid` names is not
    # believed either, whatever `pub` says.
    r = _issue(issuer, pq)
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_receipt(
            r,
            pq_policy=policy,
            pq_key_resolver=lambda issuer_did, alg, kid: attacker.public_key_bytes(),
        )
        _rejected(res, "kid-mismatch")


def _raises(issuer_did: str, alg: str, kid: str) -> bytes | None:
    raise ConnectionError("key directory unreachable")


def _returns_text(issuer_did: str, alg: str, kid: str) -> Any:
    return "zNotBytes"


@pytest.mark.parametrize("resolver", [_raises, _returns_text], ids=["raises", "returns-text"])
def test_a_resolver_that_fails_rejects_and_does_not_raise(
    issuer: Identity, pq: Signer, resolver: PQKeyResolver
) -> None:
    """A lookup that failed is not a lookup that found nothing: the receipt is
    rejected under ``auto`` too, with or without ``pub``, and verification
    returns instead of raising."""
    originals: dict[str, dict[str, Any]] = {}
    at = datetime(2026, 12, 4, tzinfo=UTC)
    for r in (_issue(issuer, pq), _issue(issuer, pq, include_pq_pub=False)):
        for policy in NON_CLASSICAL_POLICIES:
            res = verify_receipt(r, pq_policy=policy, pq_key_resolver=resolver)
            _rejected(res, "resolver-error")
            assert verify_signature(r, pq_policy=policy, pq_key_resolver=resolver).ok is False
            assert not verify_direct_grant(
                r, r, at=at, pq_policy=policy, pq_key_resolver=resolver
            ).ok
        assert verify_receipt(r, pq_policy="classical", pq_key_resolver=resolver).ok
        assert verify_reversal(r, originals, pq_key_resolver=resolver).ok  # not a reversal
    # A legacy receipt has no entry to resolve a key for.
    assert verify_receipt(_issue(issuer, None), pq_key_resolver=resolver).ok


# ── 3. verification reads the store; it pins only when asked ────────────────


def test_no_function_pins_unless_asked(pq: Signer) -> None:
    principal, agent, principal_pq = Identity.generate(), Identity.generate(), pq_signer()
    grant = issue_receipt(
        principal,
        principal_did=principal.did,
        action=build_action(
            category="authority_granted",
            human_summary="Allowed my agent to send messages.",
            machine_payload={
                "granted_scope": ["message_sent"],
                "granted_to_did": agent.did,
                "grant_expires_at": "2031-01-01T00:00:00Z",
            },
        ),
        issued_at="2026-12-01T00:00:00Z",
        pq_signer=principal_pq,
    )
    action = issue_receipt(
        agent,
        principal_did=principal.did,
        action=_action(granted_by_receipt_id=grant["receipt_id"]),
        issued_at="2026-12-02T00:00:00Z",
        pq_signer=pq,
    )
    original = _issue(agent, pq)
    reversal_action = _action("Recalled it.", outcome="reversed")
    reversal_action["reversal_of_receipt_id"] = original["receipt_id"]
    reversal = _issue(agent, pq, action=reversal_action)
    grants, originals = {grant["receipt_id"]: grant}, {original["receipt_id"]: original}
    at = datetime(2026, 12, 3, tzinfo=UTC)
    trusted = resolver_for((agent, pq), (principal, principal_pq))

    spy, store = _spy()
    for policy in ("classical", "auto", "pq-required"):
        # `classical` refuses the switch: it could do nothing there.
        for inline in (False,) if policy == "classical" else (False, True):
            kw: dict[str, Any] = {
                "pq_policy": policy,
                "pq_key_resolver": trusted,
                "pq_binding_store": store,
                "pq_trust_inline_pub": inline,
            }
            assert verify_receipt(action, grants=grants, **kw).ok
            assert verify_receipt(reversal, originals=originals, **kw).ok
            assert verify_signature(action, **kw).ok
            assert verify_reversal(reversal, originals, **kw).ok
            assert verify_authority_chain(action, grants, **kw).ok
            assert verify_direct_grant(action, grant, at=at, **kw).ok
    assert spy.pins == [], "a verification that was not asked to pin wrote to the store"
    assert spy.gets, "the store was never read"
    # It was read under the receipts' own issuers, and never under `classical`.
    assert set(spy.gets) == {agent.did, principal.did}

    # Asked to pin: each accepted receipt's issuer is enrolled, once.
    assert verify_receipt(
        action,
        grants=grants,
        pq_policy="pq-required",
        pq_key_resolver=trusted,
        pq_binding_store=store,
        pq_pin_new=True,
    ).ok
    assert sorted(spy.pins) == sorted(
        [(agent.did, kid_of(pq)), (principal.did, kid_of(principal_pq))]
    )
    # The strongest suite is pinned, not the first entry: the order is the signer's.
    spy, store = _spy()
    weak, strong = pq_signer("ml-dsa-44"), pq_signer("ml-dsa-87")
    multi = _issue(agent, [weak, strong])
    assert verify_receipt(
        multi, pq_binding_store=store, pq_pin_new=True, pq_trust_inline_pub=True
    ).ok
    assert spy.pins == [(agent.did, kid_of(strong))]


def test_pinning_under_pq_required_needs_a_trusted_key(issuer: Identity, attacker: Signer) -> None:
    """The forger must not be able to get its own key pinned by showing up first."""
    forged = _issue(issuer, attacker)
    spy, store = _spy()
    _rejected(
        verify_receipt(forged, pq_policy="pq-required", pq_binding_store=store, pq_pin_new=True),
        "key-untrusted",
        "not-checked",
    )
    assert spy.pins == []
    # Trust on first use is available, as two explicit switches.
    assert verify_receipt(
        forged,
        pq_policy="pq-required",
        pq_binding_store=store,
        pq_pin_new=True,
        pq_trust_inline_pub=True,
    ).ok
    assert spy.pins == [(issuer.did, kid_of(attacker))]


# ── 4. a pin is a commitment, under `auto` too ──────────────────────────────


def test_pinned_issuer_with_the_container_stripped(issuer: Identity, pq: Signer) -> None:
    """The downgrade ``auto`` cannot stop on its own: the forger removes the
    container and re-signs with the Ed25519 key. For an issuer the verifier has a
    pin for, that receipt is rejected."""
    from sm_signing import InMemoryBindingStore

    hybrid = _issue(issuer, pq)
    stripped = copy.deepcopy(hybrid)
    del stripped["extensions"]
    resign(stripped, issuer)
    legacy = _issue(issuer, None)

    # No store, or a store with no pin for this issuer: `auto` accepts both.
    empty = InMemoryBindingStore()
    pin(empty, Identity.generate(), pq_signer())  # someone else's pin
    for store in (None, empty):
        for r in (stripped, legacy):
            res = verify_receipt(r, pq_binding_store=store)
            assert res.ok and (res.pq_reason, res.pq_pin_required) == ("no-container", False)

    store = InMemoryBindingStore()
    pin(store, issuer, pq)
    for r in (stripped, legacy):
        for policy in NON_CLASSICAL_POLICIES:
            res = verify_receipt(r, pq_policy=policy, pq_binding_store=store)
            _rejected(res, "no-container", "not-checked")
            assert res.pq_present is False and res.pq_pin_required is True
            assert verify_signature(r, pq_policy=policy, pq_binding_store=store).ok is False
        # `classical` does not consult the store.
        assert verify_receipt(r, pq_policy="classical", pq_binding_store=store).ok
    # The genuine receipt keeps verifying, from the pinned key.
    res = verify_receipt(hybrid, pq_binding_store=store)
    assert res.ok and (res.pq_status, res.pq_key_source, res.pq_pin_required) == (
        "verified",
        "pinned",
        True,
    )


def test_pinned_issuer_with_an_uncheckable_or_foreign_container(
    issuer: Identity, pq: Signer, attacker: Signer
) -> None:
    from sm_signing import InMemoryBindingStore

    # A pin that did not record the key itself (only `alg` and `kid`).
    store = InMemoryBindingStore()
    store.pin(issuer.did, pq.alg, kid_of(pq))
    small = _issue(issuer, pq, include_pq_pub=False)
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_receipt(small, pq_policy=policy, pq_binding_store=store)
        _rejected(res, "key-unavailable", "not-checked")
        assert res.pq_pin_required is True
    # The resolver can supply it; the key is then the pinned one.
    res = verify_receipt(small, pq_binding_store=store, pq_key_resolver=resolver_for((issuer, pq)))
    assert res.ok and res.pq_status == "verified"
    # Any other key is refused, whoever vouches for it.
    foreign = _issue(issuer, attacker)
    for policy in NON_CLASSICAL_POLICIES:
        for resolver in (None, resolver_for((issuer, attacker))):
            res = verify_receipt(
                foreign, pq_policy=policy, pq_binding_store=store, pq_key_resolver=resolver
            )
            _rejected(res, "binding-mismatch")
        res = verify_receipt(
            foreign, pq_policy=policy, pq_binding_store=store, pq_trust_inline_pub=True
        )
        _rejected(res, "binding-mismatch")
    # A second entry from the pinned key satisfies the pin.
    both = _issue(issuer, [attacker, pq])
    res = verify_receipt(both, pq_binding_store=store)
    assert res.ok and res.pq_key_source == "pinned"
    # Malformed and null containers stay failures.
    for value in (None, {"v": 1, "signatures": []}):
        bad = _issue(issuer, None, extensions={PQ_EXTENSION_KEY: value})
        _rejected(verify_receipt(bad, pq_binding_store=store), "malformed-container")


# ── 5. the subject of a pin is the canonical issuer_did ─────────────────────


def test_another_spelling_of_the_issuer_is_not_another_issuer(issuer: Identity, pq: Signer) -> None:
    """An ``issuer_did`` with trailing white space decodes to the same Ed25519
    key. One key has one name: such a spelling is not resolved at all, so the
    receipt is rejected at the ``signature`` stage, with or without a binding
    store, and is never looked up as a different, unpinned subject."""
    from sm_signing import InMemoryBindingStore

    store = InMemoryBindingStore()
    pin(store, issuer, pq)
    for alias in (issuer.did + " ", issuer.did + "\n", issuer.did + "\t  "):
        aliased = _issue(issuer, None)
        aliased["issuer_did"] = alias
        resign(aliased, issuer)
        for policy in ("classical", *NON_CLASSICAL_POLICIES):
            for with_store in (None, store):
                res = verify_signature(aliased, pq_policy=policy, pq_binding_store=with_store)
                assert (res.ok, res.stage, res.classical_ok) == (False, "signature", False)
                assert "canonical" in res.detail
        assert store.get(alias) is None
        # Asking to pin does not enrol the alias either.
        spy, spying = _spy()
        assert not verify_signature(aliased, pq_binding_store=spying, pq_pin_new=True).ok
        assert spy.pins == [] and spy.gets == []


# ── 6. limits, and no exceptions ────────────────────────────────────────────


def test_oversized_and_overfull_containers_are_malformed(issuer: Identity, pq: Signer) -> None:
    from sm_signing import (
        MAX_CONTAINER_ENTRIES,
        MAX_NESTING_DEPTH,
        MAX_PUB_CHARS,
        MAX_SIG_CHARS,
        SigningError,
    )

    hybrid = _issue(issuer, pq)
    decoded: list[int] = []

    def big_pub(r: dict[str, Any]) -> None:
        entry(r)["pub"] = "z" + "1" * MAX_PUB_CHARS  # one character over

    def huge_pub(r: dict[str, Any]) -> None:
        entry(r)["pub"] = "z" + "2" * 2_000_000

    def big_sig(r: dict[str, Any]) -> None:
        entry(r)["sig"] = "A" * (MAX_SIG_CHARS + 4)

    def long_kid(r: dict[str, Any]) -> None:
        entry(r)["kid"] = entry(r)["kid"] + "00"

    def too_many(r: dict[str, Any]) -> None:
        only = entry(r)
        container(r)["signatures"] = [
            {**only, "kid": "sha256:" + f"{i:064x}"} for i in range(MAX_CONTAINER_ENTRIES + 1)
        ]

    def too_deep(r: dict[str, Any]) -> None:
        nested: dict[str, Any] = {}
        cursor = nested
        for _ in range(MAX_NESTING_DEPTH + 1):
            cursor["x"] = {}
            cursor = cursor["x"]
        entry(r)["note"] = nested

    def spy_resolver(issuer_did: str, alg: str, kid: str) -> bytes | None:
        decoded.append(1)
        return None

    for mutate in (big_pub, huge_pub, big_sig, long_kid, too_many, too_deep):
        oversized = forge(hybrid, issuer, mutate)
        try:
            bounded_json.check(oversized, allow_floats=True)
        except ValueError:
            # Beyond the limits of a whole receipt (§6.1), not only of a container:
            # refused before any signature is looked at, under every policy.
            for policy in PQ_POLICIES:
                res = verify_receipt(oversized, pq_policy=policy, pq_key_resolver=spy_resolver)
                assert (res.ok, res.stage) == (False, "structure"), res
            continue
        assert verify_receipt(oversized, pq_policy="classical").ok
        for policy in NON_CLASSICAL_POLICIES:
            res = verify_receipt(oversized, pq_policy=policy, pq_key_resolver=spy_resolver)
            _rejected(res, "malformed-container")
            assert verify_receipt(oversized, pq_policy=policy, pq_trust_inline_pub=True).ok is False
    assert decoded == [], "a container over its limits was processed entry by entry"
    # At the limits a container is still fine.
    assert len(pub_of(pq_signer("ml-dsa-87"))) <= MAX_PUB_CHARS
    most = _issue(issuer, [pq_signer("ml-dsa-44") for _ in range(MAX_CONTAINER_ENTRIES)])
    assert verify_receipt(most).pq_status == "verified"
    # An issuer cannot produce a container a verifier would refuse.
    with pytest.raises(SigningError, match="at most"):
        _issue(issuer, [pq_signer("ml-dsa-44") for _ in range(MAX_CONTAINER_ENTRIES + 1)])


def test_the_result_names_the_key_source_or_none(issuer: Identity, pq: Signer) -> None:
    from sm_signing import InMemoryBindingStore

    assert PQ_KEY_SOURCES == ("resolver", "pinned", "inline")
    store = InMemoryBindingStore()
    pin(store, issuer, pq)
    r = _issue(issuer, pq)
    sources = {
        "inline": verify_receipt(r),
        "resolver": verify_receipt(r, pq_key_resolver=resolver_for((issuer, pq))),
        "pinned": verify_receipt(r, pq_binding_store=store),
    }
    for source, res in sources.items():
        assert res.ok and res.pq_key_source == source
    for res in (
        verify_receipt(r, pq_policy="classical"),
        verify_receipt(_issue(issuer, None)),
        verify_receipt(_issue(issuer, pq, include_pq_pub=False)),
        VerifyResult.accepted(),
    ):
        assert res.pq_key_source is None and res.pq_pin_required is False
    # The new fields do not take part in equality, like the earlier ones.
    assert VerifyResult(True, "accepted", "receipt verifies", pq_key_source="inline") == (
        VerifyResult.accepted()
    )
    assert VerifyResult(True, "accepted", "receipt verifies", pq_pin_required=True) == (
        VerifyResult.accepted()
    )
    # A later stage keeps the report.
    stale = verify_receipt(
        r, now=datetime(2031, 1, 1, tzinfo=UTC), pq_key_resolver=resolver_for((issuer, pq))
    )
    assert (stale.stage, stale.pq_status, stale.pq_key_source) == (
        "freshness",
        "verified",
        "resolver",
    )


# ── without a usable profile implementation ─────────────────────────────────


class DictStore:
    """The smallest binding store: what a verifier's own database adapter is."""

    def __init__(self, pins: dict[str, Any] | None = None) -> None:
        self.pins = dict(pins or {})
        self.writes = 0

    def get(self, subject: str) -> Any:
        return self.pins.get(subject)

    def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:
        self.writes += 1
        raise AssertionError("nothing may be pinned without a profile implementation")


@pytest.fixture
def no_pq(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Make the hybrid profile implementation unimportable for one test."""
    monkeypatch.setitem(sys.modules, "sm_signing", None)
    yield


def test_a_pin_still_binds_when_the_implementation_is_missing(no_pq: None) -> None:
    """A missing dependency must not silently undo a pin. Without the ``pq`` extra
    nothing can be verified, so a pinned issuer's receipts are rejected under
    ``auto`` as well, and an issuer without a pin is treated as before."""
    assert pq_available() is False
    issuer, stranger = Identity.generate(), Identity.generate()
    store = DictStore({issuer.did: ("ml-dsa-65", "sha256:" + "0" * 64)})
    legacy = _issue(issuer, None)
    with_container = _issue(
        issuer, None, extensions={PQ_EXTENSION_KEY: {"v": 1, "signatures": [{"alg": "ml-dsa-65"}]}}
    )
    for r, reason in ((legacy, "no-container"), (with_container, "backend-unavailable")):
        for policy in NON_CLASSICAL_POLICIES:
            res = verify_receipt(r, pq_policy=policy, pq_binding_store=cast(Any, store))
            _rejected(res, reason, "not-checked")
            assert res.pq_pin_required is True and "pinned" in res.pq_detail
        assert verify_receipt(r, pq_policy="classical", pq_binding_store=cast(Any, store)).ok
        assert verify_receipt(r).ok  # no store: as before
    # An issuer the store has no pin for.
    other = _issue(stranger, None)
    res = verify_receipt(other, pq_binding_store=cast(Any, store))
    assert res.ok and (res.pq_reason, res.pq_pin_required) == ("no-container", False)
    assert not verify_receipt(other, pq_policy="pq-required", pq_binding_store=cast(Any, store)).ok
    # Another spelling of the pinned issuer is not an issuer without a pin.
    aliased = _issue(issuer, None)
    aliased["issuer_did"] = issuer.did + " "
    resign(aliased, issuer)
    for kw in ({}, {"pq_binding_store": cast(Any, store)}):
        assert verify_signature(aliased, **kw).stage == "signature"
    # Asking to pin pins nothing here.
    assert verify_receipt(other, pq_binding_store=cast(Any, store), pq_pin_new=True).ok
    assert store.writes == 0


def test_an_implementation_without_the_trust_rules_counts_as_missing(
    needs_pq: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An installed ``sm-signing`` that predates the trusted-key rule would accept
    a receipt's own key under ``pq-required``. It is not asked: it is treated as
    not installed, which fails closed."""
    import sm_signing

    issuer = Identity.generate()
    r = _issue(issuer, pq_signer())
    assert verify_receipt(r).pq_status == "verified"
    monkeypatch.delattr(sm_signing, "KeySource")
    assert pq_available() is False
    res = verify_receipt(r)
    assert res.ok and (res.pq_status, res.pq_reason) == ("not-checked", "backend-unavailable")
    for kw in ({}, {"pq_trust_inline_pub": True}):
        _rejected(
            verify_receipt(r, pq_policy="pq-required", **cast(dict[str, Any], kw)),
            "backend-unavailable",
            "not-checked",
        )
