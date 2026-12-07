"""Trust on first use with a key resolver needs an issuer-aware resolver.

Spec: ``spec/arp/0.1/pq-signatures.md`` §5.1. Needs the ``pq`` extra, except
where a test says otherwise.

The attacker can produce Ed25519 signatures in the issuer's name and holds an
ML-DSA key of their own, which they put in the receipt's ``pub``. The verifier
has opted in to trust on first use (``pq_trust_inline_pub=True``) and passes a
key resolver of its own writing that holds the issuer's real key but answers
``None`` (instead of raising ``PQKeyNotEnrolledError``) for any other ``kid``.
Such a resolver cannot be told apart from one that has never heard of the
issuer, so before this rule the attacker's key was accepted under
``pq-required``, reported ``verified`` and pinned.

WAYS TO GET A WRONG ANSWER WITHOUT AN EXCEPTION (each has a test)
  1. the attacker's key accepted, or pinned, through a bare resolver
                                    -> ``test_a_bare_resolver_with_trust_*``
  2. the helper's resolver answering ``None`` for an issuer it lists
                                    -> ``test_the_helper_refuses_an_unknown_kid_*``
  3. a truthy marker that is not ``True`` counted as the marker
                                    -> ``test_only_true_counts_as_the_marker``
  4. the default path (no trust on first use) changing its verdicts
                                    -> ``test_the_default_path_is_unchanged``
"""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING, Any

import pytest

from sm_arp import (
    PQ_ISSUER_AWARE_MARKER,
    Identity,
    PQKeyNotEnrolledError,
    PQUnavailableError,
    build_action,
    issue_receipt,
    pq_issuer_key_resolver,
    verify_receipt,
    verify_reversal,
    verify_signature,
)
from sm_arp import pq as _pq
from sm_arp.receipts import _canonical_for
from sm_arp.tests.pq_support import kid_of, pq_signer, pub_of, require_pq, resolver_for

if TYPE_CHECKING:
    from sm_signing import BindingStore, Signer


def _store() -> BindingStore:
    from sm_signing import InMemoryBindingStore

    return InMemoryBindingStore()


def _issue(issuer: Identity, pq: Signer | None, **kw: Any) -> dict[str, Any]:
    kw.setdefault("action", build_action(category="message_sent", human_summary="Sent it."))
    kw.setdefault("principal_did", issuer.did)
    kw.setdefault("issued_at", "2026-12-01T10:00:00Z")
    return issue_receipt(issuer, pq_signer=pq, **kw)


def _bare(issuer: Identity, key: Signer) -> Any:
    """A caller-written resolver that holds ``key`` for ``issuer`` and answers
    ``None`` for every other ``kid``: the shape §5.1 cannot tell apart."""
    return resolver_for((issuer, key), exact=True)


# ── 1. the attack: refused at call time ──────────────────────────────────────


@pytest.mark.parametrize("policy", ["auto", "pq-required"])
def test_a_bare_resolver_with_trust_on_first_use_raises(policy: str) -> None:
    require_pq()
    issuer, enrolled, attacker = Identity.generate(), pq_signer(), pq_signer()
    forged = _issue(issuer, attacker)
    store = _store()
    for verify in (verify_receipt, verify_signature):
        with pytest.raises(ValueError, match="pq_issuer_key_resolver") as err:
            verify(
                forged,
                pq_policy=policy,
                pq_key_resolver=_bare(issuer, enrolled),
                pq_binding_store=store,
                pq_trust_inline_pub=True,
                pq_pin_new=True,
            )
        assert PQ_ISSUER_AWARE_MARKER in str(err.value)
    assert store.get(issuer.did) is None


def test_every_entry_point_refuses_it() -> None:
    require_pq()
    issuer, enrolled, attacker = Identity.generate(), pq_signer(), pq_signer()
    forged = _issue(issuer, attacker)
    bare = _bare(issuer, enrolled)
    with pytest.raises(ValueError, match="issuer-aware"):
        verify_reversal(forged, {}, pq_key_resolver=bare, pq_trust_inline_pub=True)
    with pytest.raises(ValueError, match="issuer-aware"):
        _pq.check(
            *_pq.find_container(forged),
            _canonical_for(forged),
            policy="pq-required",
            resolver=bare,
            binding_store=None,
            subject=issuer.did,
            trust_inline_pub=True,
        )


@pytest.mark.parametrize("switch", [True, 1, "yes"])
def test_the_low_level_check_refuses_any_truthy_switch(switch: Any) -> None:
    """``pq.check`` called directly, with a valid attacker container, a resolver
    that answers ``None`` and any truthy switch: refused, never ``verified``."""
    require_pq()
    issuer, attacker = Identity.generate(), pq_signer()
    forged = _issue(issuer, attacker, include_pq_pub=True)

    def bare(issuer_did: str, alg: str, kid: str) -> bytes | None:
        return None

    with pytest.raises(ValueError, match="issuer-aware") as err:
        _pq.check(
            *_pq.find_container(forged),
            _canonical_for(forged),
            policy="pq-required",
            resolver=bare,
            binding_store=None,
            subject=issuer.did,
            trust_inline_pub=switch,
        )
    assert PQ_ISSUER_AWARE_MARKER in str(err.value)


def test_the_marker_names_and_the_predicate_are_exported() -> None:
    import sm_arp

    assert sm_arp.PQ_ISSUER_AWARE_MARKER == "__sm_pq_issuer_aware__"
    assert sm_arp.PQ_ISSUER_AWARE_ATTR is sm_arp.PQ_ISSUER_AWARE_MARKER
    assert {"PQ_ISSUER_AWARE_MARKER", "PQ_ISSUER_AWARE_ATTR", "is_issuer_aware"} <= set(
        sm_arp.__all__
    )

    def bare(issuer_did: str, alg: str, kid: str) -> bytes | None:
        return None

    assert sm_arp.is_issuer_aware(bare) is False
    setattr(bare, PQ_ISSUER_AWARE_MARKER, True)
    assert sm_arp.is_issuer_aware(bare) is True


def test_the_conformance_harness_refuses_it_too() -> None:
    require_pq()
    pytest.importorskip("jsonschema")
    from conformance.arp import verify_receipt as harness_verify

    issuer, enrolled, attacker = Identity.generate(), pq_signer(), pq_signer()
    with pytest.raises(ValueError, match="issuer-aware"):
        harness_verify(
            _issue(issuer, attacker),
            pq_policy="pq-required",
            pq_key_resolver=_bare(issuer, enrolled),
            pq_trust_inline_pub=True,
        )


def test_the_check_runs_without_the_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    """The refusal is a caller mistake, so it does not depend on the backend."""
    issuer = Identity.generate()
    receipt = _issue(issuer, None)
    monkeypatch.setitem(sys.modules, "sm_signing", None)

    def bare(issuer_did: str, alg: str, kid: str) -> bytes | None:
        return None

    with pytest.raises(ValueError, match="issuer-aware"):
        verify_receipt(receipt, pq_key_resolver=bare, pq_trust_inline_pub=True)
    with pytest.raises(PQUnavailableError):
        pq_issuer_key_resolver({})


# ── 2. a marked resolver behaves as before ───────────────────────────────────


def test_the_helper_refuses_an_unknown_kid_of_an_enrolled_issuer() -> None:
    require_pq()
    issuer, enrolled, attacker = Identity.generate(), pq_signer(), pq_signer()
    resolver = pq_issuer_key_resolver({issuer.did: [pub_of(enrolled)]})
    assert getattr(resolver, PQ_ISSUER_AWARE_MARKER) is True
    with pytest.raises(PQKeyNotEnrolledError):
        resolver(issuer.did, "ml-dsa-65", kid_of(attacker))
    assert resolver(Identity.generate().did, "ml-dsa-65", kid_of(enrolled)) is None
    assert resolver(issuer.did, "ml-dsa-65", kid_of(enrolled)) == bytes(enrolled.public_key_bytes())

    forged = _issue(issuer, attacker)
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
        assert res.pq_verified is None
        assert res.ok is (policy == "auto"), policy
        assert store.get(issuer.did) is None, policy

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


def test_the_helper_still_allows_trust_on_first_use_for_an_unknown_issuer() -> None:
    require_pq()
    known, stranger = Identity.generate(), Identity.generate()
    known_key, stranger_key = pq_signer(), pq_signer()
    resolver = pq_issuer_key_resolver({known.did: [pub_of(known_key)]})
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
    assert res.pq_verified is None
    pinned = store.get(stranger.did)
    assert pinned is not None and pinned.kid == kid_of(stranger_key)


def test_a_caller_marked_resolver_is_honoured() -> None:
    require_pq()
    issuer, enrolled, attacker = Identity.generate(), pq_signer(), pq_signer()

    def resolve(issuer_did: str, alg: str, kid: str) -> bytes | None:
        if issuer_did != issuer.did:
            return None
        if kid == kid_of(enrolled):
            return bytes(enrolled.public_key_bytes())
        raise PQKeyNotEnrolledError(kid)

    setattr(resolve, PQ_ISSUER_AWARE_MARKER, True)
    res = verify_receipt(
        _issue(issuer, attacker),
        pq_policy="pq-required",
        pq_key_resolver=resolve,
        pq_trust_inline_pub=True,
    )
    assert (res.ok, res.pq_reason) == (False, "key-untrusted")


@pytest.mark.parametrize("marker", [1, "yes", object()])
def test_only_true_counts_as_the_marker(marker: object) -> None:
    require_pq()
    issuer, enrolled = Identity.generate(), pq_signer()
    bare = _bare(issuer, enrolled)
    setattr(bare, PQ_ISSUER_AWARE_MARKER, marker)
    with pytest.raises(ValueError, match="issuer-aware"):
        verify_receipt(_issue(issuer, enrolled), pq_key_resolver=bare, pq_trust_inline_pub=True)


# ── 3. what does not change ──────────────────────────────────────────────────


def test_trust_on_first_use_without_a_resolver_is_unchanged() -> None:
    require_pq()
    issuer, key = Identity.generate(), pq_signer()
    store = _store()
    res = verify_receipt(
        _issue(issuer, key),
        pq_policy="pq-required",
        pq_binding_store=store,
        pq_trust_inline_pub=True,
        pq_pin_new=True,
    )
    assert res.ok and (res.pq_status, res.pq_key_source) == ("verified", "inline")
    assert res.pq_verified is None
    pinned = store.get(issuer.did)
    assert pinned is not None and pinned.kid == kid_of(key)
    # The pin then guards repeat use: another key for the same issuer is refused.
    later = verify_receipt(
        _issue(issuer, pq_signer()),
        pq_policy="pq-required",
        pq_binding_store=store,
        pq_trust_inline_pub=True,
    )
    assert (later.ok, later.pq_reason) == (False, "binding-mismatch")


def test_the_default_path_is_unchanged() -> None:
    """A bare resolver without trust on first use: same verdicts as before."""
    require_pq()
    issuer, enrolled, attacker = Identity.generate(), pq_signer(), pq_signer()
    bare = _bare(issuer, enrolled)
    forged = _issue(issuer, attacker)
    auto = verify_receipt(forged, pq_key_resolver=bare)
    assert auto.ok and (auto.pq_status, auto.pq_reason) == ("not-checked", "key-untrusted")
    required = verify_receipt(forged, pq_policy="pq-required", pq_key_resolver=bare)
    assert (required.ok, required.pq_reason) == (False, "key-untrusted")
    genuine = verify_receipt(
        _issue(issuer, enrolled), pq_policy="pq-required", pq_key_resolver=bare
    )
    assert genuine.ok and genuine.pq_key_source == "resolver"


# ── 4. the helper's input ────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("trusted", "error"),
    [
        ([], TypeError),
        ({"did:key:z6Mk-not-a-key": []}, ValueError),
        ({"did:example:alice": []}, ValueError),
        ({42: []}, ValueError),
        ({"x" * 300: []}, ValueError),
    ],
)
def test_the_helper_rejects_a_malformed_map(trusted: Any, error: type[Exception]) -> None:
    require_pq()
    with pytest.raises(error):
        pq_issuer_key_resolver(trusted)


def test_the_helper_rejects_malformed_keys() -> None:
    require_pq()
    from sm_signing import SigAlg, load_signer, multikey_encode

    did = Identity.generate().did
    ed = load_signer(SigAlg.ED25519, bytes(32))
    with pytest.raises(TypeError):
        pq_issuer_key_resolver({did: "z-not-a-list"})
    with pytest.raises(ValueError, match="not an ML-DSA public key"):
        pq_issuer_key_resolver({did: [multikey_encode(ed.alg, ed.public_key_bytes())]})
    with pytest.raises(ValueError, match="not a multibase"):
        pq_issuer_key_resolver({did: ["zzzz"]})
    with pytest.raises(ValueError, match="not a multibase"):
        pq_issuer_key_resolver({did: [b"bytes"]})  # type: ignore[list-item]
    with pytest.raises(ValueError, match="more than"):
        pq_issuer_key_resolver({did: [pub_of(pq_signer())] * (_pq.MAX_KEYS_PER_ISSUER + 1)})


def test_a_key_listed_for_another_issuer_is_not_this_issuers_key() -> None:
    require_pq()
    a, b, key = Identity.generate(), Identity.generate(), pq_signer()
    resolver = pq_issuer_key_resolver({a.did: [pub_of(key)]})
    res = verify_receipt(_issue(b, key), pq_policy="pq-required", pq_key_resolver=resolver)
    assert (res.ok, res.pq_reason) == (False, "key-untrusted")
