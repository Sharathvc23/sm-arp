"""The conformance harness applies the post-quantum policy everywhere the library
does, and returns a verdict for any input.

Spec: ``spec/arp/0.1/pq-signatures.md`` §5.1, §5.5, §5.6, §6.3;
``spec/arp/0.1/conformance.md`` §2.1. The hostile-input tests need no ``pq``
extra; the others skip without it (fail with ``SM_ARP_REQUIRE_PQ=1``).
"""

from __future__ import annotations

import copy
import math
from typing import Any

import base58
import pytest

from conformance.arp import MAX_DID_KEY_CHARS, verify_receipt, verify_reversal
from sm_arp import Identity, build_action, issue_receipt
from sm_arp.tests.pq_support import (
    flip_pq_signature,
    forge,
    kid_of,
    pq_signer,
    require_pq,
    resolver_for,
)


def _issue(issuer: Identity, pq: Any = None, **kw: Any) -> dict[str, Any]:
    kw.setdefault("action", build_action(category="message_sent", human_summary="Sent it."))
    return issue_receipt(
        issuer,
        principal_did=issuer.did,
        issued_at=kw.pop("issued_at", "2026-12-01T10:00:00Z"),
        pq_signer=pq,
        **kw,
    )


def _reversal_of(original: dict[str, Any], issuer: Identity, pq: Any) -> dict[str, Any]:
    undo = build_action(category="message_sent", human_summary="Undone.", outcome="reversed")
    undo["reversal_of_receipt_id"] = original["receipt_id"]
    return _issue(issuer, pq, action=undo, issued_at="2026-12-01T11:00:00Z")


def _store() -> Any:
    from sm_signing import InMemoryBindingStore

    return InMemoryBindingStore()


# ── hostile input: a verdict, never an exception ─────────────────────────────


@pytest.mark.parametrize(
    "poison",
    [math.nan, math.inf, 2**64 * 10**300, "\ud800"],
    ids=["nan", "infinity", "huge-int", "lone-surrogate"],
)
def test_values_that_are_not_json_are_rejections(poison: Any) -> None:
    issuer = Identity.generate()
    r = _issue(issuer)
    r["action"]["machine_payload"] = {"x": poison}
    res = verify_receipt(r)
    assert res.ok is False and res.stage in ("schema", "signature")


@pytest.mark.parametrize("inside_container", [False, True])
def test_deep_nesting_is_a_rejection(inside_container: bool) -> None:
    issuer = Identity.generate()
    r = _issue(issuer)
    deep: Any = "x"
    for _ in range(3_000):
        deep = [deep]
    if inside_container:
        r["extensions"] = {"stellarminds.ai.hybrid_signatures": {"v": 1, "signatures": deep}}
    else:
        r["action"]["machine_payload"] = {"deep": deep}
    for policy in ("classical", "auto", "pq-required"):
        res = verify_receipt(r, pq_policy=policy)
        assert res.ok is False, policy


def test_an_overlong_issuer_did_is_not_decoded(monkeypatch: pytest.MonkeyPatch) -> None:
    r = _issue(Identity.generate())

    def never(*_: Any, **__: Any) -> bytes:
        raise AssertionError("an over-long issuer_did was decoded")

    monkeypatch.setattr(base58, "b58decode", never)
    r["issuer_did"] = "did:key:z" + "6" * 100_000
    res = verify_receipt(r, mode="tolerant")
    assert res.ok is False and res.stage in ("schema", "signature")
    from conformance.arp import verify_signature

    direct = verify_signature(r)
    assert (direct.ok, direct.stage) == (False, "signature")
    assert str(MAX_DID_KEY_CHARS) in direct.detail


def test_another_spelling_of_the_issuer_is_rejected() -> None:
    issuer = Identity.generate()
    r = _issue(issuer)
    for suffix in ("\n", " "):
        aliased = forge(
            r, issuer, lambda x, s=suffix: x.__setitem__("issuer_did", x["issuer_did"] + s)
        )
        assert verify_receipt(aliased, mode="tolerant").ok is False, repr(suffix)


# ── the original of a reversal gets the same policy (§5.5) ───────────────────


def test_the_original_of_a_reversal_is_checked_under_the_same_policy() -> None:
    require_pq()
    issuer = Identity.generate()
    pq = pq_signer()
    trusted = resolver_for((issuer, pq))
    classical_original = _issue(issuer)
    hybrid_original = _issue(issuer, pq)
    tampered_original = forge(hybrid_original, issuer, flip_pq_signature)

    def run(original: dict[str, Any], policy: str) -> Any:
        reversal = _reversal_of(original, issuer, pq)
        held = {original["receipt_id"]: original}
        kw: dict[str, Any] = {"pq_policy": policy, "pq_key_resolver": trusted}
        full = verify_receipt(reversal, originals=held, **kw)
        alone = verify_reversal(reversal, held, **kw)
        assert (full.ok, full.stage) == (alone.ok, "reversal" if not alone.ok else "accepted")
        return full

    assert run(classical_original, "auto").ok
    assert run(classical_original, "pq-required").stage == "reversal"
    for policy in ("auto", "pq-required"):
        assert run(tampered_original, policy).stage == "reversal"
        assert run(hybrid_original, policy).ok
    # `classical` does not look at the original's container either.
    assert run(tampered_original, "classical").ok


# ── a key is trusted for one issuer; pins are written last (§5.1, §6.3) ──────


def test_a_key_trusted_for_another_issuer_does_not_verify() -> None:
    require_pq()
    a, b = Identity.generate(), Identity.generate()
    pq_a, pq_b = pq_signer(), pq_signer()
    forged = _issue(b, pq_a)
    both = resolver_for((a, pq_a), (b, pq_b))
    for policy in ("auto", "pq-required"):
        res = verify_receipt(forged, pq_policy=policy, pq_key_resolver=both)
        assert (res.ok, res.pq_reason) == (False, "kid-mismatch"), policy
    only_a = resolver_for((a, pq_a), exact=True)
    assert not verify_receipt(forged, pq_policy="pq-required", pq_key_resolver=only_a).ok
    auto = verify_receipt(forged, pq_key_resolver=only_a)
    assert auto.ok and (auto.pq_status, auto.pq_reason) == ("not-checked", "key-untrusted")


def test_pins_are_written_only_for_an_accepted_receipt_and_a_trusted_key() -> None:
    require_pq()
    from datetime import UTC, datetime

    issuer = Identity.generate()
    pq, forger = pq_signer(), pq_signer()
    trusted = resolver_for((issuer, pq))
    stale = _issue(issuer, pq, issued_at="2020-01-01T00:00:00Z")
    now = datetime(2026, 12, 1, 10, tzinfo=UTC)

    store = _store()
    kw: dict[str, Any] = {"pq_key_resolver": trusted, "pq_binding_store": store}
    assert verify_receipt(stale, now=now, pq_pin_new=True, **kw).stage == "freshness"
    assert store.get(issuer.did) is None
    # A forged receipt with the forger's key inline pins nothing under `auto`.
    forged = _issue(issuer, forger)
    assert verify_receipt(forged, pq_binding_store=store, pq_pin_new=True).ok
    assert store.get(issuer.did) is None
    # The genuine receipt, verified under the resolver's key, pins that key.
    assert verify_receipt(_issue(issuer, pq), pq_pin_new=True, **kw).ok
    pinned = store.get(issuer.did)
    assert pinned is not None and pinned.kid == kid_of(pq)
    # With explicit trust on first use, an inline key is pinned.
    tofu = _store()
    assert verify_receipt(
        forged, pq_binding_store=tofu, pq_pin_new=True, pq_trust_inline_pub=True
    ).ok
    assert tofu.get(issuer.did) is not None


def test_switches_that_could_do_nothing_are_refused() -> None:
    r = _issue(Identity.generate())
    for kw in ({"pq_trust_inline_pub": True}, {"pq_pin_new": True, "pq_binding_store": object()}):
        with pytest.raises((ValueError, TypeError)):
            verify_receipt(r, pq_policy="classical", **kw)
    with pytest.raises(TypeError):
        verify_receipt(r, pq_key_resolver="not callable")  # type: ignore[arg-type]
    assert verify_receipt(copy.deepcopy(r)).ok
