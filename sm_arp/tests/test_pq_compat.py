"""Hybrid receipts and everything that was already there: the 0.4.0 verifier,
strict structure, the hash chain, the logs, witnesses, reversals, the authority
chain, and key binding.

Spec: ``spec/arp/0.1/pq-signatures.md`` §2 (compatibility), §6.3-§6.4 (binding),
§7 (unchanged parts of ARP). Needs the ``pq`` extra (see ``pq_support``).

Assumptions checked here: the extension changes no canonical byte of a receipt
that does not use it, a hybrid receipt is an ordinary receipt to code that
predates the extension, and the policy given for a receipt also governs the
receipts its verdict depends on. The three ways to get a wrong answer without
an exception: a referenced grant or original authenticated more weakly than the
receipt itself (``test_*_under_the_same_policy``); a binding store that is
written to by a verification that was not asked to pin, pins a key it never
verified, or is consulted under ``classical`` (``test_binding_store_*``); a chain
link or witness payload that moves when a container is present
(``test_hash_chain_*``, ``test_witnesses_*``).

``pq-required`` needs a key the verifier trusts, so these tests hand it the
issuers' ML-DSA keys through a resolver (``resolver_for``).
"""

from __future__ import annotations

import base64
import copy
import hashlib
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

import jcs
import pytest
from cryptography.exceptions import InvalidSignature

from sm_arp import (
    KNOWN_TOP_LEVEL_MEMBERS,
    PQ_EXTENSION_KEY,
    AppendRefused,
    Identity,
    IssuerLog,
    build_action,
    canonical_bytes,
    chain_link,
    issue_receipt,
    pq_issuer_key_resolver,
    pq_signing_input,
    pubkey_from_did,
    verify_authority_chain,
    verify_direct_grant,
    verify_hash_chain,
    verify_receipt,
    verify_reversal,
)
from sm_arp.tests import verifier_0_4_0 as old
from sm_arp.tests.pq_support import (
    REPO_ROOT,
    container,
    flip_pq_signature,
    forge,
    kid_of,
    pin,
    pq_signer,
    require_pq,
    resign,
    resolver_for,
)
from sm_arp.vrp import cosign_receipt, is_corroborated

if TYPE_CHECKING:
    from sm_signing import Signer


@pytest.fixture(scope="module", autouse=True)
def _needs_pq() -> None:
    require_pq()


@pytest.fixture(scope="module")
def issuer(_needs_pq: None) -> Identity:
    return Identity.generate()


@pytest.fixture(scope="module")
def pq(_needs_pq: None) -> Signer:
    return pq_signer()


def _action(summary: str = "Sent the meeting notes.", **kw: Any) -> dict[str, Any]:
    return build_action(category="message_sent", human_summary=summary, **kw)


def _issue(issuer: Identity, pq: Signer | Sequence[Signer] | None, **kw: Any) -> dict[str, Any]:
    kw.setdefault("action", _action())
    return issue_receipt(issuer, principal_did=issuer.did, pq_signer=pq, **kw)


# ── the verifier that predates the extension ────────────────────────────────


def test_hybrid_receipts_verify_under_the_0_4_0_verifier(issuer: Identity, pq: Signer) -> None:
    """The compatibility claim, proved against a frozen copy of the released
    0.4.0 code path and against a from-scratch Ed25519-over-JCS check."""
    receipts = [
        _issue(issuer, pq),
        _issue(issuer, pq, include_pq_pub=False),
        _issue(issuer, [pq_signer("ml-dsa-44"), pq_signer("ml-dsa-87")]),
        _issue(issuer, pq, extensions={"acme.example.workflow-id": "WF-1"}),
        _issue(issuer, pq, evidence={"external_refs": ["REF-1"]}),
    ]
    for r in receipts:
        for mode in ("strict", "tolerant"):
            res = old.verify_receipt_0_4_0(r, mode=mode)
            assert res.ok and res.stage == "accepted", res
        # §6.1-§6.3 with nothing but JCS and Ed25519: drop `signature`, canonicalize.
        body = {k: v for k, v in r.items() if k != "signature"}
        pubkey_from_did(r["issuer_did"]).verify(
            base64.b64decode(r["signature"], validate=True), jcs.canonicalize(body)
        )
        # The old and the current canonical bytes and chain link are the same bytes.
        for include in (False, True):
            assert old.canonical_bytes(r, include_signature=include) == canonical_bytes(
                r, include_signature=include
            )
        assert old.chain_link(r) == chain_link(r)


def test_the_0_4_0_verifier_still_rejects_a_changed_hybrid_receipt(
    issuer: Identity, pq: Signer
) -> None:
    r = _issue(issuer, pq)
    tampered = copy.deepcopy(r)
    flip_pq_signature(tampered)
    assert old.verify_receipt_0_4_0(tampered).stage == "signature"
    stripped = copy.deepcopy(r)
    del stripped["extensions"]
    assert old.verify_receipt_0_4_0(stripped).stage == "signature"
    body = {k: v for k, v in tampered.items() if k != "signature"}
    with pytest.raises(InvalidSignature):
        pubkey_from_did(r["issuer_did"]).verify(
            base64.b64decode(r["signature"]), jcs.canonicalize(body)
        )
    # What it cannot see: a forgery re-signed with the Ed25519 key.
    assert old.verify_receipt_0_4_0(forge(r, issuer, flip_pq_signature)).ok


def test_strict_structure_is_unchanged(issuer: Identity, pq: Signer) -> None:
    assert KNOWN_TOP_LEVEL_MEMBERS == old.KNOWN_TOP_LEVEL_MEMBERS  # no new top-level member
    r = _issue(issuer, pq)
    assert set(r) <= KNOWN_TOP_LEVEL_MEMBERS
    assert verify_receipt(r, mode="strict").ok and verify_receipt(r, mode="tolerant").ok
    # A hybrid receipt gets no exemption from the strict checks.
    extra = copy.deepcopy(r)
    extra["pq_signature"] = "top-level members are still not allowed"
    assert verify_receipt(extra, mode="strict").stage == "structure"
    unknown_category = _issue(
        issuer, pq, action=build_action(category="teleported", human_summary="x")
    )
    assert verify_receipt(unknown_category, mode="strict").stage == "structure"
    assert verify_receipt(unknown_category, mode="tolerant").pq_status == "verified"


def test_hybrid_receipts_pass_the_unchanged_receipt_schema(issuer: Identity, pq: Signer) -> None:
    """The receipt schema did not change and still validates a hybrid receipt. The
    extension value has a schema of its own, which the receipt schema does not
    reference (``conformance/arp/test_arp_v01_pq.py`` exercises that one)."""
    from conformance.arp import validate_schema

    for r in (_issue(issuer, pq), _issue(issuer, pq, include_pq_pub=False)):
        assert validate_schema(r).ok
    malformed = _issue(issuer, None, extensions={PQ_EXTENSION_KEY: {"v": 1, "signatures": []}})
    assert validate_schema(malformed).ok  # an arp/0.1 verifier does not fail on an extension
    schema_dir = REPO_ROOT / "schema" / "arp" / "0.1"
    assert (schema_dir / "pq-signatures.schema.json").is_file()
    for name in ("receipt.schema.json", "common.schema.json"):
        assert "pq-signatures" not in (schema_dir / name).read_text(encoding="utf-8")


# ── hash chain and logs ─────────────────────────────────────────────────────


def test_hash_chain_over_hybrid_receipts(issuer: Identity, pq: Signer) -> None:
    r1 = _issue(issuer, pq)
    r2 = _issue(issuer, pq, previous_receipt_hash=chain_link(r1))
    r3 = _issue(issuer, None, previous_receipt_hash=chain_link(r2))  # a legacy link in between
    r4 = _issue(issuer, pq, previous_receipt_hash=chain_link(r3), include_pq_pub=False)
    assert verify_receipt(r1, prior=None, check_chain=True).ok
    for prior, r in ((r1, r2), (r2, r3), (r3, r4)):
        res = verify_receipt(r, prior=prior, check_chain=True)
        assert res.ok, res
        assert old.verify_receipt_0_4_0(r, prior=prior, check_chain=True).ok
    assert verify_receipt(
        r2,
        prior=r1,
        check_chain=True,
        pq_policy="pq-required",
        pq_key_resolver=resolver_for((issuer, pq)),
    ).ok
    # §6.4 unchanged: the link is the SHA-256 of the JCS bytes including `signature`,
    # so it covers the container, and the post-quantum signatures with it.
    assert chain_link(r1) == "sha256:" + hashlib.sha256(jcs.canonicalize(r1)).hexdigest()
    forged_prior = forge(r1, issuer, flip_pq_signature)
    assert chain_link(forged_prior) != chain_link(r1)
    res = verify_hash_chain(r2, forged_prior)
    assert (res.ok, res.stage) == (False, "hash_chain")
    assert verify_receipt(r2, prior=forged_prior, check_chain=True).stage == "hash_chain"


def test_issuer_log_holds_a_hybrid_chain(issuer: Identity, pq: Signer, tmp_path: Path) -> None:
    log = IssuerLog(tmp_path / "log.sqlite")
    r1 = _issue(issuer, pq)
    r2 = _issue(issuer, pq, previous_receipt_hash=chain_link(r1))
    assert log.append(r1) == chain_link(r1)
    assert log.append(r2) == chain_link(r2)
    assert log.append(r2) == chain_link(r2)  # idempotent
    assert log.get(r1["receipt_id"]) == r1
    # ML-DSA signing is randomized: issuing "the same" receipt again gives other
    # bytes. The log treats that as what it is, a rewrite.
    again = _issue(
        issuer,
        pq,
        action=copy.deepcopy(r1["action"]),
        receipt_id=r1["receipt_id"],
        issued_at=r1["issued_at"],
    )
    assert again["signature"] != r1["signature"]
    with pytest.raises(AppendRefused) as refused:
        log.append(again)
    assert refused.value.reason == "rewrite"
    assert log.count() == 2


# ── witnesses stay detached ─────────────────────────────────────────────────


def test_witnesses_detach_from_both_signatures(issuer: Identity, pq: Signer) -> None:
    counterparty = Identity.generate()
    r = _issue(
        issuer,
        pq,
        action=_action(counterparty_did=counterparty.did),
        evidence={"external_refs": ["REF-7"]},
    )
    link, ed_input, pq_input = (
        chain_link(r),
        canonical_bytes(r, include_signature=False),
        pq_signing_input(r),
    )
    witnessed = copy.deepcopy(r)
    witnessed["evidence"]["witness_signatures"] = [
        cosign_receipt(witnessed, signing_key_bytes=counterparty.sk_bytes)
    ]
    # A witness appended after issuance moves none of the three commitments.
    assert chain_link(witnessed) == link
    assert canonical_bytes(witnessed, include_signature=False) == ed_input
    assert pq_signing_input(witnessed) == pq_input
    trusted = resolver_for((issuer, pq))
    res = verify_receipt(witnessed, pq_policy="pq-required", pq_key_resolver=trusted)
    assert res.ok and res.pq_status == "verified"
    assert is_corroborated(witnessed) is True
    # The witness signed the body that includes the container.
    assert container(r)["signatures"][0]["sig"].encode() in ed_input
    # Tampering a witness breaks only that witness.
    witnessed["evidence"]["witness_signatures"][0]["signature"] = base64.b64encode(
        bytes(64)
    ).decode()
    assert verify_receipt(witnessed, pq_policy="pq-required", pq_key_resolver=trusted).ok
    assert is_corroborated(witnessed) is False
    # A receipt whose evidence is only witnesses canonicalizes without `evidence`.
    bare = _issue(issuer, pq)
    only_witnesses = copy.deepcopy(bare)
    only_witnesses["evidence"] = {
        "witness_signatures": [cosign_receipt(bare, signing_key_bytes=counterparty.sk_bytes)]
    }
    assert pq_signing_input(only_witnesses) == pq_signing_input(bare)
    assert verify_receipt(only_witnesses, pq_policy="pq-required", pq_key_resolver=trusted).ok


# ── receipts a verdict depends on: same policy ──────────────────────────────


def _reversal_of(issuer: Identity, pq: Signer | None, original: dict[str, Any]) -> dict[str, Any]:
    action = _action("Recalled the meeting notes.", outcome="reversed")
    action["reversal_of_receipt_id"] = original["receipt_id"]
    return _issue(issuer, pq, action=action)


def test_reversal_original_is_authenticated_under_the_same_policy(
    issuer: Identity, pq: Signer
) -> None:
    original = _issue(issuer, pq)
    reversal = _reversal_of(issuer, pq, original)
    held = {original["receipt_id"]: original}
    trusted = resolver_for((issuer, pq))
    for policy in ("classical", "auto", "pq-required"):
        assert verify_receipt(
            reversal, originals=held, pq_policy=policy, pq_key_resolver=trusted
        ).ok
    # An original forged with the Ed25519 key only.
    forged = {original["receipt_id"]: forge(original, issuer, flip_pq_signature)}
    assert verify_receipt(reversal, originals=forged, pq_policy="classical").ok
    for policy in ("auto", "pq-required"):
        res = verify_receipt(reversal, originals=forged, pq_policy=policy, pq_key_resolver=trusted)
        assert (res.ok, res.stage) == (False, "reversal"), res
        assert res.pq_status == "verified"  # the reversal's own signatures are fine
        assert not verify_reversal(reversal, forged, pq_policy=policy, pq_key_resolver=trusted).ok
    # A legacy original proves nothing to a verifier that requires post-quantum.
    legacy = _issue(issuer, None)
    legacy_reversal = _reversal_of(issuer, pq, legacy)
    held = {legacy["receipt_id"]: legacy}
    assert verify_receipt(legacy_reversal, originals=held, pq_policy="auto").ok
    res = verify_receipt(
        legacy_reversal, originals=held, pq_policy="pq-required", pq_key_resolver=trusted
    )
    assert (res.ok, res.stage) == (False, "reversal")
    # Neither does an original whose key only the original itself vouches for:
    # a forger of the Ed25519 key can make one with a key of its own. A verifier
    # whose resolver is a bare lookup has no key for that `kid`.
    lookup = resolver_for((issuer, pq), exact=True)
    self_vouched = _issue(issuer, pq_signer())
    reversal_of_it = _reversal_of(issuer, pq, self_vouched)
    held = {self_vouched["receipt_id"]: self_vouched}
    assert verify_receipt(reversal_of_it, originals=held, pq_key_resolver=lookup).ok  # auto
    res = verify_receipt(
        reversal_of_it, originals=held, pq_policy="pq-required", pq_key_resolver=lookup
    )
    assert (res.ok, res.stage) == (False, "reversal")
    assert "pub" in res.detail and res.pq_status == "verified"
    assert [(d.role, d.pq_status, d.pq_reason) for d in res.pq_dependencies] == [
        ("original", "not-checked", "key-untrusted")
    ]
    # `pq_trust_inline_pub` reaches the original too: with an issuer-aware
    # resolver that holds no key for this issuer (trust on first use) ...
    assert verify_receipt(
        reversal_of_it,
        originals=held,
        pq_policy="pq-required",
        pq_key_resolver=pq_issuer_key_resolver({}),
        pq_trust_inline_pub=True,
    ).ok
    # ... while a bare lookup cannot be combined with it at all.
    with pytest.raises(ValueError, match="pq_issuer_key_resolver"):
        verify_receipt(
            reversal_of_it,
            originals=held,
            pq_policy="pq-required",
            pq_key_resolver=lookup,
            pq_trust_inline_pub=True,
        )
    # The reference resolver knows the issuer's key and is asked about another
    # one: the original fails outright, under `auto` as well.
    for policy in ("auto", "pq-required"):
        res = verify_receipt(
            reversal_of_it, originals=held, pq_policy=policy, pq_key_resolver=trusted
        )
        assert (res.ok, res.stage) == (False, "reversal"), policy
        assert [(d.pq_status, d.pq_reason) for d in res.pq_dependencies] == [
            ("failed", "kid-mismatch")
        ]


def _grant_and_action(
    principal: Identity,
    principal_pq: Signer | None,
    agent: Identity,
    agent_pq: Signer | None,
) -> tuple[dict[str, Any], dict[str, Any]]:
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
        pq_signer=agent_pq,
    )
    return grant, action


def test_authority_grant_is_authenticated_under_the_same_policy(pq: Signer) -> None:
    principal, agent, principal_pq = Identity.generate(), Identity.generate(), pq_signer()
    grant, action = _grant_and_action(principal, principal_pq, agent, pq)
    grants = {grant["receipt_id"]: grant}
    trusted = resolver_for((agent, pq), (principal, principal_pq))
    for policy in ("classical", "auto", "pq-required"):
        res = verify_receipt(action, grants=grants, pq_policy=policy, pq_key_resolver=trusted)
        assert res.ok, res
        assert verify_authority_chain(action, grants, pq_policy=policy, pq_key_resolver=trusted).ok
    # A grant forged with the principal's Ed25519 key only: this is how an
    # Ed25519 forger would authorize an agent of its own.
    forged = {grant["receipt_id"]: forge(grant, principal, flip_pq_signature)}
    assert verify_receipt(action, grants=forged, pq_policy="classical").ok
    for policy in ("auto", "pq-required"):
        res = verify_receipt(action, grants=forged, pq_policy=policy, pq_key_resolver=trusted)
        assert (res.ok, res.stage) == (False, "authority_chain"), res
    # A legacy grant: fine for `auto`, nothing for `pq-required`.
    legacy_grant, legacy_action = _grant_and_action(principal, None, agent, pq)
    legacy = {legacy_grant["receipt_id"]: legacy_grant}
    assert verify_receipt(legacy_action, grants=legacy, pq_policy="auto").ok
    res = verify_receipt(
        legacy_action, grants=legacy, pq_policy="pq-required", pq_key_resolver=trusted
    )
    assert (res.ok, res.stage) == (False, "authority_chain")
    assert res.classical_ok is True and res.pq_status == "verified"
    # A verifier that trusts the agent's key but has none for the principal: the
    # grant carries a key of its own, which authorizes nothing under `pq-required`.
    res = verify_receipt(
        action, grants=grants, pq_policy="pq-required", pq_key_resolver=resolver_for((agent, pq))
    )
    assert (res.ok, res.stage) == (False, "authority_chain")
    assert (res.pq_status, res.pq_key_source) == ("verified", "resolver")  # the action's own
    assert not verify_authority_chain(
        action, grants, pq_policy="pq-required", pq_key_resolver=resolver_for((agent, pq))
    ).ok


def test_direct_grant_under_each_policy(pq: Signer) -> None:
    principal, agent, principal_pq = Identity.generate(), Identity.generate(), pq_signer()
    at = datetime(2026, 12, 3, tzinfo=UTC)
    grant, action = _grant_and_action(principal, principal_pq, agent, pq)
    trusted = resolver_for((agent, pq), (principal, principal_pq))
    res = verify_direct_grant(
        action, grant, at=at, pq_policy="pq-required", pq_key_resolver=trusted
    )
    assert res.ok and (res.classical_ok, res.pq_status) == (True, "verified")
    assert res.pq_key_source == "resolver"
    default = verify_direct_grant(action, grant, at=at)
    assert default.ok and (default.pq_status, default.pq_key_source) == ("verified", "inline")
    assert verify_direct_grant(action, grant, at=at, pq_policy="classical").ok
    # Without a key of the verifier's own, `pq-required` stops at the grant.
    res = verify_direct_grant(action, grant, at=at, pq_policy="pq-required")
    assert (res.ok, res.stage, res.pq_reason) == (False, "pq_signature", "key-untrusted")
    opted_in = verify_direct_grant(
        action, grant, at=at, pq_policy="pq-required", pq_trust_inline_pub=True
    )
    assert opted_in.ok and opted_in.pq_key_source == "inline"
    forged_grant = forge(grant, principal, flip_pq_signature)
    res = verify_direct_grant(action, forged_grant, at=at)
    assert (res.ok, res.stage, res.pq_reason) == (False, "pq_signature", "bad-signature")
    legacy_grant, legacy_action = _grant_and_action(principal, None, agent, None)
    plain = verify_direct_grant(legacy_action, legacy_grant, at=at)
    assert plain.ok and plain.pq_status == "not-checked" and plain.pq_verified is None
    res = verify_direct_grant(legacy_action, legacy_grant, at=at, pq_policy="pq-required")
    assert (res.ok, res.stage, res.pq_reason) == (False, "pq_signature", "no-container")


# ── key binding (a store of pinned keys) ────────────────────────────────────


def test_binding_store_is_only_read_unless_asked_to_pin(issuer: Identity, pq: Signer) -> None:
    from sm_signing import InMemoryBindingStore

    r = _issue(issuer, pq)
    trusted = resolver_for((issuer, pq))
    store = InMemoryBindingStore()
    # Verification reads the store. Accepting a receipt, under any policy and with
    # any source for the key, pins nothing.
    assert verify_receipt(r, pq_policy="classical", pq_binding_store=store).ok
    assert verify_receipt(r, pq_binding_store=store).ok
    assert verify_receipt(r, pq_binding_store=store, pq_key_resolver=trusted).ok
    assert verify_receipt(
        r, pq_policy="pq-required", pq_binding_store=store, pq_key_resolver=trusted
    ).ok
    assert verify_receipt(
        r, pq_policy="pq-required", pq_binding_store=store, pq_trust_inline_pub=True
    ).ok
    assert store.get(issuer.did) is None
    # A store with no pin for the issuer changes no verdict.
    unpinned = verify_receipt(r, pq_binding_store=store)
    assert (unpinned.pq_key_source, unpinned.pq_pin_required) == ("inline", False)

    # With `pq_pin_new`: not under `classical`, where asking for it is an error
    # (nothing could be pinned), never from a receipt that is rejected, never a
    # key that was not verified.
    with pytest.raises(ValueError, match="no effect under pq_policy='classical'"):
        verify_receipt(r, pq_policy="classical", pq_binding_store=store, pq_pin_new=True)
    forged = forge(r, issuer, flip_pq_signature)
    assert not verify_receipt(forged, pq_binding_store=store, pq_pin_new=True).ok
    broken = copy.deepcopy(r)
    broken["action"]["human_summary"] = "changed"
    assert verify_receipt(broken, pq_binding_store=store, pq_pin_new=True).stage == "signature"
    no_key = _issue(issuer, pq, include_pq_pub=False)
    unchecked = verify_receipt(no_key, pq_binding_store=store, pq_pin_new=True)
    assert unchecked.ok and unchecked.pq_status == "not-checked"
    # Under `pq-required` a key only the receipt vouches for is not pinned either.
    assert not verify_receipt(
        r, pq_policy="pq-required", pq_binding_store=store, pq_pin_new=True
    ).ok
    assert store.get(issuer.did) is None

    # An accepted receipt whose signature verified, when asked: pinned to the
    # Ed25519 identity, with the key itself recorded.
    enrolled = verify_receipt(
        r, pq_policy="pq-required", pq_binding_store=store, pq_key_resolver=trusted, pq_pin_new=True
    )
    assert enrolled.ok and enrolled.pq_key_source == "resolver"
    pinned = store.get(issuer.did)
    assert pinned is not None and (str(pinned.alg), pinned.kid) == ("ml-dsa-65", kid_of(pq))
    assert pinned.pub == r["extensions"][PQ_EXTENSION_KEY]["signatures"][0]["pub"]
    # Afterwards another key for that identity is refused, a rotation included,
    # whatever vouches for it.
    rotated_key = pq_signer()
    rotated = _issue(issuer, rotated_key)
    for policy in ("auto", "pq-required"):
        for resolver in (None, resolver_for((issuer, rotated_key))):
            res = verify_receipt(
                rotated, pq_policy=policy, pq_binding_store=store, pq_key_resolver=resolver
            )
            assert (res.ok, res.stage, res.pq_reason) == (False, "pq_signature", "binding-mismatch")
            assert res.pq_pin_required is True
    assert verify_receipt(rotated, pq_policy="classical", pq_binding_store=store).ok
    still = store.get(issuer.did)
    assert still is not None and still.kid == kid_of(pq)
    # The pin recorded the key, so it is the key source for the small form.
    by_pin = verify_receipt(no_key, pq_policy="pq-required", pq_binding_store=store)
    assert by_pin.ok and (by_pin.pq_status, by_pin.pq_key_source) == ("verified", "pinned")


def test_binding_store_covers_the_grant_issuer_too(pq: Signer) -> None:
    from sm_signing import InMemoryBindingStore

    principal, agent, principal_pq = Identity.generate(), Identity.generate(), pq_signer()
    grant, action = _grant_and_action(principal, principal_pq, agent, pq)
    grants = {grant["receipt_id"]: grant}
    # The store is looked up under each receipt's own issuer: the agent for the
    # action, the principal for the grant.
    store = InMemoryBindingStore()
    pin(store, agent, pq)
    res = verify_receipt(action, grants=grants, pq_policy="pq-required", pq_binding_store=store)
    assert (res.ok, res.stage) == (False, "authority_chain")  # no key for the principal
    assert (res.pq_status, res.pq_key_source) == ("verified", "pinned")
    pin(store, principal, principal_pq)
    assert verify_receipt(action, grants=grants, pq_policy="pq-required", pq_binding_store=store).ok
    # `pq_pin_new` enrols both issuers in one verification.
    fresh = InMemoryBindingStore()
    assert verify_receipt(
        action,
        grants=grants,
        pq_policy="pq-required",
        pq_binding_store=fresh,
        pq_key_resolver=resolver_for((agent, pq), (principal, principal_pq)),
        pq_pin_new=True,
    ).ok
    agent_pin, principal_pin = fresh.get(agent.did), fresh.get(principal.did)
    assert agent_pin is not None and agent_pin.kid == kid_of(pq)
    assert principal_pin is not None and principal_pin.kid == kid_of(principal_pq)
    # A later grant "from the principal" under another ML-DSA key is refused,
    # under `auto` as well.
    other_grant, other_action = _grant_and_action(principal, pq_signer(), agent, pq)
    for policy in ("auto", "pq-required"):
        res = verify_receipt(
            other_action,
            grants={other_grant["receipt_id"]: other_grant},
            pq_policy=policy,
            pq_binding_store=store,
        )
        assert (res.ok, res.stage) == (False, "authority_chain")


def test_resign_helper_matches_the_library(issuer: Identity, pq: Signer) -> None:
    """The forgery helper re-signs exactly as ``issue_receipt`` does, so a forged
    receipt differs from a genuine one only in what the test changed."""
    r = _issue(issuer, pq)
    assert resign(copy.deepcopy(r), issuer) == r
