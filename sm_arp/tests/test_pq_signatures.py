"""Post-quantum (hybrid) signatures on receipts: issuing, verifying, forgery.

Spec: ``spec/arp/0.1/pq-signatures.md``. Needs the ``pq`` extra (see
``pq_support``); behaviour without it is in ``test_pq_absent.py``.

Analysis done before the tests were written.

ASSUMPTIONS the code under test makes
  * the receipt's Ed25519 signature has been checked before the container is
    looked at, so the receipt is canonicalizable when the container is checked;
  * ``extensions`` may be anything (it is attacker data): an object, a list, null;
  * the container is attacker data too: any JSON value, any nesting;
  * the key resolver and the binding store are the caller's and may be absent;
  * ``pub`` is attacker data like the rest of the container: a key found there is
    a key nobody but the receipt vouches for;
  * the hybrid profile implementation may not be installed.

GAPS it must not have
  * a container that cannot be checked must never be reported as verified;
  * an unknown policy name must raise, not select a weaker policy;
  * an Ed25519-only forger (the attacker this feature exists for) must not be
    able to keep a receipt accepted under ``pq-required`` by removing, altering
    or replacing the post-quantum signature. Replacing it with one made by the
    forger's own key is the case ``test_pq_trust.py`` is about.

WAYS TO GET A WRONG ANSWER WITHOUT AN EXCEPTION (each has a test)
  1. ``ok=True`` for a hybrid receipt whose ML-DSA signature is wrong, because the
     Ed25519 signature was re-made over it      -> ``test_tampered_pq_signature_*``
  2. ``pq_status == "verified"`` when nothing was verified (no key, no container,
     policy ``classical``)                      -> ``test_unverifiable_*``, ``test_legacy_*``
  3. accepting a ``kid`` that names one key while another key is carried or
     resolved                                   -> ``test_wrong_key_for_kid_*``

Under ``pq-required`` the tests give the verifier the issuer's key through a
resolver (``resolver_for``): without a key of its own the verifier rejects every
receipt, which is the subject of ``test_pq_trust.py``.

Order: argument errors, forgeries, sad paths, then the happy paths.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, cast

import pytest

from sm_arp import (
    PQ_EXTENSION_KEY,
    PQ_POLICIES,
    PQ_PROFILE,
    Identity,
    PQKeyResolver,
    VerifyResult,
    build_action,
    canonical_bytes,
    issue_receipt,
    pq_available,
    pq_signing_input,
    verify_authority_chain,
    verify_direct_grant,
    verify_receipt,
    verify_reversal,
    verify_signature,
)
from sm_arp.tests.pq_support import (
    NON_CLASSICAL_POLICIES,
    container,
    entry,
    flip_pq_signature,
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


def _action(summary: str = "Shared the calendar with the team.") -> dict[str, Any]:
    return build_action(category="data_shared", human_summary=summary)


def _issue(issuer: Identity, pq: Signer | None, **kw: Any) -> dict[str, Any]:
    return issue_receipt(issuer, principal_did=issuer.did, action=_action(), pq_signer=pq, **kw)


@pytest.fixture(scope="module")
def hybrid(issuer: Identity, pq: Signer) -> dict[str, Any]:
    """One hybrid receipt. Tests never mutate it; they work on copies."""
    return _issue(issuer, pq)


@pytest.fixture
def frozen(hybrid: dict[str, Any]) -> Iterator[None]:
    """Fail the test if it changed the shared receipt."""
    before = json.dumps(hybrid, sort_keys=True)
    yield
    assert json.dumps(hybrid, sort_keys=True) == before


def _rejected_at_pq(res: VerifyResult, reason: str, status: str = "failed") -> None:
    assert res.ok is False, res
    assert res.stage == "pq_signature", res
    assert res.classical_ok is True, res
    assert (res.pq_status, res.pq_reason) == (status, reason), res
    assert res.pq_verified is (False if status == "failed" else None)


# ── argument errors ─────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "policy", ["PQ-Required", "pq_required", "required", "", "strict", None, 1]
)
def test_unknown_pq_policy_raises_everywhere(hybrid: dict[str, Any], policy: Any) -> None:
    """A policy is the verifier's choice. A name that is not a policy is a bug in
    the caller and must raise: silently falling back to ``auto`` (or anything
    else) would weaken verification without a trace."""
    at = datetime.now(UTC)
    calls: list[Callable[[], object]] = [
        lambda: verify_receipt(hybrid, pq_policy=policy),
        lambda: verify_signature(hybrid, pq_policy=policy),
        lambda: verify_reversal(hybrid, {}, pq_policy=policy),
        lambda: verify_authority_chain(hybrid, {}, pq_policy=policy),
        lambda: verify_direct_grant(hybrid, hybrid, at=at, pq_policy=policy),
    ]
    for call in calls:
        with pytest.raises(ValueError, match="unknown pq_policy"):
            call()


def test_resolver_and_store_of_the_wrong_shape_raise(hybrid: dict[str, Any]) -> None:
    with pytest.raises(TypeError, match="pq_key_resolver"):
        verify_receipt(hybrid, pq_key_resolver=cast(Any, {"kid": b"key"}))
    with pytest.raises(TypeError, match="pq_binding_store"):
        verify_receipt(hybrid, pq_binding_store=cast(Any, {}))


def test_switches_must_be_bools_and_pinning_needs_a_store(hybrid: dict[str, Any]) -> None:
    """``pq_trust_inline_pub`` widens what is trusted and ``pq_pin_new`` writes a
    pin. Something merely truthy must not turn either on, and asking to pin with
    nowhere to pin must not look like enrolment that silently never happens."""
    at = datetime.now(UTC)
    not_bools: list[Any] = ["false", "yes", 1, 0, None, []]
    for name in ("pq_trust_inline_pub", "pq_pin_new"):
        for bad in not_bools:
            kw: dict[str, Any] = {name: bad}
            with pytest.raises(TypeError, match=f"{name} must be a bool"):
                verify_receipt(hybrid, **kw)
            with pytest.raises(TypeError, match=f"{name} must be a bool"):
                verify_signature(hybrid, **kw)
            with pytest.raises(TypeError, match=f"{name} must be a bool"):
                verify_reversal(hybrid, {}, **kw)
            with pytest.raises(TypeError, match=f"{name} must be a bool"):
                verify_authority_chain(hybrid, {}, **kw)
            with pytest.raises(TypeError, match=f"{name} must be a bool"):
                verify_direct_grant(hybrid, hybrid, at=at, **kw)
    for policy in PQ_POLICIES:
        with pytest.raises(ValueError, match="pq_pin_new needs pq_binding_store"):
            verify_receipt(hybrid, pq_policy=policy, pq_pin_new=True)
        with pytest.raises(ValueError, match="pq_pin_new needs pq_binding_store"):
            verify_signature(hybrid, pq_policy=policy, pq_pin_new=True)


def test_issue_refuses_a_container_from_two_sources(issuer: Identity, pq: Signer) -> None:
    with pytest.raises(ValueError, match="already has"):
        _issue(issuer, pq, extensions={PQ_EXTENSION_KEY: {"v": 1, "signatures": []}})
    with pytest.raises(ValueError, match="extensions must be an object"):
        _issue(issuer, None, extensions=["not", "an", "object"])


def test_issue_refuses_a_signer_that_is_not_ml_dsa(issuer: Identity) -> None:
    from sm_signing import SigAlg, SigningError, generate_secret, load_signer

    ed = load_signer(SigAlg.ED25519, generate_secret(SigAlg.ED25519))
    with pytest.raises(SigningError):
        _issue(issuer, ed)
    with pytest.raises(SigningError):
        issue_receipt(issuer, principal_did=issuer.did, action=_action(), pq_signer=[])


def test_pq_signing_input_needs_a_well_formed_container(issuer: Identity) -> None:
    legacy = _issue(issuer, None)
    with pytest.raises(ValueError, match="has no"):
        pq_signing_input(legacy)
    broken = _issue(issuer, None, extensions={PQ_EXTENSION_KEY: {"v": 1, "signatures": []}})
    with pytest.raises(ValueError):
        pq_signing_input(broken)


# ── forgeries: the attacker holds (or can break) the Ed25519 key only ────────


def test_tampered_pq_signature_resigned_by_the_issuer_key(
    issuer: Identity, hybrid: dict[str, Any], frozen: None
) -> None:
    """The headline case. The ML-DSA signature is wrong and the Ed25519 signature
    is valid over it. A classical verifier cannot tell; ``auto`` and
    ``pq-required`` must reject."""
    forged = forge(hybrid, issuer, flip_pq_signature)
    assert verify_receipt(forged, pq_policy="classical").ok
    for policy in NON_CLASSICAL_POLICIES:
        _rejected_at_pq(verify_receipt(forged, pq_policy=policy), "bad-signature")
        _rejected_at_pq(verify_signature(forged, pq_policy=policy), "bad-signature")
    assert not verify_receipt(forged).ok  # the default policy is `auto`


def test_tampered_pq_signature_not_resigned_breaks_the_ed25519_signature(
    hybrid: dict[str, Any], frozen: None
) -> None:
    """The container is inside the signed body: altering it without the Ed25519
    key is caught by every verifier, at the signature stage."""
    tampered = copy.deepcopy(hybrid)
    flip_pq_signature(tampered)
    for policy in PQ_POLICIES:
        res = verify_receipt(tampered, pq_policy=policy)
        assert (res.ok, res.stage, res.classical_ok) == (False, "signature", False), res
        assert res.pq_present is True
        assert (res.pq_status, res.pq_reason) == ("not-checked", "not-evaluated")
        assert res.pq_verified is None


def test_stripped_container(issuer: Identity, hybrid: dict[str, Any], frozen: None) -> None:
    stripped = copy.deepcopy(hybrid)
    del stripped["extensions"]
    # Without the Ed25519 key: rejected by everyone.
    for policy in PQ_POLICIES:
        assert verify_receipt(stripped, pq_policy=policy).stage == "signature"
    # With it: a normal-looking legacy receipt. `auto` accepts it and says nothing
    # post-quantum was verified (pq-signatures.md §9.1); `pq-required` rejects.
    resigned = resign(stripped, issuer)
    res = verify_receipt(resigned, pq_policy="auto")
    assert res.ok and res.pq_present is False
    assert (res.pq_status, res.pq_reason, res.pq_verified) == ("not-checked", "no-container", None)
    _rejected_at_pq(
        verify_receipt(resigned, pq_policy="pq-required"), "no-container", "not-checked"
    )


def test_wrong_key_for_kid_carried_in_pub(
    issuer: Identity, pq: Signer, hybrid: dict[str, Any]
) -> None:
    other = pq_signer()

    def swap_kid(r: dict[str, Any]) -> None:
        entry(r)["kid"] = kid_of(other)

    def swap_pub(r: dict[str, Any]) -> None:
        entry(r)["pub"] = pub_of(other)

    for mutate in (swap_kid, swap_pub):
        forged = forge(hybrid, issuer, mutate)
        assert verify_receipt(forged, pq_policy="classical").ok
        for policy in NON_CLASSICAL_POLICIES:
            _rejected_at_pq(verify_receipt(forged, pq_policy=policy), "kid-mismatch")


def test_wrong_key_for_kid_from_the_resolver(issuer: Identity, pq: Signer) -> None:
    """A resolver that answers a ``kid`` with some other key must not be believed."""
    r = _issue(issuer, pq, include_pq_pub=False)
    other = pq_signer()
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_receipt(
            r,
            pq_policy=policy,
            pq_key_resolver=lambda issuer_did, alg, kid: other.public_key_bytes(),
        )
        _rejected_at_pq(res, "kid-mismatch")


def test_substituted_key_is_caught_by_a_trusted_key_or_a_pin(
    issuer: Identity, pq: Signer, hybrid: dict[str, Any]
) -> None:
    """An Ed25519 forger replaces the container with one made by its own ML-DSA
    key. The receipt is self-consistent, so ``auto`` cannot tell it from a genuine
    one and says where the key came from. ``pq-required`` rejects it: nothing the
    verifier trusts vouches for that key. A verifier that pinned the genuine key
    beforehand rejects it under ``auto`` as well (pq-signatures.md §6.3, §6.4)."""
    from sm_signing import InMemoryBindingStore

    attacker = pq_signer()
    forged = _issue(issuer, attacker)  # what the forger can build with the Ed25519 key
    seen = verify_receipt(forged, pq_policy="auto")
    assert seen.ok and (seen.pq_status, seen.pq_key_source) == ("verified", "inline")
    _rejected_at_pq(verify_receipt(forged, pq_policy="pq-required"), "key-untrusted", "not-checked")
    # A verifier that knows the issuer's key. The forger's `kid` is not that key:
    # the receipt fails, and under `auto` too, where it passed a moment ago.
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_receipt(forged, pq_policy=policy, pq_key_resolver=resolver_for((issuer, pq)))
        _rejected_at_pq(res, "kid-mismatch")
        assert res.pq_key_source == "resolver"
    # A resolver that is a bare lookup has nothing to say about that `kid`: the
    # forger's key stays untrusted, which rejects under `pq-required` only.
    _rejected_at_pq(
        verify_receipt(
            forged,
            pq_policy="pq-required",
            pq_key_resolver=resolver_for((issuer, pq), exact=True),
        ),
        "key-untrusted",
        "not-checked",
    )

    store = InMemoryBindingStore()
    pin(store, issuer, pq)
    first = verify_receipt(hybrid, pq_policy="pq-required", pq_binding_store=store)
    assert first.ok and (first.pq_status, first.pq_key_source) == ("verified", "pinned")
    assert first.pq_pin_required is True
    for policy in NON_CLASSICAL_POLICIES:
        res = verify_receipt(forged, pq_policy=policy, pq_binding_store=store)
        _rejected_at_pq(res, "binding-mismatch")
        assert res.pq_pin_required is True
    # The pin did not move, and the genuine key keeps verifying.
    still = store.get(issuer.did)
    assert still is not None and still.kid == kid_of(pq)
    assert verify_receipt(_issue(issuer, pq), pq_policy="pq-required", pq_binding_store=store).ok


@pytest.mark.parametrize(
    ("alg", "reason"),
    [
        ("ml-dsa-99", "unknown-alg"),
        ("ed25519", "unknown-alg"),
        ("ML-DSA-65", "unknown-alg"),
        ("", "unknown-alg"),
        (65, "malformed-container"),
        (None, "malformed-container"),
    ],
)
def test_unknown_alg(issuer: Identity, hybrid: dict[str, Any], alg: Any, reason: str) -> None:
    def set_alg(r: dict[str, Any]) -> None:
        entry(r)["alg"] = alg

    forged = forge(hybrid, issuer, set_alg)
    assert verify_receipt(forged, pq_policy="classical").ok
    for policy in NON_CLASSICAL_POLICIES:
        _rejected_at_pq(verify_receipt(forged, pq_policy=policy), reason)


_MALFORMED: list[Any] = [
    None,
    "container",
    7,
    True,
    [],
    {},
    {"v": 1},
    {"signatures": [{"alg": "ml-dsa-65"}]},
    {"v": 2, "signatures": [{"alg": "ml-dsa-65"}]},
    {"v": "1", "signatures": [{"alg": "ml-dsa-65"}]},
    {"v": True, "signatures": [{"alg": "ml-dsa-65"}]},
    {"v": 1, "signatures": []},
    {"v": 1, "signatures": {}},
    {"v": 1, "signatures": ["entry"]},
    {"v": 1, "signatures": [{}]},
    {"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": "sha256:" + "0" * 64}]},
    {"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": "0" * 64, "sig": "AAAA"}]},
    {"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": "sha256:" + "0" * 64, "sig": 5}]},
    {"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": "sha256:" + "0" * 64, "sig": "not b64"}]},
    {
        "v": 1,
        "signatures": [
            {"alg": "ml-dsa-65", "kid": "sha256:" + "0" * 64, "sig": "AAAA", "pub": "zNotAKey"}
        ],
    },
]


@pytest.mark.parametrize("value", _MALFORMED, ids=lambda v: json.dumps(v)[:48])
def test_malformed_container(issuer: Identity, value: Any) -> None:
    """Under ``auto`` a malformed container is a failure, not something to skip:
    skipping it would let a forger turn a hybrid receipt into an unchecked one."""
    r = _issue(issuer, None, extensions={PQ_EXTENSION_KEY: value})
    classical = verify_receipt(r, pq_policy="classical")
    assert classical.ok and classical.pq_present is True
    assert (classical.pq_status, classical.pq_reason) == ("not-checked", "policy-classical")
    for policy in NON_CLASSICAL_POLICIES:
        _rejected_at_pq(verify_receipt(r, pq_policy=policy), "malformed-container")


def test_duplicate_entries_and_a_removed_sig_are_malformed(
    issuer: Identity, hybrid: dict[str, Any]
) -> None:
    def duplicate(r: dict[str, Any]) -> None:
        container(r)["signatures"].append(copy.deepcopy(entry(r)))

    def drop_sig(r: dict[str, Any]) -> None:
        del entry(r)["sig"]

    for mutate in (duplicate, drop_sig):
        forged = forge(hybrid, issuer, mutate)
        for policy in NON_CLASSICAL_POLICIES:
            _rejected_at_pq(verify_receipt(forged, pq_policy=policy), "malformed-container")


def test_body_changed_and_resigned_classically(issuer: Identity, hybrid: dict[str, Any]) -> None:
    """The ML-DSA signature covers the whole body, not just the container."""

    def rewrite(r: dict[str, Any]) -> None:
        r["action"]["human_summary"] = "Shared the calendar with everyone."

    def relabel_principal(r: dict[str, Any]) -> None:
        r["principal_did"] = Identity.generate().did

    for mutate in (rewrite, relabel_principal):
        forged = forge(hybrid, issuer, mutate)
        assert verify_receipt(forged, pq_policy="classical").ok
        for policy in NON_CLASSICAL_POLICIES:
            _rejected_at_pq(verify_receipt(forged, pq_policy=policy), "bad-signature")


def test_container_moved_to_another_receipt(
    issuer: Identity, pq: Signer, hybrid: dict[str, Any]
) -> None:
    """A genuine container does not authenticate a different receipt, even one by
    the same issuer."""
    target = _issue(issuer, None, extensions={PQ_EXTENSION_KEY: copy.deepcopy(container(hybrid))})
    for policy in NON_CLASSICAL_POLICIES:
        _rejected_at_pq(verify_receipt(target, pq_policy=policy), "bad-signature")


def test_reissued_under_another_ed25519_identity(pq: Signer, hybrid: dict[str, Any]) -> None:
    """The ML-DSA signature covers ``issuer_did``: lifting a hybrid receipt under a
    different Ed25519 identity keeps the Ed25519 signature valid and breaks the
    post-quantum one."""
    thief = Identity.generate()
    stolen = copy.deepcopy(hybrid)
    stolen["issuer_did"] = thief.did
    resign(stolen, thief)
    assert verify_receipt(stolen, pq_policy="classical").ok
    _rejected_at_pq(verify_receipt(stolen, pq_policy="auto"), "bad-signature")


def test_one_bad_entry_among_good_ones_rejects(issuer: Identity) -> None:
    signers = [pq_signer("ml-dsa-44"), pq_signer("ml-dsa-65")]
    r = issue_receipt(issuer, principal_did=issuer.did, action=_action(), pq_signer=signers)
    trusted = resolver_for(*((issuer, s) for s in signers))
    assert verify_receipt(r, pq_policy="pq-required", pq_key_resolver=trusted).ok

    def break_second(x: dict[str, Any]) -> None:
        target = entry(x, 1)
        sig = bytearray(base64.b64decode(target["sig"]))
        sig[-1] ^= 0x01
        target["sig"] = base64.b64encode(bytes(sig)).decode("ascii")

    forged = forge(r, issuer, break_second)
    for policy in NON_CLASSICAL_POLICIES:
        _rejected_at_pq(verify_receipt(forged, pq_policy=policy), "bad-signature")
        _rejected_at_pq(
            verify_receipt(forged, pq_policy=policy, pq_key_resolver=trusted), "bad-signature"
        )


def _nested(levels: int) -> dict[str, Any]:
    root: dict[str, Any] = {}
    cursor = root
    for _ in range(levels):
        cursor["x"] = {}
        cursor = cursor["x"]
    return root


def test_hostile_receipts_never_raise(issuer: Identity, hybrid: dict[str, Any]) -> None:
    """Verification returns a verdict for anything that came off the wire."""

    def annotate(value: Any) -> Callable[[dict[str, Any]], None]:
        def mutate(r: dict[str, Any]) -> None:
            entry(r)["note"] = value

        return mutate

    cases: list[dict[str, Any]] = [
        # Signed over, and nested deeper than some stacks can copy.
        forge(hybrid, issuer, annotate(_nested(200))),
    ]
    # Too deep to canonicalize at all, so it cannot be signed: built by hand.
    unsignable = dict(hybrid)
    unsignable["extensions"] = {
        PQ_EXTENSION_KEY: {"v": 1, "signatures": [{"note": _nested(20000)}]}
    }
    cases.append(unsignable)
    # Not JSON.
    not_a_number = copy.deepcopy(hybrid)
    entry(not_a_number)["note"] = float("nan")
    cases.append(not_a_number)
    bad_key = copy.deepcopy(hybrid)
    bad_key["extensions"] = {5: "a member name that is not a string"}
    cases.append(bad_key)
    # `extensions` of every wrong type, as received and re-signed by a forger.
    for extensions in (None, "text", 5, ["list"], {PQ_EXTENSION_KEY: None}):
        received = copy.deepcopy(hybrid)
        received["extensions"] = extensions
        cases.append(received)
        cases.append(resign(copy.deepcopy(received), issuer))

    for case in cases:
        for policy in PQ_POLICIES:
            res = verify_receipt(case, pq_policy=policy)
            assert isinstance(res, VerifyResult)
            assert res.pq_status in ("verified", "failed", "not-checked")
            if res.pq_status == "failed":
                assert res.ok is False, res
            if res.stage != "structure":
                # verify_signature answers who signed; it does not check the shape.
                assert verify_signature(case, pq_policy=policy).ok is res.ok
    # What cannot be canonicalized is rejected, not raised: by verify_receipt as
    # beyond the limits of §6.1, by verify_signature as having no signed bytes.
    for case in (unsignable, not_a_number):
        res = verify_receipt(case)
        assert (res.ok, res.stage) == (False, "structure") and "portable JSON" in res.detail
        res = verify_signature(case)
        assert (res.ok, res.stage) == (False, "signature") and "canonicalized" in res.detail
    # A member name that is not a string is not the name of an extension.
    res = verify_receipt(bad_key)
    assert (res.ok, res.stage) == (False, "structure") and "invalid_json_object" in res.detail
    # A null container is a present, malformed one; it is not "no container".
    null_container = cases[-1]
    assert null_container["extensions"] == {PQ_EXTENSION_KEY: None}
    _rejected_at_pq(verify_receipt(null_container), "malformed-container")
    assert verify_receipt(null_container, pq_policy="classical").ok


def test_unknown_members_in_the_container_are_signed_and_ignored(
    issuer: Identity, pq: Signer
) -> None:
    """A verifier ignores container members it does not know; both signatures
    still cover them."""
    r = _issue(issuer, None, extensions={"acme.example.note": _nested(10)})
    from sm_signing import complete_container, prepare_container

    box = prepare_container(pq)
    box["note"] = _nested(10)
    box["signatures"][0]["label"] = "primary"
    r["extensions"][PQ_EXTENSION_KEY] = box
    del r["signature"]
    r["extensions"][PQ_EXTENSION_KEY] = complete_container(
        box, pq, canonical_bytes(r, include_signature=False)
    )
    resign(r, issuer)
    res = verify_receipt(r, pq_policy="pq-required", pq_key_resolver=resolver_for((issuer, pq)))
    assert res.ok and res.pq_status == "verified"
    forged = forge(r, issuer, lambda x: entry(x).__setitem__("label", "secondary"))
    _rejected_at_pq(verify_receipt(forged), "bad-signature")


# ── sad paths: nothing is wrong, but the post-quantum signature is not verified ─


def test_unverifiable_without_a_key(issuer: Identity, pq: Signer) -> None:
    r = _issue(issuer, pq, include_pq_pub=False)
    assert "pub" not in entry(r)
    resolvers: list[PQKeyResolver | None] = [
        None,
        lambda issuer_did, alg, kid: None,
        # Knows this very key, for another issuer: that is not a key for this one.
        resolver_for((Identity.generate(), pq)),
        # A bare lookup that knows another key of this issuer.
        resolver_for((issuer, pq_signer()), exact=True),
    ]
    for resolver in resolvers:
        res = verify_receipt(r, pq_policy="auto", pq_key_resolver=resolver)
        assert res.ok and res.stage == "accepted"
        assert (res.pq_present, res.pq_status, res.pq_reason) == (
            True,
            "not-checked",
            "key-unavailable",
        )
        assert res.pq_verified is None  # accepted is not verified
        _rejected_at_pq(
            verify_receipt(r, pq_policy="pq-required", pq_key_resolver=resolver),
            "key-unavailable",
            "not-checked",
        )


def test_legacy_receipt_still_passes(issuer: Identity) -> None:
    legacy = _issue(issuer, None)
    assert "extensions" not in legacy
    for policy in ("classical", "auto"):
        res = verify_receipt(legacy, pq_policy=policy)
        assert res.ok and res.classical_ok is True and res.pq_present is False
        assert res.pq_status == "not-checked" and res.pq_verified is None
    assert verify_receipt(legacy).pq_reason == "no-container"
    assert verify_receipt(legacy, pq_policy="classical").pq_reason == "policy-classical"
    _rejected_at_pq(verify_receipt(legacy, pq_policy="pq-required"), "no-container", "not-checked")


def test_earlier_and_later_stages_keep_the_signature_report(
    issuer: Identity, hybrid: dict[str, Any], frozen: None
) -> None:
    # Structure fails before any signature is looked at.
    broken = copy.deepcopy(hybrid)
    broken["workflow_id"] = "WF-1"
    res = verify_receipt(broken)
    assert (res.stage, res.classical_ok, res.pq_present) == ("structure", None, True)
    assert (res.pq_status, res.pq_reason) == ("not-checked", "not-evaluated")
    # A later stage fails after both signatures verified.
    stale = verify_receipt(hybrid, now=datetime(2031, 1, 1, tzinfo=UTC))
    assert (stale.ok, stale.stage) == (False, "freshness")
    assert (stale.classical_ok, stale.pq_present, stale.pq_status) == (True, True, "verified")
    chain = verify_receipt(hybrid, prior=hybrid, check_chain=True)
    assert (chain.stage, chain.pq_status) == ("hash_chain", "verified")


# ── happy paths ─────────────────────────────────────────────────────────────


def test_hybrid_round_trip_under_every_policy(
    pq: Signer, hybrid: dict[str, Any], frozen: None
) -> None:
    assert pq_available() is True
    # (resolver, policy) -> (pq_status, pq_reason, pq_verified, pq_key_source)
    trusted = resolver_for((hybrid["issuer_did"], pq))
    expected: dict[tuple[bool, str], tuple[str, str, bool | None, str | None]] = {
        (False, "classical"): ("not-checked", "policy-classical", None, None),
        # Verified under the receipt's own key only: pq_verified does not claim it.
        (False, "auto"): ("verified", "verified", None, "inline"),
        (True, "classical"): ("not-checked", "policy-classical", None, None),
        (True, "auto"): ("verified", "verified", True, "resolver"),
        (True, "pq-required"): ("verified", "verified", True, "resolver"),
    }
    for (with_key, policy), report in expected.items():
        res = verify_receipt(
            hybrid, pq_policy=policy, pq_key_resolver=trusted if with_key else None
        )
        assert res.ok and res.stage == "accepted" and res.detail == "receipt verifies"
        assert res.classical_ok is True and res.pq_present is True
        assert (res.pq_status, res.pq_reason, res.pq_verified, res.pq_key_source) == report
        assert res.pq_detail and res.pq_pin_required is False
    # The default policy is `auto`, and it says the key is the receipt's own.
    default = verify_receipt(hybrid)
    assert (default.pq_status, default.pq_key_source) == ("verified", "inline")


def test_container_layout(issuer: Identity, pq: Signer, hybrid: dict[str, Any]) -> None:
    assert hybrid["version"] == "arp/0.1"
    assert hybrid["issuer_did"] == issuer.did  # the identity stays the Ed25519 did:key
    assert PQ_EXTENSION_KEY == "stellarminds.ai.hybrid_signatures"
    assert list(hybrid["extensions"]) == [PQ_EXTENSION_KEY]
    box = container(hybrid)
    assert list(box) == ["v", "signatures"] and box["v"] == 1 and len(box["signatures"]) == 1
    only = entry(hybrid)
    assert list(only) == ["alg", "kid", "sig", "pub"]
    assert only["alg"] == "ml-dsa-65"
    assert only["kid"] == "sha256:" + hashlib.sha256(pq.public_key_bytes()).hexdigest()
    assert len(base64.b64decode(only["sig"], validate=True)) == 3309
    assert only["pub"] == pub_of(pq) and only["pub"].startswith("z")
    assert len(base64.b64decode(hybrid["signature"], validate=True)) == 64


def test_signing_order_is_nested(issuer: Identity, pq: Signer, hybrid: dict[str, Any]) -> None:
    """ML-DSA signs the body without ``signature`` and without ``sig``; Ed25519
    then signs the body that holds the finished container."""
    from sm_signing import SigAlg, verifier_for

    stripped = copy.deepcopy(hybrid)
    del stripped["signature"]
    del entry(stripped)["sig"]
    message = pq_signing_input(hybrid)
    assert message == PQ_PROFILE.encode() + b"\x00" + canonical_bytes(
        stripped, include_signature=False
    )
    assert PQ_PROFILE == "sm-signing/hybrid/v1"
    ml_dsa = verifier_for(SigAlg.ML_DSA_65, pq.public_key_multibase())
    assert ml_dsa.verify(message, base64.b64decode(entry(hybrid)["sig"]))
    # The Ed25519 input is the ordinary §6.1 bytes, and they contain the `sig`.
    ed_input = canonical_bytes(hybrid, include_signature=False)
    assert entry(hybrid)["sig"].encode() in ed_input
    assert resign(copy.deepcopy(hybrid), issuer)["signature"] == hybrid["signature"]


def test_without_pub_and_a_resolver(issuer: Identity, pq: Signer) -> None:
    r = _issue(issuer, pq, include_pq_pub=False)
    assert list(entry(r)) == ["alg", "kid", "sig"]
    seen: list[tuple[str, str, str]] = []

    def resolve(issuer_did: str, alg: str, kid: str) -> bytes | None:
        # Plain strings, and the issuer of the receipt being checked.
        assert type(alg) is str and type(issuer_did) is str
        seen.append((issuer_did, alg, kid))
        return bytes(pq.public_key_bytes())

    for policy in NON_CLASSICAL_POLICIES:
        res = verify_receipt(r, pq_policy=policy, pq_key_resolver=resolve)
        assert res.ok and (res.pq_status, res.pq_key_source) == ("verified", "resolver")
    assert seen == [(issuer.did, "ml-dsa-65", kid_of(pq))] * 2
    assert verify_receipt(r, pq_policy="pq-required", pq_key_resolver=resolver_for((issuer, pq))).ok
    # The small form is meaningfully smaller: no 1,952-byte key.
    with_pub = _issue(issuer, pq)
    assert len(json.dumps(with_pub)) - len(json.dumps(r)) > 2600


def test_other_extensions_ride_along(issuer: Identity, pq: Signer) -> None:
    mine = {"acme.example.workflow-id": "WF-1"}
    r = _issue(issuer, pq, extensions=mine)
    assert mine == {"acme.example.workflow-id": "WF-1"}  # the caller's dict is not touched
    assert r["extensions"]["acme.example.workflow-id"] == "WF-1"
    assert verify_receipt(r, pq_policy="pq-required", pq_key_resolver=resolver_for((issuer, pq))).ok
    # Both signatures cover the other extension.
    forged = forge(
        r, issuer, lambda x: x["extensions"].__setitem__("acme.example.workflow-id", "WF-2")
    )
    _rejected_at_pq(verify_receipt(forged), "bad-signature")
    # `extensions` alone, without a post-quantum signer, is an ordinary receipt.
    plain = _issue(issuer, None, extensions=mine)
    assert plain["extensions"] == mine and verify_receipt(plain).pq_present is False


@pytest.mark.parametrize("alg", ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"])
def test_every_ml_dsa_parameter_set(issuer: Identity, alg: str) -> None:
    signer = pq_signer(alg)
    r = _issue(issuer, signer)
    assert entry(r)["alg"] == alg
    res = verify_receipt(r, pq_policy="pq-required", pq_key_resolver=resolver_for((issuer, signer)))
    assert res.ok and res.pq_status == "verified"
    assert verify_receipt(r).pq_status == "verified"


def test_several_post_quantum_signers(issuer: Identity) -> None:
    signers = [pq_signer("ml-dsa-65"), pq_signer("ml-dsa-87")]
    r = issue_receipt(issuer, principal_did=issuer.did, action=_action(), pq_signer=signers)
    assert [e["alg"] for e in container(r)["signatures"]] == ["ml-dsa-65", "ml-dsa-87"]
    assert verify_receipt(r).ok
    # `pq-required` needs one entry under a trusted key, and none that fails.
    for known in (signers, signers[:1], signers[1:]):
        pairs = [(issuer, s) for s in known]
        res = verify_receipt(
            r, pq_policy="pq-required", pq_key_resolver=resolver_for(*pairs, exact=True)
        )
        assert res.ok and (res.pq_status, res.pq_key_source) == ("verified", "resolver")
    # The reference resolver holds the issuer's keys and answers with one of them
    # for any `kid`: an entry under a key it does not hold for this issuer fails,
    # so every key the issuer signs with has to be registered.
    everything = resolver_for(*((issuer, s) for s in signers))
    assert verify_receipt(r, pq_policy="pq-required", pq_key_resolver=everything).ok
    for policy in NON_CLASSICAL_POLICIES:
        _rejected_at_pq(
            verify_receipt(r, pq_policy=policy, pq_key_resolver=resolver_for((issuer, signers[0]))),
            "kid-mismatch",
        )
    _rejected_at_pq(verify_receipt(r, pq_policy="pq-required"), "key-untrusted", "not-checked")
