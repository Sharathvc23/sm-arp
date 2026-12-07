"""The library against the post-quantum profile vectors
(``vectors/arp/0.1-pq-signatures/``, ``spec/arp/0.1/conformance.md`` §2.1).

These receipts were not produced by ``sm_arp.issue_receipt`` (the generator
builds them from JCS and raw keys), and their ML-DSA signatures are stored, not
regenerated, so the tests read the committed bytes.

Each vector states two things: ``expected_outcome``, what a verifier that does
not implement the profile reports, and ``expected_pq``, what one that does
reports under ``auto`` and ``pq-required``. The second depends on which ML-DSA
keys the verifier trusts, so it is stated per configuration: the vector's base
configuration (a resolver over ``pq_trusted_keys`` if it has one, nothing else)
and each of its ``pq_variants`` (a resolver that holds the key, a binding store
with a pin for the issuer, or the opt-in to trust ``pub``). The first half runs
everywhere, with no extra installed. Break-it list: a classical-only verifier
rejecting a hybrid receipt; a profile verifier accepting one of the forgeries;
``pq-required`` accepting on a key that only the receipt vouches for; the library
and the conformance harness disagreeing about any of it.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import pytest

from sm_arp import PQ_EXTENSION_KEY, VerifyResult, chain_link, pq_signing_input, verify_receipt
from sm_arp.tests import verifier_0_4_0 as old
from sm_arp.tests.pq_support import (
    NON_CLASSICAL_POLICIES,
    PLAIN_VECTORS_DIR,
    PQ_VECTOR_PATHS,
    kid_of,
    load_vector,
    pq_signer,
    require_pq,
    vector_cases,
    vector_configurations,
    vector_resolver,
    vector_store,
)

_STAGE = {
    "verify_pass": "accepted",
    "signature_fail": "signature",
    "pq_signature_fail": "pq_signature",
}
# The library names its structural stage `structure`; the harness, `schema`.
_HARNESS_STAGE = {"structure": "schema"}


def _priors() -> dict[str, dict[str, Any]]:
    """{chain_link(receipt): receipt} over the vectors every verifier accepts."""
    priors: dict[str, dict[str, Any]] = {}
    for path in PQ_VECTOR_PATHS:
        v = load_vector(path)
        if v["expected_outcome"] == "verify_pass":
            priors[chain_link(v["receipt"])] = v["receipt"]
    return priors


_BASE: dict[str, Any] = {}


def _verify(v: dict[str, Any], policy: str, config: dict[str, Any] = _BASE) -> VerifyResult:
    """The library's verdict on a vector under ``policy``, for a verifier
    configured as ``config`` says (the default: no key, no store)."""
    receipt = v["receipt"]
    declared = receipt.get("previous_receipt_hash")
    classical = policy == "classical"
    return verify_receipt(
        receipt,
        mode=v.get("verifier_mode", "strict"),
        prior=_priors().get(declared) if declared else None,
        check_chain=bool(declared),
        pq_policy=policy,
        pq_key_resolver=None if classical else vector_resolver(config),
        pq_binding_store=None if classical else vector_store(config),
        pq_trust_inline_pub=config.get("pq_trust_inline_pub", False),
    )


def _harness(v: dict[str, Any], policy: str, config: dict[str, Any] = _BASE) -> Any:
    from conformance.arp import compute_chain_link
    from conformance.arp import verify_receipt as conf_verify

    priors = {
        compute_chain_link(load_vector(p)["receipt"]): load_vector(p)["receipt"]
        for p in PQ_VECTOR_PATHS
        if load_vector(p)["expected_outcome"] == "verify_pass"
    }
    classical = policy == "classical"
    return conf_verify(
        v["receipt"],
        mode=v.get("verifier_mode", "strict"),
        prior_receipts=priors,
        pq_policy=policy,
        pq_key_resolver=None if classical else vector_resolver(config),
        pq_binding_store=None if classical else vector_store(config),
        pq_trust_inline_pub=config.get("pq_trust_inline_pub", False),
    )


# ── runs everywhere: no extra needed ────────────────────────────────────────


def test_profile_corpus_is_present_and_marked() -> None:
    assert len(PQ_VECTOR_PATHS) == 10, "an empty glob would turn this file into a no-op"
    for path in PQ_VECTOR_PATHS:
        v = load_vector(path)
        assert v["id"] == path.stem
        assert v["profile"] == "pq-signatures"
        assert v["expected_outcome"] in _STAGE and v["expected_outcome"] != "pq_signature_fail"
        for _, config in vector_configurations(v):
            assert set(config["expected_pq"]) == set(NON_CLASSICAL_POLICIES)
            for expected in config["expected_pq"].values():
                assert expected["outcome"] in _STAGE
    with pytest.raises(FileNotFoundError):
        load_vector(PQ_VECTOR_PATHS[0].with_name("pq-00-does-not-exist.json"))


def test_plain_corpus_does_not_use_the_profile() -> None:
    """The plain ``arp/0.1`` corpus is what every runtime runs and what a badge
    pins. The profile adds nothing to it."""
    plain = sorted(PLAIN_VECTORS_DIR.glob("*.json"))
    assert len(plain) == 30
    for path in plain:
        v = load_vector(path)
        assert "profile" not in v and "expected_pq" not in v
        extensions = v["receipt"].get("extensions")
        assert not (isinstance(extensions, dict) and PQ_EXTENSION_KEY in extensions)
        assert not path.name.startswith("pq-")


@pytest.mark.parametrize("path", PQ_VECTOR_PATHS, ids=lambda p: p.stem)
def test_classical_policy_gives_the_plain_verdict(path: Path) -> None:
    v = load_vector(path)
    res = _verify(v, "classical")
    assert res.stage == _STAGE[v["expected_outcome"]], f"{v['id']}: {res}"
    assert res.pq_verified is None  # nothing post-quantum is ever claimed under `classical`


@pytest.mark.parametrize("path", PQ_VECTOR_PATHS, ids=lambda p: p.stem)
def test_the_0_4_0_verifier_gives_the_plain_verdict(path: Path) -> None:
    """Backward compatibility on receipts the library did not issue: the frozen
    0.4.0 code path reaches ``expected_outcome`` on every profile vector."""
    v = load_vector(path)
    receipt = v["receipt"]
    declared = receipt.get("previous_receipt_hash")
    res = old.verify_receipt_0_4_0(
        receipt,
        mode="strict",
        prior=_priors().get(declared) if declared else None,
        check_chain=bool(declared),
    )
    assert res.stage == _STAGE[v["expected_outcome"]], f"{v['id']}: {res}"
    assert old.chain_link(receipt) == chain_link(receipt)


@pytest.mark.parametrize("path", PQ_VECTOR_PATHS, ids=lambda p: p.stem)
def test_library_agrees_with_the_harness_under_classical(path: Path) -> None:
    v = load_vector(path)
    lib, conf = _verify(v, "classical"), _harness(v, "classical")
    assert lib.ok is conf.ok
    assert _HARNESS_STAGE.get(lib.stage, lib.stage) == conf.stage


# ── the profile itself: needs the `pq` extra ────────────────────────────────


@pytest.mark.parametrize("policy", NON_CLASSICAL_POLICIES)
@pytest.mark.parametrize(("path", "configuration"), vector_cases())
def test_profile_verdict(path: Path, configuration: str, policy: str) -> None:
    require_pq()
    v = load_vector(path)
    config = dict(vector_configurations(v))[configuration]
    expected = config["expected_pq"][policy]
    res = _verify(v, policy, config)
    label = f"{v['id']}/{configuration} under {policy}"
    assert res.stage == _STAGE[expected["outcome"]], f"{label}: {res}"
    assert res.ok is (expected["outcome"] == "verify_pass")
    if "pq_status" in expected:
        assert res.pq_status == expected["pq_status"], f"{label}: {res}"
        assert res.pq_reason == expected["pq_reason"], f"{label}: {res}"
        assert res.pq_key_source == expected.get("pq_key_source"), f"{label}: {res}"
        assert res.classical_ok is True
        assert res.pq_pin_required is ("pq_pinned_keys" in config)


@pytest.mark.parametrize("policy", NON_CLASSICAL_POLICIES)
@pytest.mark.parametrize(("path", "configuration"), vector_cases())
def test_library_agrees_with_the_harness(path: Path, configuration: str, policy: str) -> None:
    """Two integrations of the profile, each with its own canonicalization and
    container lookup, must reach the same verdict and the same report."""
    require_pq()
    v = load_vector(path)
    config = dict(vector_configurations(v))[configuration]
    lib, conf = _verify(v, policy, config), _harness(v, policy, config)
    assert lib.ok is conf.ok
    assert _HARNESS_STAGE.get(lib.stage, lib.stage) == conf.stage
    assert lib.pq_present is conf.pq_present
    assert (lib.pq_status, lib.pq_reason) == (conf.pq_status, conf.pq_reason)
    assert lib.pq_key_source == conf.pq_key_source


def test_a_vector_that_carries_its_key_depends_on_who_vouches_for_it() -> None:
    """Vectors pq-01 and pq-10 changed verdict when the trusted-key rule arrived:
    ``pub`` is enough for ``auto`` and not for ``pq-required``."""
    require_pq()
    for index in (0, 9):
        v = load_vector(PQ_VECTOR_PATHS[index])
        assert v["id"] in ("pq-01-hybrid-with-pub", "pq-10-hybrid-chain-linked")
        auto = _verify(v, "auto")
        assert auto.ok and (auto.pq_status, auto.pq_key_source) == ("verified", "inline")
        alone = _verify(v, "pq-required")
        assert (alone.ok, alone.stage) == (False, "pq_signature")
        assert (alone.pq_status, alone.pq_reason) == ("not-checked", "key-untrusted")
        assert alone.pq_verified is None  # the signature is good; the key is nobody's
        vouched = _verify(v, "pq-required", v["pq_variants"]["trusted-key"])
        assert vouched.ok and (vouched.pq_status, vouched.pq_key_source) == (
            "verified",
            "resolver",
        )


def test_vector_without_pub_depends_on_the_resolver() -> None:
    """Vectors pq-02 and pq-03 carry the same kind of receipt; what differs is
    whether the verifier was given the key."""
    require_pq()
    resolved = load_vector(PQ_VECTOR_PATHS[1])
    assert resolved["id"] == "pq-02-hybrid-without-pub-key-resolved"
    without = verify_receipt(resolved["receipt"])
    assert without.ok and (without.pq_status, without.pq_reason) == (
        "not-checked",
        "key-unavailable",
    )
    assert not verify_receipt(resolved["receipt"], pq_policy="pq-required").ok
    given = verify_receipt(
        resolved["receipt"], pq_policy="pq-required", pq_key_resolver=vector_resolver(resolved)
    )
    assert given.ok and (given.pq_status, given.pq_key_source) == ("verified", "resolver")


def test_signing_input_digests() -> None:
    """``pq_signing_input_sha256`` lets an implementation in another language find
    out which half is wrong, canonicalization or ML-DSA."""
    require_pq()
    checked = 0
    for path in PQ_VECTOR_PATHS:
        v = load_vector(path)
        if "pq_signing_input_sha256" not in v:
            continue
        digest = hashlib.sha256(pq_signing_input(v["receipt"])).hexdigest()
        assert digest == v["pq_signing_input_sha256"], v["id"]
        checked += 1
    assert checked == 7


def test_vector_key_material_rebuilds_the_key() -> None:
    require_pq()
    import base64

    v = load_vector(PQ_VECTOR_PATHS[0])
    signer = pq_signer("ml-dsa-65", base64.b64decode(v["private_keys"]["pq_issuer"]))
    entry = v["receipt"]["extensions"][PQ_EXTENSION_KEY]["signatures"][0]
    assert (entry["alg"], entry["kid"]) == ("ml-dsa-65", kid_of(signer))
