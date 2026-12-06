"""Conformance tests for the optional post-quantum signatures profile of ARP v0.1.

Profile: ``spec/arp/0.1/pq-signatures.md``. How its vectors are run:
``spec/arp/0.1/conformance.md`` §2.1. The vectors are in
``vectors/arp/0.1-pq-signatures/``, apart from the plain ``arp/0.1`` corpus, and
every one of them carries ``"profile": "pq-signatures"``.

A profile vector states two expectations, because the same receipt is judged
differently by a verifier that implements the profile and one that does not:

  - ``expected_outcome``: what a verifier that does NOT implement the profile
    reports. A hybrid receipt is a valid ``arp/0.1`` receipt, so this is what every
    ``arp/0.1`` verifier must report, and it is checked here three ways that need
    no post-quantum code at all.
  - ``expected_pq[policy]`` for ``auto`` and ``pq-required``: what a verifier that
    implements the profile, with a working ML-DSA backend, reports: the outcome,
    ``pq_status``, ``pq_reason`` and ``pq_key_source``.

Outcomes add ``pq_signature_fail`` (stage ``pq_signature``) to those of
``test_arp_v01.py``.

What such a verifier reports depends on which ML-DSA keys it trusts, so each
expectation belongs to a configuration. The base configuration of a vector is: a
key resolver over exactly its ``pq_trusted_keys`` if it has that member, otherwise
no resolver; no binding store; a receipt's own ``pub`` not trusted. Under it,
``pq-required`` rejects a receipt whose key only the receipt itself vouches for.
``pq_variants`` restates the expectation for other configurations of the same
receipt: a resolver that holds keys per issuer (``pq_trusted_keys``: each key is
trusted for the issuer it is listed under and for nobody else), a binding store with
a pin for the issuer (``pq_pinned_keys``), or the opt-in ``pq_trust_inline_pub``.

Run::

    pytest conformance/arp/test_arp_v01_pq.py

The tests of the profile itself need the ``pq`` extra and are skipped without
it; with ``SM_ARP_REQUIRE_PQ=1`` (set in CI) a missing extra is an error.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
from pathlib import Path

import jcs
import pytest
from cryptography.exceptions import InvalidSignature
from jsonschema import Draft202012Validator

from conformance.arp import (
    PQ_EXTENSION_KEY,
    PQ_POLICIES,
    SCHEMA_DIR,
    _pubkey_from_did,
    compute_chain_link,
    validate_schema,
    verify_pq_signatures,
    verify_receipt,
    verify_signature,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
PLAIN_VECTORS_DIR = REPO_ROOT / "vectors" / "arp" / "0.1"
VECTORS_DIR = REPO_ROOT / "vectors" / "arp" / "0.1-pq-signatures"
ALL_VECTORS = sorted(VECTORS_DIR.glob("*.json"))
PROFILE = "pq-signatures"
PROFILE_POLICIES = ("auto", "pq-required")
KEY_SOURCES = ("resolver", "pinned", "inline")

EXPECTED_STAGE = {
    "verify_pass": "accepted",
    "schema_fail": "schema",
    "signature_fail": "signature",
    "pq_signature_fail": "pq_signature",
    "hash_chain_fail": "hash_chain",
}


def _load(path: Path) -> dict:
    return json.loads(path.read_text())


def _require_pq() -> None:
    """Skip without a working ML-DSA backend; fail instead when CI says it must be there."""
    try:
        from sm_signing import SigAlg, load_signer

        load_signer(SigAlg.ML_DSA_65, bytes(32)).sign(b"probe")
    except Exception as exc:
        if os.environ.get("SM_ARP_REQUIRE_PQ") == "1":
            raise RuntimeError("SM_ARP_REQUIRE_PQ=1 but ML-DSA is not usable here") from exc
        pytest.skip("needs the 'pq' extra (pip install -e '.[pq]')")


def _configurations(v: dict) -> list[tuple[str, dict]]:
    """``(name, configuration)`` for a vector: its base configuration, then each
    of its ``pq_variants``. A configuration holds ``expected_pq`` and whichever of
    ``pq_trusted_keys``, ``pq_pinned_keys`` and ``pq_trust_inline_pub`` it sets."""
    base = {"expected_pq": v["expected_pq"]}
    if "pq_trusted_keys" in v:
        base["pq_trusted_keys"] = v["pq_trusted_keys"]
    return [("base", base), *v.get("pq_variants", {}).items()]


def _resolver(config: dict):
    """The key resolver a configuration prescribes, or none.

    ``pq_trusted_keys`` is ``{issuer_did: {kid: multibase}}``. The resolver
    answers for the issuer it is asked about and for nobody else: an issuer that
    is not listed gets ``None``; a listed issuer gets the key for ``kid``, or, for
    a ``kid`` it does not hold, its own (first) key, so that the entry fails with
    ``kid-mismatch`` (``conformance.md`` §2.1)."""
    trusted = config.get("pq_trusted_keys")
    if not trusted:
        return None
    from sm_signing import multikey_decode

    keys = {
        issuer: {kid: bytes(multikey_decode(encoded)[1]) for kid, encoded in held.items()}
        for issuer, held in trusted.items()
    }

    def resolve(issuer_did: str, alg: str, kid: str) -> bytes | None:
        held = keys.get(issuer_did)
        if not held:
            return None
        return held.get(kid, next(iter(held.values())))

    return resolve


def _store(config: dict):
    """The binding store a configuration prescribes: one holding exactly its
    ``pq_pinned_keys``, or none."""
    pinned = config.get("pq_pinned_keys")
    if not pinned:
        return None
    from sm_signing import InMemoryBindingStore, SigAlg

    store = InMemoryBindingStore()
    for subject, key in pinned.items():
        store.pin(subject, SigAlg(key["alg"]), key["kid"], pub=key.get("pub"))
    return store


def _pinned(store, config: dict) -> dict:
    """What ``store`` holds for the subjects a configuration pins."""
    return {
        subject: (str(store.get(subject).alg), store.get(subject).kid)
        for subject in config.get("pq_pinned_keys", {})
    }


def _cases() -> list:
    """One pytest case per (vector, configuration)."""
    return [
        pytest.param(path, name, id=f"{path.stem}/{name}")
        for path in ALL_VECTORS
        for name, _ in _configurations(_load(path))
    ]


@pytest.fixture(scope="module")
def chain_priors() -> dict[str, dict]:
    """Prior-receipt lookup over the profile vectors every verifier accepts
    (pq-10 links to pq-01)."""
    return {
        compute_chain_link(v["receipt"]): v["receipt"]
        for v in map(_load, ALL_VECTORS)
        if v["expected_outcome"] == "verify_pass"
    }


def _assert_outcome(v: dict, result, expected_outcome: str, label: str) -> None:
    stage = EXPECTED_STAGE[expected_outcome]
    assert result.stage == stage, (
        f"{v['id']} ({label}): expected {expected_outcome}, got {result.stage}: {result.detail}"
    )
    assert result.ok is (expected_outcome == "verify_pass")


# ── the corpus ─────────────────────────────────────────────────────


def test_profile_vectors_are_present_marked_and_separate() -> None:
    assert len(ALL_VECTORS) == 10, f"{len(ALL_VECTORS)} profile vectors found in {VECTORS_DIR}"
    for path in ALL_VECTORS:
        v = _load(path)
        assert v["id"] == path.stem
        assert v["profile"] == PROFILE
        assert v["expected_outcome"] in ("verify_pass", "signature_fail")
        for name, config in _configurations(v):
            assert set(config) <= {
                "description",
                "expected_pq",
                "pq_trusted_keys",
                "pq_pinned_keys",
                "pq_trust_inline_pub",
            }, f"{v['id']}/{name}: a member this harness would silently ignore"
            assert config.get("pq_trust_inline_pub", True) is True
            assert set(config["expected_pq"]) == set(PROFILE_POLICIES)
            for expected in config["expected_pq"].values():
                assert expected["outcome"] in EXPECTED_STAGE
                if expected["outcome"] != "signature_fail":
                    assert expected["pq_status"] in ("verified", "failed", "not-checked")
                    assert expected["pq_reason"]
                    assert expected.get("pq_key_source", "inline") in KEY_SOURCES
                    # Verified always names the source of the key it rests on.
                    assert (expected["pq_status"] != "verified") or "pq_key_source" in expected
        assert v["receipt"]["version"] == "arp/0.1"


def test_profile_vectors_state_the_trusted_key_rule() -> None:
    """The corpus must keep saying what changed the verdicts: a receipt that
    carries its own key is rejected by ``pq-required`` until the verifier trusts
    that key. Needs no post-quantum code: it reads the stated expectations."""
    stated = {
        (v["id"], name): config["expected_pq"]
        for v in map(_load, ALL_VECTORS)
        for name, config in _configurations(v)
    }
    untrusted = {
        "outcome": "pq_signature_fail",
        "pq_status": "not-checked",
        "pq_reason": "key-untrusted",
        "pq_key_source": "inline",
    }
    for vector in ("pq-01-hybrid-with-pub", "pq-10-hybrid-chain-linked"):
        assert stated[(vector, "base")]["auto"]["outcome"] == "verify_pass"
        assert stated[(vector, "base")]["pq-required"] == untrusted
        trusted = stated[(vector, "trusted-key")]["pq-required"]
        assert (trusted["outcome"], trusted["pq_key_source"]) == ("verify_pass", "resolver")
    # No configuration accepts under `pq-required` on an inline key, except the opt-in.
    for (vector, name), expected in stated.items():
        required = expected["pq-required"]
        if required["outcome"] == "verify_pass" and required["pq_key_source"] == "inline":
            assert name == "trust-inline-pub", (vector, name)
    # A key registered for another issuer is no trusted key for this one (§5.1).
    foreign = [key for key in stated if key[1] == "key-trusted-for-another-issuer"]
    assert len(foreign) == 2
    for key in foreign:
        assert stated[key]["pq-required"]["outcome"] == "pq_signature_fail", key
        assert stated[key]["auto"]["pq_status"] != "verified", key
    assert len(stated) == 22  # 10 base configurations and 12 variants


def test_plain_corpus_is_untouched_by_the_profile() -> None:
    """The default conformance run is the plain ``arp/0.1`` corpus. It has no
    profile vector and no receipt with a container, so every plain vector gets
    the same verdict whether or not the verifier implements the profile."""
    plain = sorted(PLAIN_VECTORS_DIR.glob("*.json"))
    assert len(plain) == 29
    for path in plain:
        v = _load(path)
        assert "profile" not in v and "expected_pq" not in v
        receipt = v["receipt"]
        assert PQ_EXTENSION_KEY not in (receipt.get("extensions") or {})
        mode = v.get("verifier_mode", "strict")
        classical = verify_receipt(receipt, mode=mode, pq_policy="classical")
        default = verify_receipt(receipt, mode=mode)
        assert (classical.ok, classical.stage) == (default.ok, default.stage), v["id"]
        assert default.pq_present is False and default.pq_status == "not-checked"


def test_unknown_pq_policy_is_rejected() -> None:
    receipt = _load(ALL_VECTORS[0])["receipt"]
    for bad in ("required", "PQ-REQUIRED", "", None):
        with pytest.raises(ValueError, match="unknown pq_policy"):
            verify_receipt(receipt, pq_policy=bad)
        with pytest.raises(ValueError, match="unknown pq_policy"):
            verify_pq_signatures(receipt, policy=bad)
    assert PQ_POLICIES == ("classical", "auto", "pq-required")
    # A switch that widens what is trusted must be a bool, not something truthy.
    for bad in ("false", 1, None):
        with pytest.raises(TypeError, match="must be a bool"):
            verify_receipt(receipt, pq_trust_inline_pub=bad)


# ── a verifier that does not implement the profile ─────────────────


@pytest.mark.parametrize("vector_path", ALL_VECTORS, ids=lambda p: p.stem)
def test_verdict_without_the_profile(vector_path: Path, chain_priors: dict[str, dict]) -> None:
    """``expected_outcome``: policy ``classical`` ignores the container."""
    v = _load(vector_path)
    result = verify_receipt(
        v["receipt"],
        mode=v.get("verifier_mode", "strict"),
        prior_receipts=chain_priors,
        pq_policy="classical",
    )
    _assert_outcome(v, result, v["expected_outcome"], "classical")
    assert result.pq_status == "not-checked"


@pytest.mark.parametrize("vector_path", ALL_VECTORS, ids=lambda p: p.stem)
def test_verdict_of_plain_arp_0_1_verification(vector_path: Path) -> None:
    """The same expectation with no profile code on the path at all: the receipt
    schema as published, then Ed25519 over the JCS bytes of the receipt without
    ``signature`` (spec §6.1-§6.3), written out here from scratch. This is what an
    independent ``arp/0.1`` implementation does with a hybrid receipt."""
    v = _load(vector_path)
    receipt = v["receipt"]
    assert validate_schema(receipt).ok, f"{v['id']}: a hybrid receipt must pass the receipt schema"
    body = {k: val for k, val in receipt.items() if k != "signature"}
    try:
        _pubkey_from_did(receipt["issuer_did"]).verify(
            base64.b64decode(receipt["signature"], validate=True), jcs.canonicalize(body)
        )
        verified = True
    except InvalidSignature:
        verified = False
    assert verified is (v["expected_outcome"] == "verify_pass"), v["id"]
    assert verify_signature(receipt).ok is verified


@pytest.mark.parametrize("vector_path", ALL_VECTORS, ids=lambda p: p.stem)
def test_verdict_without_the_pq_extra(
    vector_path: Path, chain_priors: dict[str, dict], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A verifier that knows the profile but has no implementation installed
    (pq-signatures.md §5.3): ``auto`` accepts what plain verification accepts and
    reports ``not-checked``; ``pq-required`` rejects everything."""
    monkeypatch.setitem(sys.modules, "sm_signing", None)
    v = _load(vector_path)
    receipt = v["receipt"]
    mode = v.get("verifier_mode", "strict")
    auto = verify_receipt(receipt, mode=mode, prior_receipts=chain_priors, pq_policy="auto")
    _assert_outcome(v, auto, v["expected_outcome"], "auto, no extra")
    assert auto.pq_status == "not-checked"
    required = verify_receipt(
        receipt, mode=mode, prior_receipts=chain_priors, pq_policy="pq-required"
    )
    assert required.ok is False
    if v["expected_outcome"] == "verify_pass":
        present = PQ_EXTENSION_KEY in (receipt.get("extensions") or {})
        reason = "backend-unavailable" if present else "no-container"
        assert (auto.pq_present, auto.pq_reason) == (present, reason)
        assert (required.stage, required.pq_reason) == ("pq_signature", reason)


# ── a verifier that implements the profile ─────────────────────────


@pytest.mark.parametrize("policy", PROFILE_POLICIES)
@pytest.mark.parametrize(("vector_path", "configuration"), _cases())
def test_verdict_with_the_profile(
    vector_path: Path, configuration: str, policy: str, chain_priors: dict[str, dict]
) -> None:
    """``expected_pq[policy]`` of every configuration of every vector: outcome,
    ``pq_status``, ``pq_reason`` and ``pq_key_source``."""
    _require_pq()
    v = _load(vector_path)
    config = dict(_configurations(v))[configuration]
    expected = config["expected_pq"][policy]
    store = _store(config)
    result = verify_receipt(
        v["receipt"],
        mode=v.get("verifier_mode", "strict"),
        prior_receipts=chain_priors,
        pq_policy=policy,
        pq_key_resolver=_resolver(config),
        pq_binding_store=store,
        pq_trust_inline_pub=config.get("pq_trust_inline_pub", False),
    )
    label = f"{configuration}, {policy}"
    _assert_outcome(v, result, expected["outcome"], label)
    if "pq_status" in expected:
        assert result.pq_status == expected["pq_status"], f"{v['id']} ({label}): {result}"
        assert result.pq_reason == expected["pq_reason"], f"{v['id']} ({label}): {result}"
        assert result.pq_key_source == expected.get("pq_key_source"), (
            f"{v['id']} ({label}): {result}"
        )
    # "Not checked" is never reported as verified, and a failure is never accepted.
    assert not (result.pq_status == "failed" and result.ok)
    if result.pq_status == "verified":
        assert result.ok and result.pq_present
        assert result.pq_key_source in KEY_SOURCES
    # Verification reads the binding store. It does not write to it.
    if store is not None:
        assert _pinned(store, config) == {
            subject: (key["alg"], key["kid"]) for subject, key in config["pq_pinned_keys"].items()
        }


def test_pq_required_never_rests_on_the_receipts_own_key(chain_priors: dict[str, dict]) -> None:
    """The rule the vectors exist to pin, checked on the verifier instead of on
    the stated expectations: with no resolver and no binding store, ``pq-required``
    accepts no profile vector at all, whatever the vector carries."""
    _require_pq()
    for path in ALL_VECTORS:
        v = _load(path)
        result = verify_receipt(v["receipt"], prior_receipts=chain_priors, pq_policy="pq-required")
        assert result.ok is False, v["id"]
        assert result.pq_status != "verified", v["id"]


def test_verification_does_not_pin_unless_asked(chain_priors: dict[str, dict]) -> None:
    """A store that is empty before a verification is empty after it, under every
    policy, unless ``pq_pin_new`` is given."""
    _require_pq()
    from sm_signing import InMemoryBindingStore

    v = _load(VECTORS_DIR / "pq-01-hybrid-with-pub.json")
    receipt, issuer = v["receipt"], v["receipt"]["issuer_did"]
    resolver = _resolver(v["pq_variants"]["trusted-key"])
    store = InMemoryBindingStore()
    for policy in PQ_POLICIES:
        assert verify_receipt(
            receipt, pq_policy=policy, pq_key_resolver=resolver, pq_binding_store=store
        ).ok
        assert store.get(issuer) is None, policy
    with pytest.raises(ValueError, match="pin_new needs a binding store"):
        verify_receipt(receipt, pq_pin_new=True)
    pinned = verify_receipt(
        receipt,
        pq_policy="pq-required",
        pq_key_resolver=resolver,
        pq_binding_store=store,
        pq_pin_new=True,
    )
    assert pinned.ok and store.get(issuer) is not None
    # From now on the pin is a commitment under `auto` too (pq-08 is the same issuer).
    plain = _load(VECTORS_DIR / "pq-08-no-container.json")["receipt"]
    assert plain["issuer_did"] == issuer
    after = verify_receipt(plain, pq_binding_store=store)
    assert (after.ok, after.stage, after.pq_reason) == (False, "pq_signature", "no-container")


def test_default_policy_is_auto() -> None:
    _require_pq()
    tampered = _load(VECTORS_DIR / "pq-04-pq-signature-tampered.json")["receipt"]
    result = verify_receipt(tampered)
    assert (result.ok, result.stage, result.pq_reason) == (False, "pq_signature", "bad-signature")


def test_signing_input_digests() -> None:
    """``pq_signing_input_sha256`` is the SHA-256 of the ML-DSA signing input:
    the profile identifier, a zero byte, and the receipt's §6.1 canonical bytes with
    every entry's ``sig`` removed."""
    _require_pq()
    from sm_signing import strip_signatures

    checked = 0
    for path in ALL_VECTORS:
        v = _load(path)
        if "pq_signing_input_sha256" not in v:
            continue
        receipt = v["receipt"]
        body = {k: val for k, val in receipt.items() if k != "signature"}
        body["extensions"] = dict(receipt["extensions"])
        body["extensions"][PQ_EXTENSION_KEY] = strip_signatures(
            receipt["extensions"][PQ_EXTENSION_KEY]
        )
        message = b"sm-signing/hybrid/v1\x00" + jcs.canonicalize(body)
        assert hashlib.sha256(message).hexdigest() == v["pq_signing_input_sha256"], v["id"]
        checked += 1
    assert checked == 7


def test_witness_appended_to_a_hybrid_receipt_changes_nothing() -> None:
    """Witness co-signatures stay detached (spec §5.1): one appended after issuance
    leaves the Ed25519 signature, the ML-DSA signature and the chain link intact."""
    _require_pq()
    receipt = _load(VECTORS_DIR / "pq-01-hybrid-with-pub.json")["receipt"]
    witnessed = json.loads(json.dumps(receipt))
    witnessed["evidence"] = {
        "witness_signatures": [
            {
                "witness_did": receipt["principal_did"],
                "signature": base64.b64encode(bytes(64)).decode(),
            }
        ]
    }
    v = _load(VECTORS_DIR / "pq-01-hybrid-with-pub.json")
    result = verify_receipt(
        witnessed,
        pq_policy="pq-required",
        pq_key_resolver=_resolver(v["pq_variants"]["trusted-key"]),
    )
    assert result.ok and (result.pq_status, result.pq_key_source) == ("verified", "resolver")
    assert compute_chain_link(witnessed) == compute_chain_link(receipt)


# ── the extension value schema ─────────────────────────────────────


def test_extension_value_schema() -> None:
    """``schema/arp/0.1/pq-signatures.schema.json`` describes the container. It is
    not part of the receipt schema: the receipt schema accepts every profile
    vector (see above), including the ones whose container is malformed."""
    schema = json.loads((SCHEMA_DIR / "pq-signatures.schema.json").read_text())
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    conforms = {}
    for path in ALL_VECTORS:
        v = _load(path)
        extensions = v["receipt"].get("extensions") or {}
        if PQ_EXTENSION_KEY in extensions:
            conforms[v["id"]] = not list(validator.iter_errors(extensions[PQ_EXTENSION_KEY]))
    assert conforms == {
        "pq-01-hybrid-with-pub": True,
        "pq-02-hybrid-without-pub-key-resolved": True,
        "pq-03-hybrid-without-pub-key-unavailable": True,
        # Well-formed containers whose defect only cryptography can see.
        "pq-04-pq-signature-tampered": True,
        "pq-05-kid-mismatch": True,
        "pq-06-unknown-alg": False,
        "pq-07-malformed-container": False,
        "pq-10-hybrid-chain-linked": True,
    }
    for bad in (None, "x", [], {}, {"v": 1}, {"v": 2, "signatures": [{}]}, {"v": True}):
        assert list(validator.iter_errors(bad)), bad
    for name in ("receipt.schema.json", "common.schema.json"):
        assert "pq-signatures" not in (SCHEMA_DIR / name).read_text()
