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
    ``pq_status`` and ``pq_reason``.

Outcomes add ``pq_signature_fail`` (stage ``pq_signature``) to those of
``test_arp_v01.py``.

A vector that carries ``pq_public_keys`` is verified with a key resolver over
exactly those keys; a vector without it is verified with no resolver.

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


def _resolver(v: dict):
    """The key resolver the vector prescribes: its ``pq_public_keys``, or none."""
    published = v.get("pq_public_keys")
    if not published:
        return None
    from sm_signing import multikey_decode

    keys = {kid: multikey_decode(encoded)[1] for kid, encoded in published.items()}
    return lambda alg, kid: keys.get(kid)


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
        assert set(v["expected_pq"]) == set(PROFILE_POLICIES)
        for expected in v["expected_pq"].values():
            assert expected["outcome"] in EXPECTED_STAGE
            if expected["outcome"] != "signature_fail":
                assert expected["pq_status"] in ("verified", "failed", "not-checked")
                assert expected["pq_reason"]
        assert v["receipt"]["version"] == "arp/0.1"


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
@pytest.mark.parametrize("vector_path", ALL_VECTORS, ids=lambda p: p.stem)
def test_verdict_with_the_profile(
    vector_path: Path, policy: str, chain_priors: dict[str, dict]
) -> None:
    """``expected_pq[policy]``: outcome, ``pq_status`` and ``pq_reason``."""
    _require_pq()
    v = _load(vector_path)
    expected = v["expected_pq"][policy]
    result = verify_receipt(
        v["receipt"],
        mode=v.get("verifier_mode", "strict"),
        prior_receipts=chain_priors,
        pq_policy=policy,
        pq_key_resolver=_resolver(v),
    )
    _assert_outcome(v, result, expected["outcome"], policy)
    if "pq_status" in expected:
        assert result.pq_status == expected["pq_status"], f"{v['id']} ({policy}): {result}"
        assert result.pq_reason == expected["pq_reason"], f"{v['id']} ({policy}): {result}"
    # "Not checked" is never reported as verified, and a failure is never accepted.
    assert not (result.pq_status == "failed" and result.ok)
    if result.pq_status == "verified":
        assert result.ok and result.pq_present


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
    result = verify_receipt(witnessed, pq_policy="pq-required")
    assert result.ok and result.pq_status == "verified"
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
