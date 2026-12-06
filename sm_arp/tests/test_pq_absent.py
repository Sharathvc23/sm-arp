"""Behaviour without the ``pq`` extra (``spec/arp/0.1/pq-signatures.md`` §5.3).

``sm_arp`` must import and work without the hybrid profile implementation. These
tests run in every environment: the ``no_pq`` fixture makes the implementation
unimportable, which is exactly what an install without the extra looks like, and
in such an install the fixture changes nothing.

Rules pinned here, and the wrong answers they exclude:
  * ``auto``: a container is not examined; the receipt is accepted on its Ed25519
    signature and reported ``not-checked`` / ``backend-unavailable``. Wrong
    answer: ``verified``.
  * ``pq-required``: rejected. Wrong answer: accepted because nothing could be
    checked (a silent downgrade).
  * issuing a hybrid receipt: an error that says what to install. Wrong answer: a
    receipt silently issued without the post-quantum signature.
"""

from __future__ import annotations

import base64
import copy
import json
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any, cast

import pytest

from sm_arp import (
    PQ_EXTENSION_KEY,
    Identity,
    PQUnavailableError,
    VerifyResult,
    build_action,
    issue_receipt,
    pq_available,
    pq_signing_input,
    verify_receipt,
    verify_signature,
)
from sm_arp.tests.pq_support import (
    PLAIN_VECTORS_DIR,
    PQ_VECTOR_PATHS,
    REPO_ROOT,
    load_vector,
)


@pytest.fixture
def no_pq(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Make the hybrid profile implementation unimportable for one test."""
    monkeypatch.setitem(sys.modules, "sm_signing", None)
    yield


def _has_container(receipt: dict[str, Any]) -> bool:
    extensions = receipt.get("extensions")
    return isinstance(extensions, dict) and PQ_EXTENSION_KEY in extensions


def test_availability_is_reported(no_pq: None) -> None:
    assert pq_available() is False


@pytest.mark.parametrize("path", PQ_VECTOR_PATHS, ids=lambda p: p.stem)
def test_profile_vectors_without_the_extra(path: Path, no_pq: None) -> None:
    v = load_vector(path)
    receipt = v["receipt"]
    plain_ok = v["expected_outcome"] == "verify_pass"
    present = _has_container(receipt)

    classical = verify_receipt(receipt, pq_policy="classical")
    assert classical.ok is plain_ok

    auto = verify_receipt(receipt)  # the default policy
    assert auto.ok is plain_ok, f"{v['id']}: {auto}"
    assert auto.pq_verified is None and auto.pq_status == "not-checked"
    assert auto.pq_present is present

    required = verify_receipt(receipt, pq_policy="pq-required")
    assert required.ok is False, f"{v['id']}: {required}"
    assert required.pq_verified is None

    if plain_ok:
        reason = "backend-unavailable" if present else "no-container"
        assert (auto.stage, auto.pq_reason) == ("accepted", reason)
        assert (required.stage, required.pq_reason) == ("pq_signature", reason)
        assert required.classical_ok is True
        assert verify_signature(receipt, pq_policy="pq-required").stage == "pq_signature"
    else:
        assert auto.stage == required.stage == "signature"


def test_a_container_is_not_examined_without_the_extra(no_pq: None) -> None:
    """Even a container that is plainly malformed is only reported as not checked:
    without the extra this verifier does not implement the profile."""
    me = Identity.generate()
    action = build_action(category="data_shared", human_summary="x")
    for value in (None, "text", {"v": 1, "signatures": []}, {"v": 99}):
        r = issue_receipt(
            me, principal_did=me.did, action=action, extensions={PQ_EXTENSION_KEY: value}
        )
        res = verify_receipt(r)
        assert res.ok and res.pq_present is True
        assert (res.pq_status, res.pq_reason) == ("not-checked", "backend-unavailable")
        assert "pq" in res.pq_detail and "install" in res.pq_detail
        assert not verify_receipt(r, pq_policy="pq-required").ok


def test_issuing_a_hybrid_receipt_without_the_extra_raises(no_pq: None) -> None:
    me = Identity.generate()
    action = build_action(category="data_shared", human_summary="x")
    with pytest.raises(PQUnavailableError, match=r"sm-arp\[pq\]"):
        issue_receipt(me, principal_did=me.did, action=action, pq_signer=cast(Any, object()))
    hybrid = load_vector(PQ_VECTOR_PATHS[0])["receipt"]
    with pytest.raises(PQUnavailableError, match=r"sm-arp\[pq\]"):
        pq_signing_input(hybrid)
    # Ordinary issuing and verifying are untouched.
    plain = issue_receipt(me, principal_did=me.did, action=action)
    res = verify_receipt(plain)
    assert res.ok and (res.pq_present, res.pq_reason) == (False, "no-container")


def test_unknown_policy_still_raises_without_the_extra(no_pq: None) -> None:
    hybrid = load_vector(PQ_VECTOR_PATHS[0])["receipt"]
    with pytest.raises(ValueError, match="unknown pq_policy"):
        verify_receipt(hybrid, pq_policy="pq-optional")


def test_the_harness_reports_the_same_without_the_extra(no_pq: None) -> None:
    from conformance.arp import verify_receipt as conf_verify

    hybrid = load_vector(PQ_VECTOR_PATHS[0])["receipt"]
    auto = conf_verify(hybrid)
    assert auto.ok and (auto.pq_status, auto.pq_reason) == ("not-checked", "backend-unavailable")
    required = conf_verify(hybrid, pq_policy="pq-required")
    assert (required.ok, required.stage) == (False, "pq_signature")
    assert conf_verify(hybrid, pq_policy="classical").ok

    # Like the library (spec §5.3): a store with no pin for the issuer changes
    # nothing; a pinned issuer is rejected, because the pin cannot be honoured.
    def store_pinning(*subjects: str) -> Any:
        return type(
            "Store",
            (),
            {
                "get": lambda self, s: object() if s in subjects else None,
                "pin": lambda *a, **k: None,
            },
        )()

    for receipt in (hybrid, load_vector(PQ_VECTOR_PATHS[7])["receipt"]):
        unpinned = conf_verify(receipt, pq_binding_store=store_pinning())
        assert unpinned.ok and unpinned.pq_status == "not-checked"
        assert unpinned.pq_pin_required is False
        pinned_store = store_pinning(receipt["issuer_did"])
        refused = conf_verify(receipt, pq_binding_store=pinned_store)
        assert (refused.ok, refused.stage, refused.pq_status, refused.pq_pin_required) == (
            False,
            "pq_signature",
            "not-checked",
            True,
        )
        assert conf_verify(receipt, pq_policy="classical", pq_binding_store=pinned_store).ok
        # An issuer_did in another spelling is not looked up as a second name.
        aliased = dict(receipt, issuer_did=receipt["issuer_did"] + " ")
        assert conf_verify(aliased, pq_binding_store=store_pinning()).ok is False


# ── defaults that hold with or without the extra ────────────────────────────


def test_default_issuance_is_byte_for_byte_unchanged() -> None:
    """Without ``pq_signer`` and ``extensions``, ``issue_receipt`` produces exactly
    the receipt it always did: it reproduces vector 01 from the vector's own key."""
    v01 = load_vector(PLAIN_VECTORS_DIR / "01-basic-purchase.json")
    expected = v01["receipt"]
    issuer = Identity.from_seed(base64.b64decode(v01["private_keys"]["issuer"]))
    r = issue_receipt(
        issuer,
        principal_did=expected["principal_did"],
        action=copy.deepcopy(expected["action"]),
        receipt_id=expected["receipt_id"],
        issued_at=expected["issued_at"],
    )
    assert json.dumps(r) == json.dumps(expected)
    defaults: list[dict[str, Any]] = [
        {"pq_signer": None},
        {"extensions": None},
        {"extensions": {}},
        {"include_pq_pub": False},
    ]
    for kw in defaults:
        again = issue_receipt(
            issuer,
            principal_did=expected["principal_did"],
            action=copy.deepcopy(expected["action"]),
            receipt_id=expected["receipt_id"],
            issued_at=expected["issued_at"],
            **kw,
        )
        assert json.dumps(again) == json.dumps(expected), kw


def test_verify_result_stays_compatible() -> None:
    """Existing callers build and compare ``VerifyResult`` positionally."""
    res = VerifyResult(True, "accepted", "receipt verifies")
    assert res == VerifyResult.accepted()
    assert (res.classical_ok, res.pq_present, res.pq_status) == (None, False, "not-checked")
    assert res.pq_reason == "not-evaluated" and res.pq_verified is None
    # The signature report does not take part in equality.
    assert VerifyResult(True, "accepted", "receipt verifies", pq_status="verified") == res
    assert VerifyResult(False, "pq_signature", "x", pq_status="failed").pq_verified is False
    assert VerifyResult(True, "accepted", "x", pq_status="verified").pq_verified is True
    me = Identity.generate()
    plain = issue_receipt(
        me, principal_did=me.did, action=build_action(category="data_shared", human_summary="x")
    )
    assert verify_receipt(plain) == VerifyResult.accepted()
    assert verify_signature(plain) == VerifyResult.accepted()


_PROBE = """
import json, sys
sys.modules["sm_signing"] = None  # as if the extra were not installed
import sm_arp
from sm_arp import Identity, build_action, issue_receipt, verify_receipt
me = Identity.generate()
r = issue_receipt(me, principal_did=me.did,
                  action=build_action(category="data_shared", human_summary="x"))
assert verify_receipt(r).ok
hybrid = json.load(open(sys.argv[1]))["receipt"]
res = verify_receipt(hybrid)
assert res.ok and res.pq_status == "not-checked" and res.pq_reason == "backend-unavailable", res
assert not verify_receipt(hybrid, pq_policy="pq-required").ok
print("ok")
"""

_LAZY = """
import json, sys
import sm_arp
from sm_arp import Identity, build_action, issue_receipt, verify_receipt
me = Identity.generate()
r = issue_receipt(me, principal_did=me.did,
                  action=build_action(category="data_shared", human_summary="x"))
assert verify_receipt(r).ok and verify_receipt(r, pq_policy="auto").ok
hybrid = json.load(open(sys.argv[1]))["receipt"]
assert verify_receipt(hybrid, pq_policy="classical").ok
assert "sm_signing" not in sys.modules, "the pq extra was imported on a path that does not need it"
print("ok")
"""


@pytest.mark.parametrize("script", [_PROBE, _LAZY], ids=["absent", "lazy"])
def test_in_a_fresh_interpreter(script: str) -> None:
    """``import sm_arp`` works with the extra missing, and with the extra present
    it is not imported until a container actually has to be checked."""
    done = subprocess.run(
        [sys.executable, "-c", script, str(PQ_VECTOR_PATHS[0])],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "ok"
