"""Every verify function returns a verdict for hostile data, and bounds an
identifier before it decodes it. Needs no ``pq`` extra.

Spec: ``spec/arp/0.1/pq-signatures.md`` §5.6; ``spec.md`` §6.3.

WAYS TO GET A WRONG ANSWER WITHOUT AN EXCEPTION (each has a test)
  1. one ``issuer_did`` accepted under several spellings
                                    -> ``test_issuer_did_has_one_spelling``
  2. a verifier that spends seconds on one receipt it then rejects
                                    -> ``test_an_overlong_issuer_did_is_not_decoded``
And the exceptions themselves, which a caller that catches broadly turns into a
bypass or an outage -> ``test_wrong_typed_fields_are_rejections``.
"""

from __future__ import annotations

import base64
import copy
import math
from typing import Any

import base58
import pytest

from sm_arp import (
    Identity,
    build_action,
    canonical_bytes,
    chain_link,
    issue_receipt,
    verify_authority_chain,
    verify_hash_chain,
    verify_receipt,
    verify_signature,
)
from sm_arp.identity import MAX_DID_KEY_CHARS, pubkey_from_did
from sm_arp.vrp import pubkey_from_did_key


def _sign(body: dict[str, Any], issuer: Identity) -> dict[str, Any]:
    """Sign ``body`` as it stands, bypassing ``issue_receipt``'s input checks."""
    body = copy.deepcopy(body)
    body.pop("signature", None)
    body["signature"] = base64.b64encode(
        issuer.sign(canonical_bytes(body, include_signature=False))
    ).decode()
    return body


@pytest.fixture
def issuer() -> Identity:
    return Identity.generate()


@pytest.fixture
def receipt(issuer: Identity) -> dict[str, Any]:
    return issue_receipt(
        issuer,
        principal_did=issuer.did,
        action=build_action(category="purchase", human_summary="Bought paper."),
        issued_at="2026-12-01T10:00:00Z",
    )


# ── identifiers ──────────────────────────────────────────────────────────────


def test_an_overlong_issuer_did_is_not_decoded(
    receipt: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rejected before base58 decoding, whose cost grows with the square of the
    length: decoding is made to fail the test if it is reached."""

    def never(*_: Any, **__: Any) -> bytes:
        raise AssertionError("an over-long issuer_did was decoded")

    monkeypatch.setattr(base58, "b58decode", never)
    long_did = "did:key:z" + "6" * 100_000
    hostile = dict(receipt, issuer_did=long_did)
    for mode in ("strict", "tolerant"):
        res = verify_receipt(hostile, mode=mode)
        assert (res.ok, res.stage) == (False, "signature")
        assert str(MAX_DID_KEY_CHARS) in res.detail
    for did in (long_did, "did:key:z" + "6" * (MAX_DID_KEY_CHARS - 8)):
        with pytest.raises(ValueError, match="limit"):
            pubkey_from_did(did)
        with pytest.raises(ValueError):
            pubkey_from_did_key(did)


def test_issuer_did_has_one_spelling(issuer: Identity, receipt: dict[str, Any]) -> None:
    """A receipt signed over another spelling of the issuer's ``did:key`` (which
    the base58 decoder would map to the same key) is rejected, with or without a
    binding store."""
    for suffix in (" ", "\t", "\n", "   "):
        alias = _sign(dict(receipt, issuer_did=issuer.did + suffix), issuer)
        res = verify_receipt(alias)
        assert (res.ok, res.stage) == (False, "structure"), repr(suffix)
        assert verify_signature(alias).ok is False, repr(suffix)
        with pytest.raises(ValueError):
            pubkey_from_did(issuer.did + suffix)
    for wrong in (None, 5, ["did:key:z"], b"did:key:z"):
        with pytest.raises(ValueError):
            pubkey_from_did(wrong)  # type: ignore[arg-type]
    assert pubkey_from_did(issuer.did).public_bytes_raw() == base58.b58decode(issuer.did[9:])[2:]
    assert verify_receipt(receipt).ok


# ── wrong-typed fields ───────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("human_summary", 5),
        ("human_summary", None),
        ("outcome", ["completed"]),
        ("outcome", {"x": 1}),
        ("category", ["purchase"]),
        ("category", 7),
    ],
)
def test_wrong_typed_fields_are_rejections(
    issuer: Identity, receipt: dict[str, Any], field: str, value: Any
) -> None:
    body = copy.deepcopy(receipt)
    body["action"][field] = value
    signed = _sign(body, issuer)
    for mode in ("strict", "tolerant"):
        res = verify_receipt(signed, mode=mode)
        assert (res.ok, res.stage) == (False, "structure"), (field, value, mode)


def test_a_wrong_typed_grant_reference_is_a_rejection(
    issuer: Identity, receipt: dict[str, Any]
) -> None:
    body = copy.deepcopy(receipt)
    body["action"]["granted_by_receipt_id"] = ["a", "b"]
    signed = _sign(body, issuer)
    assert verify_receipt(signed, grants={}).stage == "structure"
    assert verify_authority_chain(signed, {}).stage == "authority_chain"
    for junk in ("not-a-receipt", None, 5, {"action": "x"}):
        assert verify_authority_chain(junk, {}).ok is False  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "poison",
    ["\ud800", math.nan, math.inf, 2**64 * 10**300],
    ids=["lone-surrogate", "nan", "infinity", "huge-int"],
)
def test_a_predecessor_that_cannot_be_canonicalized_is_a_chain_failure(
    issuer: Identity, receipt: dict[str, Any], poison: Any
) -> None:
    prior = copy.deepcopy(receipt)
    prior["action"]["human_summary"] = poison
    successor = issue_receipt(
        issuer,
        principal_did=issuer.did,
        action=build_action(category="purchase", human_summary="Again."),
        previous_receipt_hash=chain_link(receipt),
    )
    res = verify_hash_chain(successor, prior)
    assert (res.ok, res.stage) == (False, "hash_chain")
    full = verify_receipt(successor, prior=prior, check_chain=True)
    assert (full.ok, full.stage) == (False, "hash_chain")


def test_a_deeply_nested_receipt_is_a_rejection(issuer: Identity, receipt: dict[str, Any]) -> None:
    deep: Any = "x"
    for _ in range(5_000):
        deep = {"a": deep}
    body = copy.deepcopy(receipt)
    body["extensions"] = {"example.org.deep": deep}
    res = verify_receipt(body)
    assert res.ok is False and res.stage in ("structure", "signature")
