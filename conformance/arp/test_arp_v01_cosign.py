"""Conformance tests for the co-signing companion (``spec/arp/0.1/cosign.md``).

The vectors are in ``vectors/arp/0.1-cosign/``, apart from the ``arp/0.1``
corpus, each marked ``"profile": "cosign"``. They are run through the
self-contained checks in ``conformance/arp/cosign.py``. An implementation in any
language passes by reaching ``expected_outcome`` on each vector:

==========================  ====================================================
``cosign_attached``         the response's co-signature is attached to the receipt
``cosign_refused``          the response is a refusal; the receipt is unchanged
``cosign_invalid_response`` the response does not hold up; the receipt is unchanged
``pair_accept``             ``counterpart`` and ``original`` are a pair (§4.2)
``pair_reject``             they are not
==========================  ====================================================
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from conformance.arp import SCHEMA_DIR, verify_receipt
from conformance.arp.cosign import (
    COUNTERPART_KEY,
    check_cosign_response,
    is_corroborated,
    receipt_hash,
    verify_pair,
)

VECTORS_DIR = Path(__file__).resolve().parent.parent.parent / "vectors" / "arp" / "0.1-cosign"
ALL_VECTORS = sorted(VECTORS_DIR.glob("*.json"))
EXCHANGE_OUTCOMES = {
    "cosign_attached": "attach",
    "cosign_refused": "refused",
    "cosign_invalid_response": "invalid_response",
}
PAIR_OUTCOMES = {"pair_accept": True, "pair_reject": False}
SCHEMA = json.loads((SCHEMA_DIR / "cosign.schema.json").read_text())


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text())  # type: ignore[no-any-return]


def _validator(definition: str) -> Draft202012Validator:
    return Draft202012Validator({**SCHEMA, "$ref": f"#/$defs/{definition}"})


def _receipts(vector: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        vector[k] for k in ("receipt", "receipt_after", "original", "counterpart") if k in vector
    ]


def test_corpus_is_complete() -> None:
    assert [p.stem[:5] for p in ALL_VECTORS] == [f"cs-{n:02d}" for n in range(1, 14)]
    outcomes = {_load(p)["expected_outcome"] for p in ALL_VECTORS}
    assert outcomes == set(EXCHANGE_OUTCOMES) | set(PAIR_OUTCOMES)


@pytest.mark.parametrize("path", ALL_VECTORS, ids=lambda p: p.stem)
def test_every_receipt_is_a_valid_plain_receipt(path: Path) -> None:
    """A verifier that does not implement the companion accepts every receipt in
    the corpus, the ones in rejected pairs included (cosign.md §4.1)."""
    vector = _load(path)
    assert vector["profile"] == "cosign"
    for receipt in _receipts(vector):
        verdict = verify_receipt(receipt)
        assert verdict.ok, f"{path.stem}: {verdict.stage}: {verdict.detail}"


@pytest.mark.parametrize(
    "path",
    [p for p in ALL_VECTORS if _load(p)["expected_outcome"] in EXCHANGE_OUTCOMES],
    ids=lambda p: p.stem,
)
def test_exchange_vector(path: Path) -> None:
    vector = _load(path)
    receipt, response = vector["receipt"], vector["response"]
    assert vector["request"] == {"type": "arp.cosign.request/0.1", "receipt": receipt}
    assert not _validator("request").is_valid(response)
    _validator("request").validate(vector["request"])
    _validator("response").validate(response)

    status, detail = check_cosign_response(receipt, response)
    assert status == EXCHANGE_OUTCOMES[vector["expected_outcome"]], detail

    after = copy.deepcopy(receipt)
    if status == "attach":
        after["evidence"] = {"witness_signatures": [response["witness"]]}
    assert after == vector["receipt_after"]
    assert is_corroborated(after) is vector["corroborated_after"]
    # Detached evidence: the hash and the issuer's signature are what they were.
    assert receipt_hash(after) == receipt_hash(receipt)
    assert after["signature"] == receipt["signature"]


@pytest.mark.parametrize(
    "path",
    [p for p in ALL_VECTORS if _load(p)["expected_outcome"] in PAIR_OUTCOMES],
    ids=lambda p: p.stem,
)
def test_pair_vector(path: Path) -> None:
    vector = _load(path)
    counterpart, original = vector["counterpart"], vector["original"]
    _validator("counterpartLink").validate(counterpart["extensions"][COUNTERPART_KEY])
    accepted, detail = verify_pair(counterpart, original)
    assert accepted is PAIR_OUTCOMES[vector["expected_outcome"]], detail
    if not accepted:
        # The rejection is for the reason the vector is about.
        item = vector["spec_ref"].rsplit("item ", 1)[1]
        assert detail.startswith(f"item {item}:"), detail


def test_a_pair_is_ordered() -> None:
    """Swapping the two receipts of the accepted pair is not a pair: the original
    carries no link."""
    vector = _load(VECTORS_DIR / "cs-05-counterpart-pair.json")
    accepted, detail = verify_pair(vector["original"], vector["counterpart"])
    assert not accepted and detail.startswith("item 2:")


def test_the_link_schema_rejects_what_the_rule_rejects() -> None:
    link = _load(VECTORS_DIR / "cs-05-counterpart-pair.json")["counterpart"]["extensions"][
        COUNTERPART_KEY
    ]
    validator = _validator("counterpartLink")
    validator.validate(link)
    for bad in (
        {**link, "v": 2},
        {**link, "v": "1"},
        {**link, "note": "extra"},
        {**link, "receipt_hash": link["receipt_hash"].upper()},
        {**link, "receipt_hash": "sha256:" + link["receipt_hash"].upper()},
        {**link, "receipt_hash": "sha512:" + link["receipt_hash"]},
        {**link, "receipt_hash": "sha256:sha256:" + link["receipt_hash"]},
        {k: v for k, v in link.items() if k != "issuer_did"},
    ):
        assert not validator.is_valid(bad), bad
    # §3.4: the chain-link spelling is accepted beside the digits alone.
    assert validator.is_valid({**link, "receipt_hash": "sha256:" + link["receipt_hash"]})
