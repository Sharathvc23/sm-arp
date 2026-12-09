"""The library against the co-signing vectors (``vectors/arp/0.1-cosign/``).

``conformance/arp/test_arp_v01_cosign.py`` runs the same vectors through checks
that do not import this library. Here the library has to reach the same
verdicts, and to reproduce the vectors' bytes from the keys they publish.
"""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
from typing import Any

import pytest

from sm_arp import (
    COUNTERPART_KEY,
    Identity,
    answer_cosign_request,
    apply_cosign_response,
    cosign_request,
    counterpart_link,
    receipt_hash,
    verify_counterpart,
    verify_receipt,
)
from sm_arp.vrp import is_corroborated

VECTORS_DIR = Path(__file__).resolve().parents[2] / "vectors" / "arp" / "0.1-cosign"
ALL_VECTORS = sorted(VECTORS_DIR.glob("*.json"))
STATUS = {
    "cosign_attached": "cosigned",
    "cosign_refused": "refused",
    "cosign_invalid_response": "invalid_response",
}


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text())  # type: ignore[no-any-return]


def _identity(vector: dict[str, Any], name: str) -> Identity:
    return Identity.from_seed(base64.b64decode(vector["private_keys"][name]))


def test_the_vectors_are_present() -> None:
    assert len(ALL_VECTORS) == 10


@pytest.mark.parametrize("path", ALL_VECTORS, ids=lambda p: p.stem)
def test_library_reaches_the_expected_outcome(path: Path) -> None:
    vector = _load(path)
    outcome = vector["expected_outcome"]
    if outcome in STATUS:
        receipt = copy.deepcopy(vector["receipt"])
        applied = apply_cosign_response(receipt, vector["response"])
        assert applied.status == STATUS[outcome], applied
        assert receipt == vector["receipt_after"]
        assert is_corroborated(receipt) is vector["corroborated_after"]
        assert verify_receipt(receipt).ok
    else:
        verdict = verify_counterpart(vector["counterpart"], vector["original"])
        assert verdict.ok is (outcome == "pair_accept"), verdict
        if not verdict.ok:
            assert verdict.stage == "counterpart"
        assert verify_receipt(vector["counterpart"]).ok
        assert verify_receipt(vector["original"]).ok


def test_the_library_writes_the_exchange_vector_byte_for_byte() -> None:
    vector = _load(VECTORS_DIR / "cs-01-cosign-exchange.json")
    receipt = vector["receipt"]
    assert cosign_request(receipt) == vector["request"]
    response = answer_cosign_request(
        vector["request"], _identity(vector, "counterparty"), confirm=lambda _r: True
    )
    assert response == vector["response"]
    assert response["receipt_hash"] == receipt_hash(receipt)


def test_the_library_writes_the_link_of_the_pair_vector() -> None:
    vector = _load(VECTORS_DIR / "cs-05-counterpart-pair.json")
    assert vector["counterpart"]["extensions"][COUNTERPART_KEY] == counterpart_link(
        vector["original"]
    )


def test_the_counterparty_refuses_the_receipt_of_the_declined_vector_only_by_choice() -> None:
    """cs-02 is a refusal by decision, not because anything is wrong with the
    receipt: asked with a confirming ``confirm``, the same counterparty co-signs."""
    vector = _load(VECTORS_DIR / "cs-02-declined.json")
    counterparty = _identity(vector, "counterparty")
    declined = answer_cosign_request(vector["request"], counterparty, confirm=lambda _r: False)
    assert declined == vector["response"]
    assert (
        answer_cosign_request(vector["request"], counterparty, confirm=lambda _r: True)["status"]
        == "cosigned"
    )
