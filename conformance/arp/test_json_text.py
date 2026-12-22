"""The JSON-text vectors (``vectors/arp/0.1-json/``) and the number range of §6.1.

A receipt arrives as JSON text. Two members with the same name, and an integer
beyond ±(2^53 - 1), are both lost by the time the text is a ``dict``: the parser
has to refuse them (spec §6.3 step 1). The library's parser is
``sm_arp.bounded_json.loads``.
"""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path

import jcs
import pytest

from sm_arp import bounded_json, pubkey_from_did, verify_receipt

ROOT = Path(__file__).resolve().parents[2]
TEXT_VECTORS = sorted((ROOT / "vectors" / "arp" / "0.1-json").glob("*.json"))
VECTORS = ROOT / "vectors" / "arp" / "0.1"


def test_there_are_text_vectors() -> None:
    assert len(TEXT_VECTORS) >= 3


@pytest.mark.parametrize("path", TEXT_VECTORS, ids=lambda p: p.stem)
def test_text_vector(path: Path) -> None:
    v = json.loads(path.read_text())
    if v["expected_outcome"] == "parse_fail":
        with pytest.raises(ValueError, match=v["reason"]):
            bounded_json.loads(v["receipt_text"], allow_floats=True)
        # The verdict does not depend on the size limits: the whole-document
        # parser of the CLI refuses a duplicate too.
        if v["reason"] == "duplicate_json_key":
            with pytest.raises(ValueError, match="duplicate_json_key"):
                bounded_json.loads_document(v["receipt_text"])
    else:
        assert v["expected_outcome"] == "verify_pass"
        receipt = bounded_json.loads(v["receipt_text"], allow_floats=True)
        result = verify_receipt(receipt)
        assert result.ok, result


def _signature_covers(receipt: dict, cents: object) -> bool:
    """Whether the receipt's signature verifies over its body with these cents,
    canonicalized by the JCS writer alone (which rounds to a double)."""
    body = copy.deepcopy(receipt)
    body.pop("signature")
    body["action"]["amount"]["cents"] = cents
    key = pubkey_from_did(receipt["issuer_did"])
    try:
        key.verify(base64.b64decode(receipt["signature"]), jcs.canonicalize(body))
    except Exception:
        return False
    return True


def test_what_a_lax_parser_would_accept() -> None:
    """The vectors are the attacks they describe: without the rules of §6.1 and
    §6.3, the signature verifies over another amount than the one written."""
    dup = json.loads((ROOT / "vectors/arp/0.1-json/01-duplicate-member-name.json").read_text())
    lax = json.loads(dup["receipt_text"])  # keeps the last of the two
    assert lax["action"]["amount"]["cents"] == -95000
    assert _signature_covers(lax, -95000)
    assert verify_receipt(lax).ok  # what the parser must stop, it cannot see

    beyond = json.loads((VECTORS / "42-amount-cents-beyond-safe-integer.json").read_text())
    receipt = beyond["receipt"]
    assert _signature_covers(receipt, -(2.0**53))
    assert _signature_covers(receipt, float(-(2**53 + 1)))
    result = verify_receipt(receipt)
    assert (result.ok, result.stage) == (False, "structure")


@pytest.mark.parametrize(
    "value",
    [2**53, -(2**53), 2**53 + 1, 10**30, 1e23, -1e300, float(2**53)],
)
def test_no_whole_number_beyond_the_range_is_canonicalized(value: object) -> None:
    with pytest.raises(ValueError, match="unsafe_integer"):
        bounded_json.canonicalize({"n": value})


@pytest.mark.parametrize("value", [0, 2**53 - 1, -(2**53 - 1), 5.0, 1.5, -0.25, 1e-7])
def test_numbers_within_the_range_are_canonicalized(value: object) -> None:
    assert bounded_json.canonicalize({"n": value}) == jcs.canonicalize({"n": value})


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_no_non_finite_number_is_canonicalized(value: float) -> None:
    with pytest.raises(ValueError, match="unsupported_number"):
        bounded_json.canonicalize({"n": value})


def test_the_limits_apply_to_a_whole_receipt() -> None:
    deep: dict = {}
    cursor = deep
    for _ in range(bounded_json.MAX_DEPTH + 1):
        cursor["x"] = {}
        cursor = cursor["x"]
    with pytest.raises(ValueError, match="json_limit"):
        bounded_json.check(deep)
    with pytest.raises(ValueError, match="json_limit"):
        bounded_json.check(["x" * (bounded_json.MAX_BYTES + 1)])
    with pytest.raises(ValueError, match="json_limit"):
        bounded_json.check(list(range(bounded_json.MAX_NODES + 1)))


def test_loads_document_has_no_size_limit_but_refuses_duplicates() -> None:
    many = json.dumps([{"n": i} for i in range(bounded_json.MAX_NODES)])
    assert len(bounded_json.loads_document(many)) == bounded_json.MAX_NODES
    with pytest.raises(ValueError, match="json_limit"):
        bounded_json.loads(many)
    with pytest.raises(ValueError, match="duplicate_json_key"):
        bounded_json.loads_document('[{"a": 1, "a": 2}]')
    with pytest.raises(ValueError, match="non_finite_number"):
        bounded_json.loads_document("[NaN]")
    with pytest.raises(ValueError, match="invalid_json"):
        bounded_json.loads_document("[1,")
