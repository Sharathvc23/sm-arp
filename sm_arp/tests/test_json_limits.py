"""The size limit of spec §6.1 is counted on the canonical text, exactly.

A value in memory has no text yet, so ``bounded_json.check`` has to count what
canonicalization will write: a character JSON escapes takes two bytes or six,
and a number its digits. Counting less accepts here what every reader of the
bytes, this one included, then refuses.
"""

from __future__ import annotations

from typing import Any

import jcs
import pytest

from sm_arp import Identity, bounded_json, build_action, issue_receipt, verify_receipt
from sm_arp.receipts import canonical_bytes
from sm_arp.tests.unchecked import issue_unchecked

VALUES: list[Any] = [
    None,
    True,
    False,
    0,
    -7,
    9_007_199_254_740_991,
    5.0,
    -0.0,
    0.5,
    -0.000001,
    1e-7,
    0.1 + 0.2,
    5e-324,
    "",
    "plain",
    '"\\\b\f\n\r\t',
    "\x00\x01\x1f\x7f",
    "\u20ac\u2028\U0001f600é",
    [],
    [1, "a", None],
    {},
    {'k"\n': [1.5, {"\x00": "x"}], "z": -1, "é": ""},
]


@pytest.mark.parametrize("value", VALUES, ids=repr)
def test_check_counts_the_canonical_text_exactly(
    value: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    size = len(jcs.canonicalize(value))
    monkeypatch.setattr(bounded_json, "MAX_BYTES", size)
    bounded_json.check(value, allow_floats=True)
    monkeypatch.setattr(bounded_json, "MAX_BYTES", size - 1)
    with pytest.raises(ValueError, match="json_limit"):
        bounded_json.check(value, allow_floats=True)


@pytest.mark.parametrize("character", ["\x01", "\n", '"'])
def test_a_receipt_too_large_once_escaped_is_neither_issued_nor_verified(character: str) -> None:
    issuer = Identity.generate()

    def issue(function: Any) -> Any:
        return function(
            issuer,
            principal_did=issuer.did,
            action=build_action(
                category="message_sent",
                human_summary="Sent.",
                machine_payload={"text": character * 700_000},
            ),
        )

    with pytest.raises(ValueError, match="json_limit"):
        issue(issue_receipt)
    receipt = issue(issue_unchecked)
    assert len(canonical_bytes(receipt, include_signature=True)) > bounded_json.MAX_BYTES
    result = verify_receipt(receipt)
    assert not result.ok and result.stage == "structure" and "json_limit" in result.detail


def test_the_limit_applies_to_the_receipt_with_its_signature() -> None:
    """An issuer must not write a receipt over the limit (§6.1), and what it
    writes includes the signature."""
    issuer = Identity.generate()

    def issue(padding: int) -> Any:
        return issue_receipt(
            issuer,
            principal_did=issuer.did,
            receipt_id="0a0a0a0a-0a0a-4a0a-8a0a-0a0a0a0a0a0a",
            issued_at="2026-01-01T00:00:00Z",
            action=build_action(
                category="message_sent",
                human_summary="Sent.",
                machine_payload={"text": "x" * padding},
            ),
        )

    room = bounded_json.MAX_BYTES - len(canonical_bytes(issue(0), include_signature=True))
    largest = issue(room)
    assert len(canonical_bytes(largest, include_signature=True)) == bounded_json.MAX_BYTES
    assert verify_receipt(largest).ok
    with pytest.raises(ValueError, match="json_limit"):
        issue(room + 1)
