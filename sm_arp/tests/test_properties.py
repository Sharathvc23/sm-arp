"""Seeded random amounts, timestamps and sizes: the library against the rule, and
against the conformance harness. ``interop/arp_fuzz.py`` puts the same generators to
the Node SDK."""

from __future__ import annotations

import copy
import random
from datetime import UTC, datetime
from typing import Any

import pytest

from sm_arp import bounded_json, build_action, issue_receipt, verify_receipt
from sm_arp.receipts import _parse_rfc3339


@pytest.fixture(scope="module")
def fuzz() -> Any:
    from interop import arp_fuzz

    return arp_fuzz


def test_amount_cents_is_a_whole_number_or_the_receipt_is_refused(fuzz: Any) -> None:
    import conformance.arp as harness

    rng = random.Random(1)
    base = fuzz.receipt({}, 1)
    seen = set()
    for _ in range(1500):
        cents: Any = rng.choice([True, "5", None, 0.5, fuzz.number(rng), fuzz.number(rng)])
        whole = type(cents) in (int, float) and float(cents).is_integer()
        body = copy.deepcopy(base)
        body["action"]["amount"] = {"currency": "USD", "cents": cents}
        receipt = fuzz.signed(body)
        assert verify_receipt(receipt).ok is whole, cents
        assert harness.verify_receipt(receipt).ok is whole, cents
        if cents is not None:  # no amount at all
            try:
                issue_receipt(
                    fuzz.AGENT,
                    principal_did=fuzz.AGENT.did,
                    action=build_action(
                        category="message_sent", human_summary="x", amount_cents=cents
                    ),
                )
                issued = True
            except ValueError:
                issued = False
            assert issued is whole, cents
        seen.add(whole)
    assert seen == {True, False}


def test_timestamps_name_one_instant_in_the_library_and_the_harness(fuzz: Any) -> None:
    from conformance.arp import _instant

    rng = random.Random(2)
    read = 0
    for _ in range(5000):
        text = fuzz.timestamp(rng)
        ours = _parse_rfc3339(text)
        assert ours == _instant(text), text
        if ours is None:
            continue
        read += 1
        assert ours.utcoffset() is not None
        assert ours.astimezone(UTC).year >= 1
        assert int(text[11:13]) <= 23 and int(text[14:16]) <= 59 and int(text[17:19]) <= 59
        if text.endswith("Z") and "." not in text:
            assert ours == datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    assert 1000 < read < 4000


@pytest.mark.parametrize("extra", [0, 1])
def test_a_receipt_at_the_depth_and_node_limits(fuzz: Any, extra: int) -> None:
    """The limits hold for the whole receipt, at the exact boundary."""
    base = fuzz.receipt({}, 1)
    del base["signature"]

    def verdict(payload: Any) -> bool:
        body = copy.deepcopy(base)
        body["action"]["machine_payload"] = {"x": payload}
        return verify_receipt(fuzz.signed(body)).ok

    # receipt > action > machine_payload > x: the payload starts at depth 3
    assert verdict(fuzz.nested(bounded_json.MAX_DEPTH - 3 + extra)) is (extra == 0)
    empty = copy.deepcopy(base)
    empty["action"]["machine_payload"] = {"x": []}
    empty["signature"] = ""
    room = bounded_json.MAX_NODES - _count(empty)
    assert verdict([0] * (room + extra)) is (extra == 0)


def _count(value: Any) -> int:
    if isinstance(value, dict):
        return 1 + sum(_count(v) for v in value.values())
    if isinstance(value, list):
        return 1 + sum(_count(v) for v in value)
    return 1
