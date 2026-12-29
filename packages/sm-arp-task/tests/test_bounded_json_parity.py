"""sm_arp_task.bounded_json is a copy of sm_arp.bounded_json's parser.

The task package still keeps its own copy. Both must decide every input the
same way.
"""

from __future__ import annotations

import jcs
import pytest
import sm_arp_task.bounded_json as task

import sm_arp.bounded_json as core

INPUTS = [
    '{"a": 1}',
    '{"a": 1, "a": 2}',
    "[NaN]",
    "[Infinity]",
    "9007199254740991",
    "9007199254740992",
    "-9007199254740993",
    "1e23",
    "1.5",
    "5.0",
    "[" * 26 + "]" * 26,
    "[" * 24 + "]" * 24,
    '"\\ud800"',
    "[1,",
    "",
]


@pytest.mark.parametrize("raw", INPUTS)
@pytest.mark.parametrize("allow_floats", [False, True])
def test_the_copies_parse_alike(raw: str, allow_floats: bool) -> None:
    def outcome(module: object) -> object:
        try:
            return ("ok", module.loads(raw, allow_floats=allow_floats))  # type: ignore[attr-defined]
        except ValueError as e:
            return ("refused", str(e))

    assert outcome(core) == outcome(task)


def test_the_copies_share_their_limits() -> None:
    for name in ("MAX_BYTES", "MAX_DEPTH", "MAX_NODES", "MAX_SAFE_INTEGER"):
        assert getattr(core, name) == getattr(task, name), name


VALUES = [
    "\x01" * 400_000,
    '"' * 600_000,
    "x" * (core.MAX_BYTES - 2),
    "x" * (core.MAX_BYTES - 1),
    {"\n" * 600_000: 1},
    [9_007_199_254_740_991] * 19_999,
    [1.5] * 19_999,
    ["\n" * 60] * 19_999,
    {"a": 5.0, "b": [True, None, -0.0, 1e-7]},
]


@pytest.mark.parametrize("value", VALUES, ids=range(len(VALUES)))
@pytest.mark.parametrize("allow_floats", [False, True])
def test_the_copies_bound_a_value_in_memory_alike(value: object, allow_floats: bool) -> None:
    """The verdict is the size of the canonical text, whichever copy gives it."""

    def outcome(module: object) -> object:
        try:
            return ("ok", module.snapshot(value, allow_floats=allow_floats))  # type: ignore[attr-defined]
        except ValueError as e:
            return ("refused", str(e))

    assert outcome(core) == outcome(task)
    if outcome(core)[0] == "ok":  # type: ignore[index]
        assert len(jcs.canonicalize(value)) <= core.MAX_BYTES
    elif outcome(core)[1] == "json_limit":  # type: ignore[index]
        assert len(jcs.canonicalize(value)) > core.MAX_BYTES
