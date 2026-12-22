"""sm_arp_task.bounded_json is a copy of sm_arp.bounded_json's parser.

The task package keeps its own copy while it supports sm-arp 0.9.0, which does
not have the module. Both must decide every input the same way.
"""

from __future__ import annotations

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
