"""Bounded, duplicate-free JSON input for portable exchange objects."""

from __future__ import annotations

import json
import math
from typing import Any

MAX_BYTES = 1_048_576
MAX_DEPTH = 24
MAX_NODES = 20_000
MAX_SAFE_INTEGER = 9_007_199_254_740_991


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_key")
        result[key] = value
    return result


def _constant(value: str) -> Any:
    raise ValueError("non_finite_number")


def snapshot(value: Any, *, allow_floats: bool = False) -> Any:
    """Copy a JSON value after bounding its size, depth, and numeric domain."""
    stack = [(value, 0)]
    nodes = 0
    size = 0
    while stack:
        item, depth = stack.pop()
        nodes += 1
        if nodes > MAX_NODES or depth > MAX_DEPTH:
            raise ValueError("json_limit")
        if isinstance(item, dict):
            if len(item) > MAX_NODES or not all(isinstance(k, str) for k in item):
                raise ValueError("invalid_json_object")
            size += 2 + max(0, len(item) - 1)
            for key in item:
                if len(key) > MAX_BYTES:
                    raise ValueError("json_limit")
                size += 3 + len(key.encode("utf-8"))
                if size > MAX_BYTES:
                    raise ValueError("json_limit")
            stack.extend((v, depth + 1) for v in item.values())
        elif isinstance(item, list):
            if len(item) > MAX_NODES:
                raise ValueError("json_limit")
            size += 2 + max(0, len(item) - 1)
            stack.extend((v, depth + 1) for v in item)
        elif isinstance(item, bool) or item is None:
            size += 4 if item is None or item is True else 5
        elif isinstance(item, int):
            if abs(item) > MAX_SAFE_INTEGER:
                raise ValueError("unsafe_integer")
            size += 1
        elif isinstance(item, float):
            if not math.isfinite(item) or (not allow_floats and not item.is_integer()):
                raise ValueError("unsupported_number")
            if item.is_integer() and abs(item) > MAX_SAFE_INTEGER:
                raise ValueError("unsafe_integer")
            size += 1
        elif isinstance(item, str):
            if len(item) > MAX_BYTES:
                raise ValueError("json_limit")
            size += 2 + len(item.encode("utf-8"))
        else:
            raise ValueError("not_json")
        if size > MAX_BYTES:
            raise ValueError("json_limit")
    try:
        raw = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        if len(raw.encode("utf-8")) > MAX_BYTES:
            raise ValueError("json_limit")
        return json.loads(
            raw, parse_float=lambda x: int(float(x)) if float(x).is_integer() else float(x)
        )
    except (UnicodeError, OverflowError, RecursionError) as exc:
        raise ValueError("invalid_json") from exc


def loads(raw: str | bytes, *, allow_floats: bool = False) -> Any:
    """Parse untrusted JSON without duplicate members or silent numeric coercion."""
    if isinstance(raw, bytes):
        if len(raw) > MAX_BYTES:
            raise ValueError("json_limit")
        raw = raw.decode("utf-8")
    if len(raw) > MAX_BYTES:
        raise ValueError("json_limit")
    try:
        value = json.loads(raw, object_pairs_hook=_pairs, parse_constant=_constant)
    except json.JSONDecodeError:
        # The decoder's message quotes a position in untrusted input.
        raise ValueError("invalid_json") from None
    except (RecursionError, UnicodeError) as exc:
        raise ValueError("invalid_json") from exc
    try:
        return snapshot(value, allow_floats=allow_floats)
    except (RecursionError, UnicodeError) as exc:
        raise ValueError("invalid_json") from exc
