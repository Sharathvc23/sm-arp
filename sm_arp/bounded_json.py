"""Bounded, duplicate-free JSON for receipts and the objects built on them.

Every signed body is canonicalized with RFC 8785 (JCS), which writes a number as
an IEEE-754 double. Two integers beyond ±(2^53 - 1) can round to the same double
and so to the same canonical bytes: a signature over one also verifies the
other. Every implementation therefore keeps to the I-JSON number range
(RFC 7493 §2.2) and to the limits below (``spec/arp/0.1/spec.md`` §6.1):

* no integer outside ±(2^53 - 1), and no NaN or infinity;
* at most :data:`MAX_BYTES` of JSON text, :data:`MAX_DEPTH` levels of nesting and
  :data:`MAX_NODES` values;
* no object with two members of the same name (only :func:`loads` can see this:
  a parsed ``dict`` has already lost one of them).

:func:`check` applies the first two to a value already in memory,
:func:`loads` all three to JSON text, and :func:`canonicalize` refuses to
produce canonical bytes for a value that breaks them.
"""

from __future__ import annotations

import json
import math
from typing import Any, cast

import jcs

MAX_BYTES = 1_048_576
MAX_DEPTH = 24
MAX_NODES = 20_000
MAX_SAFE_INTEGER = 9_007_199_254_740_991

# What JCS escapes in a string: these characters as two bytes (``\n``), any other
# control character as six (``\u0001``).
_ESCAPED_SHORT = b'"\\\b\f\n\r\t'
_ESCAPED_LONG = bytes(c for c in range(0x20) if c not in _ESCAPED_SHORT)


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_key")
        result[key] = value
    return result


def _text_size(value: str) -> int:
    """The bytes JCS writes for a string, its quotes included."""
    raw = value.encode("utf-8")
    short = len(raw) - len(raw.translate(None, _ESCAPED_SHORT))
    long = len(raw) - len(raw.translate(None, _ESCAPED_LONG))
    return 2 + len(raw) + short + 5 * long


def _number_size(value: int | float) -> int:
    """The bytes JCS writes for a finite number: a whole one as its digits."""
    if value == int(value):
        return len(str(int(value)))
    return len(cast(bytes, jcs.canonicalize(value)))


def _constant(value: str) -> Any:
    raise ValueError("non_finite_number")


def check(value: Any, *, allow_floats: bool = False) -> None:
    """Raise ``ValueError`` unless ``value`` is JSON within the limits above. The
    size is that of the canonical text, counted without writing it.

    The reason is a short code: ``unsafe_integer``, ``unsupported_number``,
    ``json_limit``, ``invalid_json_object`` or ``not_json``. A whole ``float``
    inside the range (``5.0``) is accepted, since it canonicalizes as ``5``; a
    fractional one only with ``allow_floats``."""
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
                size += 1 + _text_size(key)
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
            size += _number_size(item)
        elif isinstance(item, float):
            if not math.isfinite(item) or (not allow_floats and not item.is_integer()):
                raise ValueError("unsupported_number")
            if item.is_integer() and abs(item) > MAX_SAFE_INTEGER:
                raise ValueError("unsafe_integer")
            size += _number_size(item)
        elif isinstance(item, str):
            if len(item) > MAX_BYTES:
                raise ValueError("json_limit")
            size += _text_size(item)
        else:
            raise ValueError("not_json")
        if size > MAX_BYTES:
            raise ValueError("json_limit")


def canonicalize(value: Any) -> bytes:
    """RFC 8785 bytes of ``value``, after :func:`check` (fractional numbers
    allowed). ``ValueError`` names the limit a value breaks."""
    check(value, allow_floats=True)
    # jcs is untyped (no py.typed); canonicalize returns bytes at runtime.
    return cast(bytes, jcs.canonicalize(value))


def snapshot(value: Any, *, allow_floats: bool = False) -> Any:
    """Copy a JSON value after bounding its size, depth, and numeric domain."""
    check(value, allow_floats=allow_floats)
    try:
        raw = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        return json.loads(
            raw, parse_float=lambda x: int(float(x)) if float(x).is_integer() else float(x)
        )
    except (UnicodeError, OverflowError, RecursionError) as exc:
        raise ValueError("invalid_json") from exc


def loads_document(raw: str | bytes) -> Any:
    """Parse JSON text that may hold many receipts (a file, a log): duplicate
    member names and NaN or infinity are refused, as in :func:`loads`, but the
    size limits are not applied to the whole document. Each receipt in it is
    still bounded when it is verified."""
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    try:
        return json.loads(raw, object_pairs_hook=_pairs, parse_constant=_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid_json: {exc}") from None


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
