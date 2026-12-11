"""Strict RFC 3339 parsing without ISO 8601 offset normalization."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any


def in_utc_range(value: datetime) -> bool:
    """Whether an aware ``datetime`` is still in years 0001-9999 once moved to UTC.

    ``9999-12-31T23:59:59-01:00`` is written inside that range and names an
    instant in year 10000. Python can still compare such a value; a runtime that
    keeps time as a UTC count cannot represent it. Refusing it everywhere keeps
    one answer across implementations.
    """
    try:
        value.astimezone(UTC)
    except (OverflowError, ValueError):
        return False
    return True


_CODE = re.compile(r"[A-Za-z0-9_]{1,64}")


def reason_code(exc: BaseException, fallback: str) -> str:
    """The stable code a ``ValueError`` carries, or ``fallback``.

    The verifiers raise ``ValueError("some_code")`` for their own refusals. A
    parser or decoder underneath them raises ``ValueError`` too, with free text
    that can quote the input. Only text shaped like a code is reported.
    """
    return code_text(str(exc), fallback) if isinstance(exc, ValueError) else fallback


def code_text(value: Any, fallback: str) -> str:
    """``value`` if it is shaped like a reason code, else ``fallback``.

    For text that arrives from somewhere else, such as an error body a remote
    feed returned, before it is stored or reported as this process's reason.
    """
    return value if isinstance(value, str) and _CODE.fullmatch(value) else fallback


def rfc3339(value: Any, *, allow_lowercase: bool = False) -> datetime:
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}"
        r"(?:\.[0-9]+)?(?:[Zz]|[+-][0-9]{2}:[0-9]{2})",
        value,
    ):
        raise ValueError("invalid_time")
    if not allow_lowercase and ("t" in value or "z" in value):
        raise ValueError("invalid_time")
    if value[-1] not in "Zz" and (int(value[-5:-3]) >= 24 or int(value[-2:]) >= 60):
        raise ValueError("invalid_time")
    try:
        parsed = datetime.fromisoformat(value.upper().replace("Z", "+00:00"))
    except ValueError:
        # No such calendar date or clock time. The message would quote the input.
        raise ValueError("invalid_time") from None
    if not in_utc_range(parsed):
        raise ValueError("invalid_time")
    return parsed
