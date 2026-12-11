"""Strict RFC 3339 parsing without ISO 8601 offset normalization."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any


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
    return datetime.fromisoformat(value.upper().replace("Z", "+00:00"))
