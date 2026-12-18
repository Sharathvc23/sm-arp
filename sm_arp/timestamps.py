"""The UTC year range every ARP implementation can represent.

The receipt core needs only :func:`in_utc_range`. Strict RFC 3339 parsing and
the public reason codes of the task profiles live in ``sm_arp_task.task_support``
(the separate ``sm-arp-task`` package).
"""

from __future__ import annotations

from datetime import UTC, datetime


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
