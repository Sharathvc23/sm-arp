"""Moved to :mod:`sm_arp.bounded_json`, which the receipts themselves now use.
Kept so that existing imports keep working."""

from sm_arp.bounded_json import (
    MAX_BYTES,
    MAX_DEPTH,
    MAX_NODES,
    MAX_SAFE_INTEGER,
    canonicalize,
    check,
    loads,
    snapshot,
)

__all__ = [
    "MAX_BYTES",
    "MAX_DEPTH",
    "MAX_NODES",
    "MAX_SAFE_INTEGER",
    "canonicalize",
    "check",
    "loads",
    "snapshot",
]
