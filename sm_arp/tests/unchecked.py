"""Receipts signed without ``sm_arp.issue_receipt``.

``issue_receipt`` refuses to issue a receipt that no verifier accepts. Someone
who does not use this library can still put such a receipt on the wire, validly
signed, so a test of the verifier builds its malformed receipts here.
"""

from __future__ import annotations

import base64
from typing import Any, cast

import jcs

from sm_arp import Identity, new_receipt_id, now_iso
from sm_arp.receipts import detach_witnesses


def _raw_signing_bytes(receipt: dict[str, Any]) -> bytes:
    """The §6.1 bytes, from the JCS writer itself: unlike ``canonical_bytes`` it
    does not refuse a body outside the limits of §6.1, so that a test can put one
    on the wire validly signed."""
    body = detach_witnesses(receipt)
    body.pop("signature", None)
    # An integer beyond 2^53 - 1 is written as its nearest double, as every JCS
    # writer that keeps to RFC 8785 without refusing it does.
    return cast(bytes, jcs.canonicalize(_as_doubles(body)))


def _as_doubles(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _as_doubles(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_as_doubles(v) for v in value]
    if isinstance(value, int) and not isinstance(value, bool) and abs(value) > 2**53 - 1:
        return float(value)
    return value


def sign_unchecked(receipt: dict[str, Any], issuer: Identity) -> dict[str, Any]:
    """Sign ``receipt`` in place with ``issuer``'s key, whatever it contains."""
    receipt.pop("signature", None)
    signature = issuer.sign(_raw_signing_bytes(receipt))
    receipt["signature"] = base64.b64encode(signature).decode("ascii")
    return receipt


def issue_unchecked(
    issuer: Identity, *, principal_did: str, action: Any, **members: Any
) -> dict[str, Any]:
    """What ``issue_receipt`` would return if it checked nothing. ``members`` are
    top-level members; one given as ``None`` is left out."""
    receipt: dict[str, Any] = {
        "version": "arp/0.1",
        "receipt_id": new_receipt_id(),
        "issuer_did": issuer.did,
        "principal_did": principal_did,
        "issued_at": now_iso(),
        "action": action,
    }
    receipt.update({name: value for name, value in members.items() if value is not None})
    return sign_unchecked(receipt, issuer)
