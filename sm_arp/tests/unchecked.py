"""Receipts signed without ``sm_arp.issue_receipt``.

``issue_receipt`` refuses to issue a receipt that no verifier accepts. Someone
who does not use this library can still put such a receipt on the wire, validly
signed, so a test of the verifier builds its malformed receipts here.
"""

from __future__ import annotations

import base64
from typing import Any

from sm_arp import Identity, canonical_bytes, new_receipt_id, now_iso


def sign_unchecked(receipt: dict[str, Any], issuer: Identity) -> dict[str, Any]:
    """Sign ``receipt`` in place with ``issuer``'s key, whatever it contains."""
    receipt.pop("signature", None)
    signature = issuer.sign(canonical_bytes(receipt, include_signature=False))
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
