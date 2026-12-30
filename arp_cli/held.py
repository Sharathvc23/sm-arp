"""What a file gives the verifier to hold: its grants and revocations."""

from __future__ import annotations


def held_authority(entries: list) -> tuple[dict[str, dict] | None, list | None]:
    """The grants and revocations a file gives the verifier: the receipts in it
    of those two categories, and the ``grants`` and ``revocations`` members of a
    conformance vector. ``None`` for a kind the file has none of.

    Holding a receipt proves nothing about it. The verifier authenticates each
    grant and revocation before it uses one.
    """
    grants: dict[str, dict] = {}
    revocations: list = []
    candidates: list = []
    for entry in entries:
        wrapped = isinstance(entry, dict) and "receipt" in entry and "version" not in entry
        if wrapped:
            for key in ("grants", "revocations"):
                if isinstance(entry.get(key), list):
                    candidates.extend(entry[key])
        candidates.append(entry["receipt"] if wrapped else entry)
    for receipt in candidates:
        action = receipt.get("action") if isinstance(receipt, dict) else None
        category = action.get("category") if isinstance(action, dict) else None
        if category == "authority_granted" and isinstance(receipt.get("receipt_id"), str):
            grants[receipt["receipt_id"]] = receipt
        elif category == "authority_revoked":
            revocations.append(receipt)
    return grants or None, revocations or None
