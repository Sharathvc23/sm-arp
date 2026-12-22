"""Reference checks for the co-signing companion (``spec/arp/0.1/cosign.md``).

Self-contained on purpose, like the harness next to it: nothing here imports the
``sm_arp`` library, so the library can be tested against these checks rather
than against itself. Two checks:

* :func:`check_cosign_response` — may the issuer attach the co-signature this
  response carries? (``cosign.md`` §3.3)
* :func:`verify_pair` — are these two receipts an original and its counterpart?
  (``cosign.md`` §4.2)

And for grants sent along with a receipt (``spec/arp/0.2/spec.md`` §5):

* :func:`check_cosign_request` — does the receipt in this request verify, with
  the grants the request carries and what the receiver holds?
"""

from __future__ import annotations

import base64
import re
from collections.abc import Mapping, Sequence
from typing import Any

from cryptography.exceptions import InvalidSignature

from conformance.arp import (
    _canonical_bytes_for_signing,
    _ed25519_signature_problem,
    _pubkey_from_did,
    compute_chain_link,
    verify_receipt,
)

REQUEST_TYPE = "arp.cosign.request/0.1"
RESPONSE_TYPE = "arp.cosign.response/0.1"
COUNTERPART_KEY = "stellarminds.ai.counterpart"

COUNTERPART_CATEGORIES: dict[str, frozenset[str]] = {
    "purchase": frozenset({"payment_received"}),
    "payment_sent": frozenset({"payment_received"}),
    "payment_received": frozenset({"payment_sent", "purchase"}),
    "message_sent": frozenset({"message_received"}),
    "message_received": frozenset({"message_sent"}),
    "attestation_issued": frozenset({"attestation_received"}),
    "attestation_received": frozenset({"attestation_issued"}),
}

_CITED = re.compile(r"(?:sha256:)?([0-9a-f]{64})")


def _digits(value: object) -> str | None:
    """§3.4: the hex digits of a cited receipt hash, written ``sha256:<hex>`` (the
    chain link) or, as these members were first defined, the digits alone."""
    if not isinstance(value, str):
        return None
    match = _CITED.fullmatch(value)
    return match.group(1) if match else None


#: The most grants a request or a response may carry (spec 0.2 §5 rule 1).
MAX_CARRIED_GRANTS = 8


def carried_grants_problem(message: dict[str, Any]) -> str | None:
    """Why the ``grants`` member of ``message`` is not what spec 0.2 §5 rule 1
    allows, or ``None``. An absent member is allowed."""
    if "grants" not in message:
        return None
    grants = message["grants"]
    if not isinstance(grants, list):
        return "grants is not an array"
    if len(grants) > MAX_CARRIED_GRANTS:
        return f"grants has more than {MAX_CARRIED_GRANTS} entries"
    ids = []
    for entry in grants:
        if not isinstance(entry, dict):
            return "a grants entry is not an object"
        if not isinstance(entry.get("receipt_id"), str) or not entry["receipt_id"]:
            return "a grants entry has no receipt_id"
        ids.append(entry["receipt_id"])
    if len(set(ids)) != len(ids):
        return "two grants entries have the same receipt_id"
    return None


def check_cosign_request(
    request: object,
    *,
    grants: Mapping[str, dict[str, Any]] | None = None,
    revocations: Sequence[Any] | None = None,
) -> tuple[str, str]:
    """What the receiver's check of a co-sign request concludes (``cosign.md``
    §2 step 1, with spec 0.2 §5). Returns ``(outcome, detail)``; ``outcome`` is
    ``accepted``, ``malformed_request`` or ``invalid_receipt``.

    ``grants`` (by ``receipt_id``) and ``revocations`` are what the receiver
    holds. The grants the request carries are added to the held ones, a held
    grant wins over a carried one with the same ``receipt_id`` (rule 3), and
    revocations are the receiver's only (rule 4). Being carried proves nothing
    about a grant: :func:`conformance.arp.verify_receipt` checks each one it
    uses (rule 2).

    ``accepted`` is not "co-sign it". The receiver still has to be the named
    counterparty and confirm the interaction from its own knowledge.
    """
    if not isinstance(request, dict) or request.get("type") != REQUEST_TYPE:
        return "malformed_request", "not a co-sign request"
    receipt = request.get("receipt")
    if not isinstance(receipt, dict):
        return "malformed_request", "the request carries no receipt"
    problem = carried_grants_problem(request)
    if problem is not None:
        return "malformed_request", problem
    index: dict[str, dict[str, Any]] | None = None if grants is None else dict(grants)
    for carried in request.get("grants", []):
        index = {} if index is None else index
        index.setdefault(carried["receipt_id"], carried)
    verdict = verify_receipt(receipt, grants=index, revocations=revocations)
    if not verdict.ok and verdict.stage != "hash_chain":
        return "invalid_receipt", f"{verdict.stage}: {verdict.detail}"
    return "accepted", "the receipt verifies"


def receipt_hash(receipt: dict[str, Any]) -> str:
    """§3.4: the chain-link digest without its ``sha256:`` prefix."""
    return compute_chain_link(receipt).removeprefix("sha256:")


def witness_verifies(receipt: dict[str, Any], entry: object) -> bool:
    """Is ``entry`` a co-signature by the receipt's counterparty that verifies
    over the receipt (``spec.md`` §5.1)?"""
    if not isinstance(entry, dict):
        return False
    # ``signer_did`` is the read alias of ``witness_did`` (``spec.md`` §5.1).
    did = entry["witness_did"] if "witness_did" in entry else entry.get("signer_did")
    signature = entry.get("signature")
    action = receipt.get("action")
    counterparty = action.get("counterparty_did") if isinstance(action, dict) else None
    if not isinstance(did, str) or not isinstance(signature, str):
        return False
    if did != counterparty or did == receipt.get("issuer_did"):
        return False
    try:
        raw = base64.b64decode(signature, validate=True)
        if base64.b64encode(raw).decode("ascii") != signature:
            return False
        if len(raw) != 64 or _ed25519_signature_problem(raw) is not None:
            return False  # §6.3 step 5 applies to a witness signature too
        _pubkey_from_did(did).verify(raw, _canonical_bytes_for_signing(receipt))
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


def is_corroborated(receipt: dict[str, Any]) -> bool:
    evidence = receipt.get("evidence")
    witnesses = evidence.get("witness_signatures") if isinstance(evidence, dict) else None
    return isinstance(witnesses, list) and any(witness_verifies(receipt, w) for w in witnesses)


def evidence_problem(receipt: dict[str, Any]) -> str | None:
    """Why ``receipt`` cannot take a co-signature in ``evidence.witness_signatures``,
    or ``None``. An ``evidence`` the issuer signed as ``{}`` is one such case: with
    an entry added, the canonical form drops an ``evidence`` that holds nothing
    else (``spec.md`` §6.1), so the issuer's signature would stop verifying."""
    if "evidence" not in receipt:
        return None
    evidence = receipt["evidence"]
    if not isinstance(evidence, dict):
        return "evidence is not an object"
    if not evidence:
        return "an empty evidence object cannot take a co-signature"
    if "witness_signatures" in evidence and not isinstance(evidence["witness_signatures"], list):
        return "evidence.witness_signatures is not an array"
    return None


def check_cosign_response(receipt: dict[str, Any], response: object) -> tuple[str, str]:
    """§3.3. Returns ``(status, detail)`` where ``status`` is ``"attach"`` (the
    co-signature may be added to the receipt), ``"pending"``, ``"refused"``, or
    ``"invalid_response"`` (leave the receipt unchanged)."""
    if not isinstance(response, dict) or response.get("type") != RESPONSE_TYPE:
        return "invalid_response", "not a co-sign response"
    declared = response.get("receipt_hash")
    if declared is not None and _digits(declared) != receipt_hash(receipt):
        return "invalid_response", "the response is about another receipt"
    status = response.get("status")
    if status == "cosigned":
        if declared is None:
            return "invalid_response", "receipt_hash is missing"
        if not witness_verifies(receipt, response.get("witness")):
            return "invalid_response", "the co-signature is not the counterparty's"
        problem = evidence_problem(receipt)
        if problem is not None:
            return "invalid_response", f"the receipt cannot take a co-signature: {problem}"
        return "attach", "co-signature verifies"
    if status in ("pending", "refused"):
        return status, "the receipt is unchanged"
    return "invalid_response", "unknown status"


def _amount(action: dict[str, Any]) -> tuple[str, int] | bool | None:
    """``(currency, cents)``; ``None`` when the action has no amount; ``False`` when
    it has one that is not an object with a string currency and an integer cents.
    An integer is a JSON number with no fractional part: ``1250.0`` is ``1250``
    (they are the same number, and canonicalize to the same bytes). ``true`` is
    not a number."""
    if "amount" not in action:
        return None
    amount = action["amount"]
    if not isinstance(amount, dict):
        return False
    currency, cents = amount.get("currency"), amount.get("cents")
    if not isinstance(currency, str) or isinstance(cents, bool):
        return False
    if isinstance(cents, float) and cents.is_integer():
        cents = int(cents)
    if not isinstance(cents, int):
        return False
    return currency, cents


def verify_pair(
    counterpart: dict[str, Any],
    original: dict[str, Any],
    *,
    grants: Mapping[str, dict[str, Any]] | None = None,
    revocations: Sequence[Any] | None = None,
) -> tuple[bool, str]:
    """§4.2, items 1 to 7 in order. Returns ``(accepted, detail)``.

    ``grants`` and ``revocations`` are what the verifier holds for the authority
    rules of ``arp/0.2`` (``spec/arp/0.2/spec.md`` §4), as on
    :func:`conformance.arp.verify_receipt`. They apply to both receipts.
    """
    for name, receipt in (("counterpart", counterpart), ("original", original)):
        verdict = verify_receipt(receipt, grants=grants, revocations=revocations)
        # Item 1 is the signature check (``spec.md`` §6.3). No predecessor is
        # given here, so the only ``hash_chain`` verdict possible is "the prior
        # was not provided", for a receipt whose schema and signatures passed.
        # A receipt that is part of its issuer's chain can still be half a pair.
        if not verdict.ok and verdict.stage != "hash_chain":
            return False, f"item 1: the {name} does not verify ({verdict.stage})"

    extensions = counterpart.get("extensions")
    link = extensions.get(COUNTERPART_KEY) if isinstance(extensions, dict) else None
    if not isinstance(link, dict) or set(link) != {"v", "receipt_hash", "receipt_id", "issuer_did"}:
        return False, "item 2: the link does not have exactly the four members"
    if isinstance(link["v"], bool) or link["v"] != 1:
        return False, "item 2: unknown link version"
    digits = _digits(link["receipt_hash"])
    if digits is None:
        return False, "item 2: receipt_hash is not sha256:<64 lowercase hex> or the digits alone"

    if (
        link["receipt_id"] != original["receipt_id"]
        or link["issuer_did"] != original["issuer_did"]
        or digits != receipt_hash(original)
    ):
        return False, "item 3: the link does not name the original"

    theirs = original.get("extensions")
    if isinstance(theirs, dict) and COUNTERPART_KEY in theirs:
        return False, "item 4: the original is itself a counterpart"

    mine, other = counterpart["action"], original["action"]
    if (
        counterpart["issuer_did"] == original["issuer_did"]
        or other.get("counterparty_did") != counterpart["issuer_did"]
        or mine.get("counterparty_did") != original["issuer_did"]
    ):
        return False, "item 5: the parties do not mirror"

    allowed = COUNTERPART_CATEGORIES.get(other["category"])
    if allowed is not None and mine["category"] not in allowed:
        return False, "item 6: the categories do not mirror"

    a, b = _amount(mine), _amount(other)
    if a is False or b is False:
        return False, "item 7: an amount is not a currency and an integer number of cents"
    if isinstance(a, tuple) and isinstance(b, tuple) and (a[0] != b[0] or a[1] != -b[1]):
        return False, "item 7: the amounts do not mirror"
    return True, "the two receipts are a pair"
