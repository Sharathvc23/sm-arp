"""Two agents, one interaction (``spec/arp/0.1/cosign.md``).

A receipt is one agent's signed account of something it did with another. This
module is the other agent's half:

* **Co-signing that checks first.** :func:`witness_receipt` verifies the receipt,
  refuses one that does not name the signer as its counterparty, asks the
  application whether the described interaction really happened, records what it
  signs, and only then returns a co-signature. The lower-level
  :func:`sm_arp.vrp.cosign_receipt` signs whatever it is handed.
* **The exchange.** :func:`cosign_request`, :func:`answer_cosign_request` and
  :func:`apply_cosign_response` are the request and response objects one agent
  sends another to ask for a co-signature. They are plain JSON objects and name
  no transport.
* **The counterparty's own record.** A co-signature leaves the counterparty, and
  the human it acts for, with no receipt of their own. :func:`issue_counterpart`
  issues one that points at the original by hash, and :func:`verify_counterpart`
  checks that the two describe the same interaction from opposite sides.

Everything here is additive. The link lives in ``extensions`` (spec §12.1), inside
the issuer-signed body, so a verifier that has never heard of it accepts the
receipt as before.
"""

from __future__ import annotations

import contextlib
import copy
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .identity import Identity
from .receipts import VerifyResult, issue_receipt, receipt_hash, verify_receipt
from .store import AppendRefused, ReceiptLog
from .vrp import cosign_receipt, is_corroborated

#: The capability identifier an agent lists, wherever it describes what it
#: supports, to say that it answers the co-sign exchange.
COSIGN_CAPABILITY = "https://stellarminds.ai/schemas/sm-arp/0.1/cosign.schema.json"
#: The method name for transports that address a request by name.
COSIGN_METHOD = "arp/cosign"
COSIGN_REQUEST_TYPE = "arp.cosign.request/0.1"
COSIGN_RESPONSE_TYPE = "arp.cosign.response/0.1"

#: ``extensions`` key of the counterpart link (spec §12.4).
COUNTERPART_KEY = "stellarminds.ai.counterpart"
COUNTERPART_VERSION = 1

#: For an original of the category on the left, the categories its counterpart
#: may have. A category that is not listed puts no constraint on its counterpart.
COUNTERPART_CATEGORIES: dict[str, frozenset[str]] = {
    "purchase": frozenset({"payment_received"}),
    "payment_sent": frozenset({"payment_received"}),
    "payment_received": frozenset({"payment_sent", "purchase"}),
    "message_sent": frozenset({"message_received"}),
    "message_received": frozenset({"message_sent"}),
    "attestation_issued": frozenset({"attestation_received"}),
    "attestation_received": frozenset({"attestation_issued"}),
}

#: Why a co-signature was not given. ``"cosigned"`` is the only success.
COSIGN_REASONS = (
    "cosigned",
    "malformed_request",
    "invalid_receipt",
    "not_counterparty",
    "declined",
    "pending",
    "conflict",
)

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_LINK_MEMBERS = frozenset({"v", "receipt_hash", "receipt_id", "issuer_did"})

#: The application's answer to "did this happen as described?": ``True`` to
#: co-sign, ``False`` to decline, ``None`` when it cannot say yet.
Confirm = Callable[[dict[str, Any]], bool | None]


@dataclass(frozen=True)
class CosignResult:
    """What :func:`witness_receipt` decided. ``witness`` is the
    ``{"witness_did", "signature"}`` entry, present only when ``ok``."""

    ok: bool
    reason: str
    detail: str
    witness: dict[str, Any] | None = None


@dataclass(frozen=True)
class CosignOutcome:
    """What a co-sign response did to a receipt (:func:`apply_cosign_response`).

    ``status`` is ``"cosigned"`` (the co-signature is now on the receipt),
    ``"refused"``, ``"pending"``, or ``"invalid_response"`` (the response did not
    hold up and nothing was changed). ``counterpart`` is the counterparty's own
    receipt when the response carried one that verifies against this receipt;
    ``counterpart_problem`` says why one that was carried was not accepted.
    """

    status: str
    reason: str
    detail: str
    counterpart: dict[str, Any] | None = None
    counterpart_problem: str | None = None
    retry_after_seconds: int | None = None

    @property
    def ok(self) -> bool:
        return self.status == "cosigned"


# ── co-signing ────────────────────────────────────────────────────────


def _action(receipt: object) -> dict[str, Any]:
    action = receipt.get("action") if isinstance(receipt, dict) else None
    return action if isinstance(action, dict) else {}


def _corroborates(receipt: dict[str, Any], entry: dict[str, Any]) -> bool:
    """Is ``entry``, alone, a verifying co-signature by the receipt's counterparty?"""
    evidence = receipt.get("evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    probe = {k: v for k, v in receipt.items() if k != "evidence"}
    probe["evidence"] = {**evidence, "witness_signatures": [entry]}
    return is_corroborated(probe)


def _own_entry(receipt: dict[str, Any], did: str) -> dict[str, Any] | None:
    """The entry by ``did`` on ``receipt``, if it is there and corroborates."""
    evidence = receipt.get("evidence")
    witnesses = evidence.get("witness_signatures") if isinstance(evidence, dict) else None
    if not isinstance(witnesses, list):
        return None
    for entry in witnesses:
        if (
            isinstance(entry, dict)
            and entry.get("witness_did") == did
            and _corroborates(receipt, entry)
        ):
            return {"witness_did": did, "signature": entry["signature"]}
    return None


def witness_receipt(
    receipt: dict[str, Any],
    witness: Identity,
    *,
    confirm: Confirm,
    log: ReceiptLog | None = None,
    **verify_options: Any,
) -> CosignResult:
    """Co-sign ``receipt`` as its counterparty, after checking it.

    A co-signature says "I am the other party, and this happened as described".
    So, in order:

    1. the receipt must verify (:func:`sm_arp.verify_receipt`, strict;
       ``verify_options`` are passed to it, so ``now=`` adds the freshness window
       and ``grants=`` the authority chain). Otherwise ``invalid_receipt``;
    2. ``action.counterparty_did`` must be ``witness.did``, and the witness must not
       be the issuer. Otherwise ``not_counterparty``;
    3. if ``log`` already holds this exact receipt with this witness's
       co-signature, that co-signature is returned and ``confirm`` is not asked
       again. Signing is deterministic, so it is the same bytes;
    4. ``confirm(receipt)`` is the application's own knowledge of the interaction:
       ``True`` co-signs, ``False`` is ``declined``, ``None`` is ``pending`` (for
       example, a human has to look). The library cannot know whether the money
       arrived or the message was received. ``confirm`` is required so that
       signing without checking is something a caller has to write down;
    5. the receipt is appended to ``log`` with the co-signature attached, and only
       then is the co-signature returned. If the log already holds a different
       receipt under this issuer and ``receipt_id``, or one that claims the same
       predecessor, the answer is ``conflict`` and nothing is signed: the issuer
       has shown this witness two versions of its record.

    Without ``log`` nothing is recorded, and step 3 and the conflict check do not
    happen. A counterparty that co-signs should keep what it co-signed.

    Never raises on a malformed receipt: that is ``invalid_receipt``.
    """
    verdict = verify_receipt(receipt, **verify_options)
    if not verdict.ok:
        return CosignResult(False, "invalid_receipt", f"{verdict.stage}: {verdict.detail}")

    did = witness.did
    if _action(receipt).get("counterparty_did") != did:
        return CosignResult(
            False, "not_counterparty", "action.counterparty_did is not this signer's DID"
        )
    if receipt.get("issuer_did") == did:
        return CosignResult(False, "not_counterparty", "a receipt's issuer cannot co-sign it")

    if log is not None:
        held = log.get(receipt["receipt_id"], receipt["issuer_did"])
        if held is not None and receipt_hash(held) == receipt_hash(receipt):
            entry = _own_entry(held, did)
            if entry is not None:
                return CosignResult(
                    True, "cosigned", "already co-signed; returned from the log", entry
                )

    answer = confirm(receipt)
    if answer is None:
        return CosignResult(False, "pending", "the counterparty has not decided yet")
    if answer is not True:
        return CosignResult(False, "declined", "the counterparty did not confirm the interaction")

    entry = cosign_receipt(receipt, signing_key_bytes=witness.sk_bytes, witness_did=did)
    if log is not None:
        stored = copy.deepcopy(receipt)
        attach_witness(stored, entry)
        try:
            log.append(stored)
        except AppendRefused as e:
            return CosignResult(False, "conflict", f"{e.reason}: {e.detail}")
    return CosignResult(True, "cosigned", "co-signed", entry)


def attach_witness(receipt: dict[str, Any], entry: object) -> bool:
    """Add a counterparty co-signature to ``receipt``, in place, if it holds up.

    ``entry`` usually arrived from another agent. It is attached only when it is
    signed by the receipt's ``action.counterparty_did`` and verifies over this
    receipt. Returns ``True`` if the receipt now carries it (including when it
    already did), ``False`` if the entry was not usable; the receipt is then
    untouched. Never raises on a malformed entry.

    Co-signatures are detached (spec §5.1): attaching one changes neither the
    issuer's signature nor the receipt's hash.
    """
    if not isinstance(receipt, dict) or not isinstance(entry, dict):
        return False
    witness_did, signature = entry.get("witness_did"), entry.get("signature")
    if not isinstance(witness_did, str) or not isinstance(signature, str):
        return False
    clean = {"witness_did": witness_did, "signature": signature}
    evidence = receipt.get("evidence")
    if evidence is not None and not isinstance(evidence, dict):
        return False
    existing = (evidence or {}).get("witness_signatures", [])
    if not isinstance(existing, list):
        return False
    if not _corroborates(receipt, clean):
        return False
    if clean not in existing:
        receipt["evidence"] = {**(evidence or {}), "witness_signatures": [*existing, clean]}
    return True


# ── the exchange ──────────────────────────────────────────────────────


def cosign_request(receipt: dict[str, Any]) -> dict[str, Any]:
    """The request an issuer sends the counterparty named in its receipt.

    It carries the signed receipt and nothing else. It needs no sender
    authentication: the receipt is signed, so it does not matter who relays it.
    """
    return {"type": COSIGN_REQUEST_TYPE, "receipt": receipt}


def _response(receipt: object, status: str, **members: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"type": COSIGN_RESPONSE_TYPE}
    if isinstance(receipt, dict):
        # A receipt that cannot be canonicalized has no hash to report.
        with contextlib.suppress(ValueError, TypeError, RecursionError, OverflowError):
            out["receipt_hash"] = receipt_hash(receipt)
    out["status"] = status
    out.update(members)
    return out


def answer_cosign_request(
    request: object,
    witness: Identity,
    *,
    confirm: Confirm,
    log: ReceiptLog | None = None,
    counterpart: Callable[[dict[str, Any]], dict[str, Any] | None] | None = None,
    retry_after_seconds: int | None = None,
    **verify_options: Any,
) -> dict[str, Any]:
    """The counterparty's response to a co-sign request. Never raises on a
    malformed request.

    The decision is :func:`witness_receipt`'s, with the same ``confirm``, ``log``
    and ``verify_options``. The response has ``status``:

    * ``"cosigned"`` with ``witness``, the co-signature. When ``counterpart`` is
      given it is called with the receipt and may return the counterparty's own
      receipt (:func:`issue_counterpart`), which is sent along;
    * ``"pending"`` when ``confirm`` returned ``None``, with
      ``retry_after_seconds`` if given. The issuer asks again later with the same
      request. Asking twice is safe: the answer for a receipt already co-signed
      comes from the log;
    * ``"refused"`` with a ``reason`` from :data:`COSIGN_REASONS`.
    """
    if not isinstance(request, dict) or request.get("type") != COSIGN_REQUEST_TYPE:
        return _response(None, "refused", reason="malformed_request")
    receipt = request.get("receipt")
    if not isinstance(receipt, dict):
        return _response(None, "refused", reason="malformed_request")

    result = witness_receipt(receipt, witness, confirm=confirm, log=log, **verify_options)
    if result.ok:
        response = _response(receipt, "cosigned", witness=result.witness)
        if counterpart is not None:
            own = counterpart(receipt)
            if own is not None:
                response["counterpart"] = own
        return response
    if result.reason == "pending":
        extra = {} if retry_after_seconds is None else {"retry_after_seconds": retry_after_seconds}
        return _response(receipt, "pending", **extra)
    return _response(receipt, "refused", reason=result.reason)


def apply_cosign_response(receipt: dict[str, Any], response: object) -> CosignOutcome:
    """Apply the counterparty's response to ``receipt``, in place.

    Only a co-signature that verifies changes the receipt. A response is
    unauthenticated: whoever carried it could have altered it. That is safe
    because the one thing that matters, the co-signature, is checked here against
    the counterparty's key (:func:`attach_witness`), and a forged ``"refused"`` or
    ``"pending"`` can only leave the receipt without a co-signature. A receipt
    without one is still valid; it is not corroborated (spec §5.1).

    A ``counterpart`` receipt in the response is checked with
    :func:`verify_counterpart` and returned in the outcome if it holds up. A bad
    one does not undo the co-signature.

    Never raises on a malformed response: that is ``invalid_response``.
    """
    if not isinstance(response, dict) or response.get("type") != COSIGN_RESPONSE_TYPE:
        return CosignOutcome("invalid_response", "malformed", "not a co-sign response")
    status = response.get("status")
    declared = response.get("receipt_hash")
    if declared is not None and declared != receipt_hash(receipt):
        return CosignOutcome(
            "invalid_response", "wrong_receipt", "the response is about another receipt"
        )

    if status == "cosigned":
        if declared is None:
            return CosignOutcome("invalid_response", "malformed", "receipt_hash is missing")
        if not attach_witness(receipt, response.get("witness")):
            return CosignOutcome(
                "invalid_response",
                "bad_witness",
                "the co-signature is not the counterparty's or does not verify",
            )
        carried = response.get("counterpart")
        if carried is None:
            return CosignOutcome("cosigned", "cosigned", "co-signature attached")
        if not isinstance(carried, dict):
            return CosignOutcome(
                "cosigned",
                "cosigned",
                "co-signature attached",
                None,
                "counterpart is not an object",
            )
        verdict = verify_counterpart(carried, receipt)
        if verdict.ok:
            return CosignOutcome("cosigned", "cosigned", "co-signature attached", carried)
        return CosignOutcome(
            "cosigned",
            "cosigned",
            "co-signature attached",
            None,
            f"{verdict.stage}: {verdict.detail}",
        )
    if status == "pending":
        retry = response.get("retry_after_seconds")
        usable = (
            retry if isinstance(retry, int) and not isinstance(retry, bool) and retry >= 0 else None
        )
        return CosignOutcome(
            "pending", "pending", "the counterparty has not decided yet", retry_after_seconds=usable
        )
    if status == "refused":
        reason = response.get("reason")
        reason = reason if isinstance(reason, str) and reason in COSIGN_REASONS else "refused"
        return CosignOutcome("refused", reason, "the counterparty did not co-sign")
    return CosignOutcome("invalid_response", "malformed", "unknown status")


# ── the counterparty's own receipt ────────────────────────────────────


def counterpart_link(original: dict[str, Any]) -> dict[str, Any]:
    """The value of ``extensions["stellarminds.ai.counterpart"]`` that points at
    ``original``: its hash (:func:`sm_arp.receipt_hash`), and its ``receipt_id``
    and ``issuer_did`` so a holder can look it up."""
    return {
        "v": COUNTERPART_VERSION,
        "receipt_hash": receipt_hash(original),
        "receipt_id": original["receipt_id"],
        "issuer_did": original["issuer_did"],
    }


def counterpart_of(receipt: object) -> dict[str, Any] | None:
    """The counterpart link ``receipt`` carries, or ``None`` if it carries none.
    The link is returned as found; :func:`verify_counterpart` judges it."""
    extensions = receipt.get("extensions") if isinstance(receipt, dict) else None
    link = extensions.get(COUNTERPART_KEY) if isinstance(extensions, dict) else None
    return link if isinstance(link, dict) else None


def is_counterpart(receipt: object) -> bool:
    """True iff ``receipt`` carries the counterpart extension at all, well-formed
    or not. A scoring profile uses this to count a linked pair once
    (``cosign.md`` §5): the original is the unit, the counterpart is a record."""
    extensions = receipt.get("extensions") if isinstance(receipt, dict) else None
    return isinstance(extensions, dict) and COUNTERPART_KEY in extensions


def issue_counterpart(
    issuer: Identity,
    original: dict[str, Any],
    *,
    principal_did: str,
    action: dict[str, Any],
    extensions: dict[str, Any] | None = None,
    **issue_options: Any,
) -> dict[str, Any]:
    """Issue the counterparty's own receipt for the interaction ``original``
    records, linked to it by hash.

    ``issuer`` is the counterparty named in ``original``, and ``action`` is its
    side of the interaction: ``counterparty_did`` is the original's issuer, the
    category is the mirror of the original's where one is defined
    (:data:`COUNTERPART_CATEGORIES`), and an amount is the original's with the
    sign reversed. ``issue_options`` go to :func:`sm_arp.issue_receipt`.

    Raises ``ValueError`` if the result would not pass
    :func:`verify_counterpart`. Issuing a receipt that points at one you have not
    verified records someone else's claim as your own.
    """
    if extensions is not None and COUNTERPART_KEY in extensions:
        raise ValueError(f"extensions already has {COUNTERPART_KEY!r}")
    receipt = issue_receipt(
        issuer,
        principal_did=principal_did,
        action=action,
        extensions={**(extensions or {}), COUNTERPART_KEY: counterpart_link(original)},
        **issue_options,
    )
    verdict = verify_counterpart(receipt, original)
    if not verdict.ok:
        raise ValueError(f"not a counterpart of the original: {verdict.detail}")
    return receipt


def _fail(detail: str) -> VerifyResult:
    return VerifyResult(False, "counterpart", detail)


_MALFORMED = object()


def _amount(action: dict[str, Any]) -> tuple[str, int] | object | None:
    """``(currency, cents)``, ``None`` when the action carries no amount, or
    ``_MALFORMED``. Receipt verification does not check the shape of
    ``action.amount``, and both receipts are sender data."""
    if "amount" not in action:
        return None
    amount = action["amount"]
    if not isinstance(amount, dict):
        return _MALFORMED
    currency, cents = amount.get("currency"), amount.get("cents")
    if not isinstance(currency, str) or isinstance(cents, bool) or not isinstance(cents, int):
        return _MALFORMED
    return currency, cents


def verify_counterpart(
    receipt: dict[str, Any], original: dict[str, Any], **verify_options: Any
) -> VerifyResult:
    """Do ``receipt`` and ``original`` record one interaction from its two sides?

    ``receipt`` carries the counterpart link; ``original`` is the receipt the
    verifier holds for it. Both are verified first (:func:`sm_arp.verify_receipt`,
    strict, with ``verify_options``), then, at stage ``counterpart``:

    1. the link is an object with exactly ``v`` (``1``), ``receipt_hash`` (64
       lowercase hex), ``receipt_id`` and ``issuer_did``;
    2. it names ``original``: same ``receipt_id``, same ``issuer_did``, and
       ``receipt_hash`` equal to :func:`sm_arp.receipt_hash` of it;
    3. ``original`` is not itself a counterpart. A pair is a pair;
    4. the parties mirror: ``receipt``'s issuer is the original's
       ``action.counterparty_did`` and ``receipt``'s ``action.counterparty_did``
       is the original's issuer;
    5. the categories mirror where :data:`COUNTERPART_CATEGORIES` defines a pair;
    6. if both carry ``action.amount``, the currency is the same and the cents
       add up to zero.

    ``receipt_hash`` leaves out detached co-signatures, so the link keeps
    matching after the original is co-signed. A receipt without the link fails:
    this function answers "is it the counterpart", not "is it valid".
    """
    for name, r in (("receipt", receipt), ("original", original)):
        verdict = verify_receipt(r, **verify_options)
        if not verdict.ok:
            if name == "receipt":
                return verdict
            return _fail(f"the original does not verify: {verdict.stage}: {verdict.detail}")

    extensions = receipt.get("extensions")
    if not isinstance(extensions, dict) or COUNTERPART_KEY not in extensions:
        return _fail("the receipt carries no counterpart link")
    link = extensions[COUNTERPART_KEY]
    if not isinstance(link, dict) or set(link) != _LINK_MEMBERS:
        return _fail("the link must have exactly v, receipt_hash, receipt_id and issuer_did")
    version = link["v"]
    if isinstance(version, bool) or version != COUNTERPART_VERSION:
        return _fail(f"unsupported link version {version!r}")
    digest = link["receipt_hash"]
    if not isinstance(digest, str) or not _HEX64.fullmatch(digest):
        return _fail("receipt_hash is not 64 lowercase hex characters")

    if link["receipt_id"] != original["receipt_id"] or link["issuer_did"] != original["issuer_did"]:
        return _fail("the link names another receipt")
    if digest != receipt_hash(original):
        return _fail("receipt_hash is not the hash of the original")
    if is_counterpart(original):
        return _fail("the original is itself a counterpart")

    mine, theirs = receipt["action"], original["action"]
    if receipt["issuer_did"] == original["issuer_did"]:
        return _fail("a receipt and its counterpart have different issuers")
    if theirs.get("counterparty_did") != receipt["issuer_did"]:
        return _fail("the original does not name this receipt's issuer as its counterparty")
    if mine.get("counterparty_did") != original["issuer_did"]:
        return _fail("this receipt does not name the original's issuer as its counterparty")

    allowed = COUNTERPART_CATEGORIES.get(theirs["category"])
    if allowed is not None and mine["category"] not in allowed:
        return _fail(
            f"category {mine['category']!r} is not the counterpart of {theirs['category']!r}"
        )

    a, b = _amount(mine), _amount(theirs)
    if a is _MALFORMED or b is _MALFORMED:
        return _fail("an amount is not {currency, cents} with integer cents")
    if isinstance(a, tuple) and isinstance(b, tuple):
        if a[0] != b[0]:
            return _fail("the two amounts are in different currencies")
        if a[1] + b[1] != 0:
            return _fail("the two amounts do not add up to zero")
    return VerifyResult.accepted()
