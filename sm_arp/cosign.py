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
import logging
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .identity import Identity
from .receipts import VerifyResult, issue_receipt, receipt_hash, verify_receipt
from .store import AppendRefused, ReceiptLog
from .vrp import cosign_receipt, is_corroborated

_log = logging.getLogger(__name__)

#: The capability identifier an agent lists, wherever it describes what it
#: supports, to say that it answers the co-sign exchange.
COSIGN_CAPABILITY = "https://stellarminds.ai/schemas/sm-arp/0.1/cosign.schema.json"
#: The method name for transports that address a request by name.
COSIGN_METHOD = "arp/cosign"
COSIGN_REQUEST_TYPE = "arp.cosign.request/0.1"
COSIGN_RESPONSE_TYPE = "arp.cosign.response/0.1"

#: The most grants a co-sign request or response may carry
#: (``spec/arp/0.2/spec.md`` §5).
MAX_CARRIED_GRANTS = 8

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

#: Every ``reason`` of a :class:`CosignResult`. ``"cosigned"`` is the only success.
COSIGN_REASONS = (
    "cosigned",
    "malformed_request",
    "invalid_receipt",
    "not_counterparty",
    "declined",
    "pending",
    "conflict",
)
#: The reasons a ``"refused"`` response may carry (``cosign.md`` §3.2). A response
#: that says ``refused`` with any other reason is read as plain ``"refused"``.
COSIGN_REFUSAL_REASONS = (
    "malformed_request",
    "invalid_receipt",
    "not_counterparty",
    "declined",
    "conflict",
)

#: A receipt nested deeper than this is refused before anything walks it. No
#: receipt this specification describes comes near it.
MAX_RECEIPT_DEPTH = 64
#: A base64 Ed25519 signature is 88 characters. Longer text is refused undecoded.
_MAX_SIGNATURE_CHARS = 88

_LINK_MEMBERS = frozenset({"v", "receipt_hash", "receipt_id", "issuer_did"})

_CITED_HASH = re.compile(r"(?:sha256:)?([0-9a-f]{64})")


def cited_digest(value: object) -> str | None:
    """The 64 hex digits of a receipt hash as a record cites it, or ``None``.

    A receipt is cited by ``sha256:<64 lowercase hex>``, its chain link
    (``spec.md`` §6.4). The ``receipt_hash`` members of this extension were
    defined, in ``arp/0.1`` and ``arp/0.2``, as the digits alone, which
    :func:`sm_arp.receipt_hash` still writes for them: a reader takes both
    spellings and compares the digits (``cosign.md`` §3.4)."""
    if not isinstance(value, str):
        return None
    match = _CITED_HASH.fullmatch(value)
    return match.group(1) if match else None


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
    #: ``True`` when this call made the co-signature, ``False`` when it was
    #: already in the log and is returned again (and for every refusal).
    fresh: bool = False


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


# ── grants that travel with a receipt (spec/arp/0.2/spec.md §5) ───────


def _grant_list(grants: object) -> list[dict[str, Any]] | None:
    """``grants`` as a list of at most :data:`MAX_CARRIED_GRANTS` receipt
    objects with distinct string ``receipt_id``s, or ``None`` if it is not one."""
    if not isinstance(grants, (list, tuple)) or len(grants) > MAX_CARRIED_GRANTS:
        return None
    ids = [g.get("receipt_id") if isinstance(g, dict) else None for g in grants]
    if not all(isinstance(i, str) and i for i in ids) or len(set(ids)) != len(ids):
        return None
    return list(grants)


def carried_grants(message: object) -> dict[str, dict[str, Any]]:
    """The grants a co-sign request or response carries, keyed by ``receipt_id``.

    Empty when the message carries none, or its ``grants`` member is malformed.
    They are the sender's data and prove nothing by being there: hand them to
    :func:`sm_arp.verify_receipt` as ``grants=``, which checks each one it uses.

    Do not add them to an index you keep without verifying each one first. An
    index is keyed by ``receipt_id``, which anyone can choose, and a grant you
    hold wins over a carried one: an unverified entry stored under someone
    else's ``receipt_id`` would make the real grant be refused later.
    """
    carried = _grant_list(message.get("grants")) if isinstance(message, dict) else None
    return {g["receipt_id"]: g for g in carried or []}


def _own_grants(grants: Sequence[dict[str, Any]] | None, name: str) -> list[dict[str, Any]]:
    """The caller's own list of grants to send, checked. Raises ``ValueError``."""
    if grants is None:
        return []
    listed = _grant_list(grants)
    if listed is None:
        raise ValueError(
            f"{name} is a list of at most {MAX_CARRIED_GRANTS} grant receipts, "
            "each with its own receipt_id"
        )
    return listed


def _with_carried_grants(
    verify_options: dict[str, Any], message: dict[str, Any], accept: bool = True
) -> dict[str, Any] | None:
    """``verify_options`` with the grants ``message`` carries added to its
    ``grants`` index, or ``None`` if the ``grants`` member is malformed.

    A carried grant is the sender's data. That is safe: a grant counts only if
    its principal signed it, which the authority check establishes for itself.
    A grant the caller already holds under the same ``receipt_id`` is kept.
    Revocations are never taken from the sender; they are the caller's
    ``revocations=``.

    A caller that passes ``revocations``, ``trusted_grant_issuers`` or
    ``require_grant_precedes_action`` and no ``grants`` gets an empty index.
    :func:`sm_arp.verify_receipt` raises for those options without ``grants``, and
    here that would let the sender decide whether this call raises, by sending a
    grant or not.

    With ``accept`` false the member is ignored, whatever it holds, as by an
    implementation that does not know it.
    """
    carried = _grant_list(message["grants"]) if accept and "grants" in message else []
    if carried is None:
        return None
    held = verify_options.get("grants")
    wants_authority = any(
        verify_options.get(name) is not None for name in ("revocations", "trusted_grant_issuers")
    ) or bool(verify_options.get("require_grant_precedes_action"))
    if not carried and (held is not None or not wants_authority):
        return verify_options
    index = {g["receipt_id"]: g for g in carried}
    index.update(held or {})
    return {**verify_options, "grants": index}


# ── co-signing ────────────────────────────────────────────────────────


def _action(receipt: object) -> dict[str, Any]:
    action = receipt.get("action") if isinstance(receipt, dict) else None
    return action if isinstance(action, dict) else {}


def _too_deep(value: object, limit: int = MAX_RECEIPT_DEPTH) -> bool:
    """Is ``value`` nested more than ``limit`` containers deep? Iterative, so the
    answer never depends on the interpreter's recursion limit."""
    stack: list[tuple[object, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, dict):
            children: Any = item.values()
        elif isinstance(item, list | tuple):
            children = item
        else:
            continue
        if depth > limit:
            return True
        stack.extend((child, depth + 1) for child in children)
    return False


def _entry_did(entry: dict[str, Any]) -> object:
    """The DID a witness entry names: ``witness_did``, or the ``signer_did`` alias
    readers must accept (spec §5.1) when ``witness_did`` is absent."""
    return entry["witness_did"] if "witness_did" in entry else entry.get("signer_did")


def _cosign_problem(receipt: dict[str, Any]) -> str | None:
    """Why a co-signature cannot be attached to ``receipt`` and recorded, or
    ``None``. Receipt verification does not look at these members."""
    for name in ("receipt_id", "issuer_did"):
        if not isinstance(receipt.get(name), str) or not receipt[name]:
            return f"{name} is not a non-empty string"
    if "evidence" not in receipt:
        return None
    evidence = receipt["evidence"]
    if not isinstance(evidence, dict):
        return "evidence is not an object"
    if not evidence:
        # The issuer signed ``"evidence": {}``. With a co-signature attached the
        # canonical form drops an evidence object that holds nothing else
        # (spec §6.1), so the signed bytes would change and the receipt break.
        return "an empty evidence object cannot take a co-signature"
    if "witness_signatures" in evidence and not isinstance(evidence["witness_signatures"], list):
        return "evidence.witness_signatures is not an array"
    return None


def _corroborates(receipt: dict[str, Any], entry: dict[str, Any]) -> bool:
    """Is ``entry``, alone, a verifying co-signature by the receipt's counterparty?
    Never raises: a receipt that cannot be canonicalized is corroborated by nothing."""
    signature = entry.get("signature")
    if not isinstance(signature, str) or len(signature) > _MAX_SIGNATURE_CHARS:
        return False
    evidence = receipt.get("evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    probe = {k: v for k, v in receipt.items() if k != "evidence"}
    probe["evidence"] = {**evidence, "witness_signatures": [entry]}
    try:
        return is_corroborated(probe)
    except (ValueError, TypeError, AttributeError, RecursionError, OverflowError):
        return False


def _own_entry(receipt: dict[str, Any], did: str) -> dict[str, Any] | None:
    """The entry by ``did`` on ``receipt``, if it is there and corroborates."""
    evidence = receipt.get("evidence")
    witnesses = evidence.get("witness_signatures") if isinstance(evidence, dict) else None
    if not isinstance(witnesses, list):
        return None
    for entry in witnesses:
        if isinstance(entry, dict) and _entry_did(entry) == did and _corroborates(receipt, entry):
            return {"witness_did": did, "signature": entry["signature"]}
    return None


def _refuse(reason: str, detail: str) -> CosignResult:
    return CosignResult(False, reason, detail)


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

    1. the receipt must be something a co-signature can be attached to and
       recorded: an object nested no deeper than :data:`MAX_RECEIPT_DEPTH`, with
       string ``receipt_id`` and ``issuer_did``, and an ``evidence`` member that
       is absent or a non-empty object whose ``witness_signatures``, if any, is
       an array. Otherwise ``invalid_receipt``;
    2. if ``log`` already holds this exact receipt with this witness's
       co-signature, that co-signature is returned (``fresh`` is ``False``).
       ``confirm`` is not asked again and the receipt is not verified again:
       no freshness window, no grant, no revocation and no ``accept_versions``
       are applied. The question was answered when the receipt was first
       co-signed, signing is deterministic, so it is the same bytes, and the
       co-signature already left this witness then. A grant revoked since does
       not take it back;
    3. the receipt must verify (:func:`sm_arp.verify_receipt`, strict;
       ``verify_options`` are passed to it, so ``now=`` adds the freshness window
       and ``grants=`` the authority chain). Otherwise ``invalid_receipt``;
    4. ``action.counterparty_did`` must be ``witness.did``, and the witness must not
       be the issuer. Otherwise ``not_counterparty``;
    5. ``confirm(copy of the receipt)`` is the application's own knowledge of the
       interaction: ``True`` co-signs, ``False`` is ``declined``, ``None`` is
       ``pending`` (for example, a human has to look). The library cannot know
       whether the money arrived or the message was received. ``confirm`` is
       required so that signing without checking is something a caller has to
       write down. It is handed a copy: nothing it does changes what is signed;
    6. the co-signature is made and the receipt is appended to ``log`` with it
       attached. Only if that succeeds is the co-signature returned. If the log
       already holds a different receipt under this issuer and ``receipt_id``,
       or one that claims the same predecessor, the answer is ``conflict`` and
       nothing is returned: the issuer has shown this witness two versions of
       its record. A receipt the log refuses for another reason is
       ``invalid_receipt``.

    Without ``log`` nothing is recorded, step 2 and the conflict check do not
    happen, and two versions of one ``receipt_id`` would both be co-signed. A
    counterparty that co-signs should keep what it co-signed.

    With ``now=``, a receipt answered ``pending`` is checked against the window
    again when the issuer asks again. Use a window at least as long as the time
    the decision may take.

    With ``pq_pin_new=True`` a post-quantum key is pinned only when this call
    co-signs: for the receipt's issuer, and for the issuer of a grant it relies
    on. A request that is refused, declined or pending pins nothing, so nobody
    can fill the pin store by sending receipts this witness will not sign.

    Never raises on a malformed receipt: that is ``invalid_receipt``. An error of
    the log's own storage is not caught.
    """
    if not isinstance(receipt, dict):
        return _refuse("invalid_receipt", "the receipt is not an object")
    if _too_deep(receipt):
        return _refuse("invalid_receipt", f"nested deeper than {MAX_RECEIPT_DEPTH} levels")
    problem = _cosign_problem(receipt)
    if problem is not None:
        return _refuse("invalid_receipt", problem)
    did = witness.did

    held, same = None, False
    if log is not None:
        held = log.get(receipt["receipt_id"], receipt["issuer_did"])
        if held is not None:
            try:
                same = receipt_hash(held) == receipt_hash(receipt)
            except (ValueError, TypeError, RecursionError, OverflowError):
                return _refuse("invalid_receipt", "the receipt cannot be canonicalized")
            entry = _own_entry(held, did) if same else None
            if entry is not None:
                return CosignResult(
                    True, "cosigned", "already co-signed; returned from the log", entry
                )

    # Verified without pinning. Pins are written at the end, for a receipt
    # this call co-signs and nothing else.
    pin_new = verify_options.get("pq_pin_new", False)
    unpinned = {**verify_options, "pq_pin_new": False} if pin_new is True else verify_options
    verdict = verify_receipt(receipt, **unpinned)
    if not verdict.ok:
        return _refuse("invalid_receipt", f"{verdict.stage}: {verdict.detail}")

    if _action(receipt).get("counterparty_did") != did:
        return _refuse("not_counterparty", "action.counterparty_did is not this signer's DID")
    if receipt["issuer_did"] == did:
        return _refuse("not_counterparty", "a receipt's issuer cannot co-sign it")
    if held is not None and not same:
        # A second version that verifies. Said before ``confirm`` is asked: it is
        # refused whatever the application would say about it.
        return _refuse("conflict", "the log holds another receipt under this receipt_id")

    answer = confirm(copy.deepcopy(receipt))
    if answer is None:
        return _refuse("pending", "the counterparty has not decided yet")
    if answer is not True:
        return _refuse("declined", "the counterparty did not confirm the interaction")

    entry = cosign_receipt(receipt, signing_key_bytes=witness.sk_bytes, witness_did=did)
    if log is not None:
        # Start from the copy the log already holds, if any, so that witness
        # entries it has and this request lacks are kept.
        stored = copy.deepcopy(held if held is not None else receipt)
        if not attach_witness(stored, entry):
            return _refuse("invalid_receipt", "the co-signature cannot be attached to this receipt")
        try:
            log.append(stored)
        except AppendRefused as e:
            reason = "conflict" if e.reason in ("rewrite", "fork") else "invalid_receipt"
            return _refuse(reason, f"{e.reason}: {e.detail}")
    if pin_new is True:
        # The same check again, now allowed to pin. Its verdict is the one above.
        verify_receipt(receipt, **verify_options)
    return CosignResult(True, "cosigned", "co-signed", entry, fresh=True)


def attach_witness(receipt: dict[str, Any], entry: object) -> bool:
    """Add a counterparty co-signature to ``receipt``, in place, if it holds up.

    ``entry`` usually arrived from another agent. It is attached only when it is
    signed by the receipt's ``action.counterparty_did`` and verifies over this
    receipt. Returns ``True`` if the receipt now carries it (including when it
    already did), ``False`` if the entry was not usable or the receipt cannot
    take one (see :func:`witness_receipt`, step 1); the receipt is then
    untouched. Never raises on a malformed entry or receipt.

    Co-signatures are detached (spec §5.1): attaching one changes neither the
    issuer's signature nor the receipt's hash.
    """
    if not isinstance(receipt, dict) or not isinstance(entry, dict):
        return False
    witness_did, signature = _entry_did(entry), entry.get("signature")
    if not isinstance(witness_did, str) or not isinstance(signature, str):
        return False
    if _too_deep(receipt) or _cosign_problem(receipt) is not None:
        return False
    clean = {"witness_did": witness_did, "signature": signature}
    evidence = receipt.get("evidence") or {}
    existing = evidence.get("witness_signatures", [])
    if not _corroborates(receipt, clean):
        return False
    if clean not in existing:
        receipt["evidence"] = {**evidence, "witness_signatures": [*existing, clean]}
    return True


# ── the exchange ──────────────────────────────────────────────────────


def cosign_request(
    receipt: dict[str, Any], *, grants: Sequence[dict[str, Any]] | None = None
) -> dict[str, Any]:
    """The request an issuer sends the counterparty named in its receipt.

    It carries the signed receipt. It needs no sender authentication: the
    receipt is signed, so it does not matter who relays it.

    ``grants`` are the ``authority_granted`` receipts the receipt relies on, sent
    along so the counterparty can check them (``spec/arp/0.2/spec.md`` §5). An
    ``arp/0.2`` receipt for a purchase, a payment or a commitment does not
    verify without its grant, so send it unless the counterparty already holds
    it. At most :data:`MAX_CARRIED_GRANTS`, each with its own ``receipt_id``
    (``ValueError`` otherwise).
    """
    request: dict[str, Any] = {"type": COSIGN_REQUEST_TYPE, "receipt": receipt}
    carried = _own_grants(grants, "grants")
    if carried:
        request["grants"] = carried
    return request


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
    counterpart_grants: Sequence[dict[str, Any]] | None = None,
    accept_carried_grants: bool = True,
    retry_after_seconds: int | None = None,
    **verify_options: Any,
) -> dict[str, Any]:
    """The counterparty's response to a co-sign request. Never raises on a
    malformed request.

    The decision is :func:`witness_receipt`'s, with the same ``confirm``, ``log``
    and ``verify_options``. Grants the request carries are added to the
    ``grants`` option (a grant the caller holds under the same ``receipt_id`` is
    kept), so the authority check runs on a receipt that arrives with its grant.
    A carried grant proves itself or is rejected: it counts only if the
    receipt's principal signed it. Whether a grant was revoked is never taken
    from the request; pass the revocations you hold as ``revocations=``. With
    ``revocations`` and no ``grants`` of your own, a receipt that names a grant
    the request does not carry is refused.

    Because carried grants are used, your ``grants=`` index is not a list of the
    only grants you will accept: a receipt may arrive with a valid grant you
    have never seen, and you hold no revocation for a grant you never heard of.
    ``accept_carried_grants=False`` ignores the request's ``grants`` member, so
    only grants you hold count. An ``arp/0.2`` purchase whose grant you do not
    hold is then refused.

    ``counterpart`` is called with the receipt only. If your counterpart is
    issued with :func:`issue_counterpart` and the original needs its grant, the
    callback takes it from the request: ``carried_grants(request)``.

    ``counterpart_grants`` are the grants your own counterpart receipt relies
    on. They are sent with it, and only with it.

    The response has ``status``:

    * ``"cosigned"`` with ``witness``, the co-signature. When ``counterpart`` is
      given and this call made the co-signature, it is called with a copy of the
      receipt and may return the counterparty's own receipt
      (:func:`issue_counterpart`), which is sent along. It is **not** called when
      the answer comes from the log, so a request that is replayed, by the issuer
      or by anyone who saw it, makes the counterparty sign nothing new. If it
      raises, the co-signature (already recorded) is still returned, without a
      counterpart, and the error is logged;
    * ``"pending"`` when ``confirm`` returned ``None``, with
      ``retry_after_seconds`` if given. The issuer asks again later with the same
      request. Asking twice is safe: the answer for a receipt already co-signed
      comes from the log;
    * ``"refused"`` with a ``reason`` from :data:`COSIGN_REFUSAL_REASONS`. A
      ``grants`` member that is not a list of at most :data:`MAX_CARRIED_GRANTS`
      receipt objects with distinct ``receipt_id``s is ``malformed_request``.

    ``retry_after_seconds`` is a non-negative whole number, and
    ``counterpart_grants`` a list like the one a request may carry (``ValueError``
    otherwise).
    """
    if not isinstance(accept_carried_grants, bool):
        raise ValueError("accept_carried_grants must be True or False")
    own_grants = _own_grants(counterpart_grants, "counterpart_grants")
    if retry_after_seconds is not None and (
        isinstance(retry_after_seconds, bool)
        or not isinstance(retry_after_seconds, int)
        or retry_after_seconds < 0
    ):
        raise ValueError("retry_after_seconds must be a non-negative whole number")
    if not isinstance(request, dict) or request.get("type") != COSIGN_REQUEST_TYPE:
        return _response(None, "refused", reason="malformed_request")
    receipt = request.get("receipt")
    if not isinstance(receipt, dict):
        return _response(None, "refused", reason="malformed_request")
    options = _with_carried_grants(verify_options, request, accept_carried_grants)
    if options is None:
        return _response(receipt, "refused", reason="malformed_request")

    result = witness_receipt(receipt, witness, confirm=confirm, log=log, **options)
    if result.ok:
        response = _response(receipt, "cosigned", witness=result.witness)
        if counterpart is not None and result.fresh:
            try:
                own = counterpart(copy.deepcopy(receipt))
            except Exception:  # the co-signature is recorded and must still be returned
                _log.exception("the counterpart callback failed; answering without a counterpart")
                own = None
            if isinstance(own, dict):
                response["counterpart"] = own
                if own_grants:
                    response["grants"] = own_grants
        return response
    if result.reason == "pending":
        extra = {} if retry_after_seconds is None else {"retry_after_seconds": retry_after_seconds}
        return _response(receipt, "pending", **extra)
    return _response(receipt, "refused", reason=result.reason)


def apply_cosign_response(
    receipt: dict[str, Any],
    response: object,
    *,
    accept_carried_grants: bool = True,
    **verify_options: Any,
) -> CosignOutcome:
    """Apply the counterparty's response to ``receipt``, in place.

    Only a co-signature that verifies changes the receipt. A response is
    unauthenticated: whoever carried it could have altered it. That is safe
    because the one thing that matters, the co-signature, is checked here against
    the counterparty's key (:func:`attach_witness`), and a forged ``"refused"`` or
    ``"pending"`` can only leave the receipt without a co-signature. A receipt
    without one is still valid; it is not corroborated (spec §5.1).

    A ``counterpart`` receipt in the response is checked with
    :func:`verify_counterpart` and returned in the outcome if it holds up. A bad
    one does not undo the co-signature. ``verify_options`` go to that check, with
    the grants the response carries added to ``grants`` as in
    :func:`answer_cosign_request`. An ``arp/0.2`` receipt for a purchase, a
    payment or a commitment needs its grant there: pass yours as ``grants=``, or
    its counterpart is not accepted. ``accept_carried_grants=False`` ignores the
    grants the response carries.

    ``reason`` in the outcome is, by ``status``: ``"cosigned"``; ``"pending"``;
    for ``"refused"`` one of :data:`COSIGN_REFUSAL_REASONS` or plain
    ``"refused"``; for ``"invalid_response"`` one of ``"malformed"`` (not a
    response, or a member missing), ``"wrong_receipt"`` (about another receipt)
    and ``"bad_witness"`` (the co-signature is not the counterparty's, does not
    verify, or this receipt cannot take one).

    Never raises on a malformed response or receipt: that is ``invalid_response``.
    """
    if not isinstance(accept_carried_grants, bool):
        raise ValueError("accept_carried_grants must be True or False")
    if not isinstance(response, dict) or response.get("type") != COSIGN_RESPONSE_TYPE:
        return CosignOutcome("invalid_response", "malformed", "not a co-sign response")
    status = response.get("status")
    declared = response.get("receipt_hash")
    try:
        own_hash = receipt_hash(receipt)
    except (ValueError, TypeError, AttributeError, RecursionError, OverflowError):
        return CosignOutcome("invalid_response", "malformed", "the receipt cannot be hashed")
    if declared is not None and cited_digest(declared) != own_hash:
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
        options = _with_carried_grants(verify_options, response, accept_carried_grants)
        if options is None:
            return CosignOutcome(
                "cosigned",
                "cosigned",
                "co-signature attached",
                None,
                f"grants is not a list of at most {MAX_CARRIED_GRANTS} receipts",
            )
        verdict = verify_counterpart(carried, receipt, **options)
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
        reason = (
            reason if isinstance(reason, str) and reason in COSIGN_REFUSAL_REASONS else "refused"
        )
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
    verify_options: Mapping[str, Any] | None = None,
    **issue_options: Any,
) -> dict[str, Any]:
    """Issue the counterparty's own receipt for the interaction ``original``
    records, linked to it by hash.

    ``issuer`` is the counterparty named in ``original``, and ``action`` is its
    side of the interaction: ``counterparty_did`` is the original's issuer, the
    category is the mirror of the original's where one is defined
    (:data:`COUNTERPART_CATEGORIES`), and an amount is the original's with the
    sign reversed. ``issue_options`` go to :func:`sm_arp.issue_receipt`, so
    ``version="arp/0.2"`` issues an ``arp/0.2`` counterpart.

    ``verify_options`` go to the two checks below (:func:`sm_arp.verify_receipt`
    on the original, :func:`verify_counterpart` on the pair). When either
    receipt is an ``arp/0.2`` purchase, payment or commitment, they must hold
    its grant: ``verify_options={"grants": {...}}``.

    Raises ``ValueError`` if the result would not pass
    :func:`verify_counterpart`. Issuing a receipt that points at one you have not
    verified records someone else's claim as your own.
    """
    if extensions is not None and COUNTERPART_KEY in extensions:
        raise ValueError(f"extensions already has {COUNTERPART_KEY!r}")
    options = dict(verify_options or {})
    checked = verify_receipt(original, **options)
    if not checked.ok:
        raise ValueError(
            "not a counterpart of the original: the original does not verify "
            f"({checked.stage}: {checked.detail})"
        )
    receipt = issue_receipt(
        issuer,
        principal_did=principal_did,
        action=action,
        extensions={**(extensions or {}), COUNTERPART_KEY: counterpart_link(original)},
        **issue_options,
    )
    verdict = verify_counterpart(receipt, original, **options)
    if not verdict.ok:
        raise ValueError(f"not a counterpart of the original: {verdict.detail}")
    return receipt


def _fail(detail: str) -> VerifyResult:
    return VerifyResult(False, "counterpart", detail)


_MALFORMED = object()


def _amount(action: dict[str, Any]) -> tuple[str, int] | object | None:
    """``(currency, cents)``, ``None`` when the action carries no amount, or
    ``_MALFORMED``. Receipt verification does not check the shape of
    ``action.amount``, and both receipts are sender data.

    An integer is a JSON number with no fractional part, so ``1250.0`` is
    ``1250``: they are one number in JSON, they canonicalize to the same bytes,
    and a verifier in a language with a single number type cannot tell them
    apart. ``True`` is not a number."""
    if "amount" not in action:
        return None
    amount = action["amount"]
    if not isinstance(amount, dict):
        return _MALFORMED
    currency, cents = amount.get("currency"), amount.get("cents")
    if not isinstance(currency, str) or isinstance(cents, bool):
        return _MALFORMED
    if isinstance(cents, float) and cents.is_integer():
        cents = int(cents)
    if not isinstance(cents, int):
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
       lowercase hex, with or without ``sha256:``), ``receipt_id`` and ``issuer_did``;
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

    ``verify_options`` apply to both receipts alike. An option that can only be
    right for one of them (``prior=``, or ``now=`` when the two were issued
    further apart than the window) belongs in a :func:`sm_arp.verify_receipt`
    call of the caller's own, before this one.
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
    if type(version) is not int or version != COUNTERPART_VERSION:  # not True, not 1.0
        return _fail(f"unsupported link version {version!r}")
    digest = cited_digest(link["receipt_hash"])
    if digest is None:
        return _fail("receipt_hash is not sha256:<64 lowercase hex> or the 64 hex digits alone")
    if not isinstance(link["receipt_id"], str) or not isinstance(link["issuer_did"], str):
        return _fail("the link's receipt_id and issuer_did are strings")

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
