"""ARP receipts — build, sign, and verify per ``spec/arp/0.1``, and the
mandatory authority rules of ``spec/arp/0.2`` for a receipt of that version.

* canonicalise the body sans-``signature`` and sans the detached witness
  evidence (``evidence.witness_signatures``) with RFC 8785 JCS,
* sign the canonical bytes with the issuer's Ed25519 key,
* attach a standard-base64 (padded) signature.

Verification resolves ``issuer_did`` to a public key via did:key and checks the
structural envelope and the signature, then — each only when the caller supplies
the context it needs — ``issued_at`` freshness against a reference instant
(§3.3), a reversal's issuer against the original it reverses (§4.2), the
``authority_chain`` back to a grant (§4.5), and the ``previous_receipt_hash``
chain (§6.4).

A receipt MAY also carry post-quantum (ML-DSA) signatures in its ``extensions``
object (``spec/arp/0.1/pq-signatures.md``). They are optional on both sides:
``issue_receipt(..., pq_signer=...)`` adds them, and the ``pq_policy`` argument of
the verify functions decides what a verifier requires of them. See ``sm_arp.pq``.
"""

from __future__ import annotations

import base64
import hashlib
import re
import uuid
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass, replace
from dataclasses import field as dc_field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, cast

import jcs
from cryptography.exceptions import InvalidSignature

from . import bounded_json
from . import pq as _pq
from ._shape import shape_problem
from .identity import Signer as ReceiptSigner
from .identity import ed25519_signature_problem, pubkey_from_did, verify_ed25519
from .pq import PQ_EXTENSION_KEY, PQKeyResolver
from .timestamps import in_utc_range

if TYPE_CHECKING:
    from sm_signing import BindingStore, Signer

ARP_VERSION = "arp/0.1"
ARP_VERSION_0_2 = "arp/0.2"
# The wire versions this library verifies. ``issue_receipt`` writes ``arp/0.1``
# unless asked for ``arp/0.2``. An ``arp/0.2`` receipt has the same shape; its
# two extra rules (``spec/arp/0.2/spec.md`` §3, §4) are below.
SUPPORTED_VERSIONS = (ARP_VERSION, ARP_VERSION_0_2)
# arp/0.2 §4: an action in one of these categories must name a grant, and a
# verifier must hold that grant and find it valid.
HIGH_STAKES_CATEGORIES = frozenset(
    {"purchase", "payment_sent", "payment_received", "commitment_entered"}
)
# arp/0.2 §3: a receipt in one of these categories must be issued by its principal.
AUTHORITY_CATEGORIES = frozenset({"authority_granted", "authority_revoked"})

_UUID_V4_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
_RFC3339_UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
# RFC 3339 §5.6 ``date-time`` as the receipt schema spells it (``rfc3339Timestamp`` in
# schema/arp/0.1/common.schema.json): upper-case ``T`` and ``Z``, optional fraction,
# ``Z`` or a ``±hh:mm`` offset. ``datetime.fromisoformat`` alone also takes ISO 8601
# forms that are not RFC 3339 (basic format, week dates, a space for ``T``, no
# seconds, ``+05``), so a value must match this first. A leap second (``:60``)
# matches but cannot be represented, so it does not parse.
_RFC3339_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$"
)
# ``didKey`` and ``sha256Hash`` as schema/arp/0.1/common.schema.json spells them.
_DID_KEY_RE = re.compile(r"^did:key:z[1-9A-HJ-NP-Za-km-z]{32,}$")
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

KNOWN_CATEGORIES = {
    "purchase", "payment_sent", "payment_received", "message_sent",
    "message_received", "decision_made", "data_shared", "appointment_booked",
    "appointment_cancelled", "subscription_changed", "record_filed",
    "account_created", "account_closed", "attestation_issued",
    "attestation_received", "commitment_entered", "commitment_fulfilled",
    "commitment_breached", "vote_cast", "authority_granted",
    "authority_revoked", "other",
}  # fmt: skip
OUTCOMES = {"completed", "failed", "partial", "reversed", "pending"}

# §3.3 — the default accept window around a verifier's reference instant.
DEFAULT_MAX_SKEW_SECONDS = 300

#: Why an opt-in local policy refused a receipt that is otherwise acceptable
#: (stage ``"policy"``). The code opens ``VerifyResult.detail`` and is
#: :attr:`VerifyResult.policy_reason`. None of these is a rule of ``arp/0.1`` or
#: ``arp/0.2``: a receipt refused here is a valid receipt this verifier chose not
#: to act on.
POLICY_REASONS = (
    "missing_context",
    "unexpected_category",
    "grant_after_action",
    "revocation_evidence_missing",
    "revocation_evidence_stale",
    "revocation_evidence_future",
)

#: The ``authority_revoked`` receipts a verifier holds (§4.5 step 8): a list,
#: tuple or set of receipts, a mapping whose values are receipts, or one receipt.
#: See :func:`_held_revocations` for what is refused.
Revocations = Iterable[dict[str, Any]] | Mapping[str, dict[str, Any]]


def _held_revocations(revocations: Revocations | None) -> tuple[Any, ...] | None:
    """The caller's ``revocations`` argument as a tuple, read once per call.

    ``None`` stays ``None``: revocation is not evaluated. A mapping gives its
    values, except a mapping that is itself a receipt (it has a ``receipt_id``
    or an ``action``), which is one revocation: read as a mapping of receipts
    its values would be strings and objects that revoke nothing, and the
    revocation the caller handed over would be silently dropped.

    Two arguments are refused with ``TypeError``, because each would make a
    held revocation go unseen: text, and a one-shot iterator (a generator, a
    ``map``, a ``dict`` view iterator). An iterator is empty the second time it
    is read, so one reused for a second verification would revoke nothing
    there. This is a check on the caller's own argument; what the entries
    contain is sender data and never raises (:func:`_revocation_of`).
    """
    if revocations is None:
        return None
    if isinstance(revocations, (str, bytes, bytearray)):
        raise TypeError("revocations is a collection of receipts, not text")
    if isinstance(revocations, Mapping):
        if "receipt_id" in revocations or "action" in revocations:
            return (revocations,)
        return tuple(revocations.values())
    try:
        one_shot = iter(revocations) is revocations
    except TypeError:
        raise TypeError("revocations is a collection of receipts") from None
    if one_shot:
        raise TypeError(
            "revocations is a one-shot iterator, which is empty the second time it "
            "is read; pass a list, a tuple or a mapping"
        )
    return tuple(revocations)


def _accepted_versions(accept_versions: Collection[str] | None) -> frozenset[str]:
    """The caller's ``accept_versions`` argument as a set of version identifiers.

    ``None`` is every version this library implements. Refuses text with
    ``TypeError`` (``"arp/0.2"`` would otherwise be read as a set of single
    characters and accept nothing), and with ``ValueError`` an empty collection
    or a version this library does not implement: a verifier configured to
    accept only what it cannot verify would reject everything, which hides the
    mistake.
    """
    if accept_versions is None:
        return frozenset(SUPPORTED_VERSIONS)
    if isinstance(accept_versions, (str, bytes, bytearray, Mapping)):
        raise TypeError("accept_versions is a collection of version identifiers")
    accepted = frozenset(accept_versions)
    unknown = sorted(repr(v) for v in accepted if v not in SUPPORTED_VERSIONS)
    if not accepted or unknown:
        raise ValueError(
            f"accept_versions must name at least one of {SUPPORTED_VERSIONS}"
            + (f"; not {', '.join(unknown)}" if unknown else "")
        )
    return accepted


def _expected_categories(expected: Collection[str] | None) -> frozenset[str] | None:
    """The caller's ``expected_categories`` argument as a set, ``None`` when the
    caller states no expectation. Refused, as for ``accept_versions``: text, an
    empty collection, and a category this library does not know, which is a
    misspelling that would reject everything and hide the mistake."""
    if expected is None:
        return None
    if isinstance(expected, (str, bytes, bytearray, Mapping)):
        raise TypeError("expected_categories is a collection of action categories")
    wanted = frozenset(expected)
    unknown = sorted(repr(c) for c in wanted if c not in KNOWN_CATEGORIES)
    if not wanted or unknown:
        raise ValueError(
            "expected_categories must name at least one known category"
            + (f"; not {', '.join(unknown)}" if unknown else "")
        )
    return wanted


def _held_grant_issuers(trusted_grant_issuers: Collection[str] | None) -> frozenset[str]:
    """The caller's ``trusted_grant_issuers`` argument as a set of DIDs.

    Refuses text with ``TypeError`` (``"did:key:z…"`` would otherwise be read as
    a set of single characters and trust nobody, which hides the mistake) and
    refuses an entry that is not a string.
    """
    if trusted_grant_issuers is None:
        return frozenset()
    if isinstance(trusted_grant_issuers, (str, bytes, bytearray, Mapping)):
        raise TypeError("trusted_grant_issuers is a collection of DIDs")
    held = frozenset(trusted_grant_issuers)
    if not all(isinstance(did, str) for did in held):
        raise TypeError("trusted_grant_issuers is a collection of DIDs")
    return held


def new_receipt_id() -> str:
    return str(uuid.uuid4())


def now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def detach_witnesses(receipt: dict[str, Any]) -> dict[str, Any]:
    """A shallow-enough copy of ``receipt`` with ``evidence.witness_signatures``
    removed (§5, §6.1). An ``evidence`` object left empty by the removal is dropped
    too, so a receipt that carried *only* witnesses canonicalises to the same
    bytes as one that never had an ``evidence`` member.

    Witness co-signatures are *detached evidence*: third parties append them
    after the issuer signed, so they are outside the issuer's signature and
    outside the hash chain. This is the single rule every ARP byte-commitment
    shares — the issuer signature, the chain link, and the VRP corroboration
    payload — so a witness appended later never invalidates the issuer or moves
    the chain. The input is never mutated.
    """
    body = dict(receipt)
    evidence = body.get("evidence")
    if isinstance(evidence, dict) and "witness_signatures" in evidence:
        evidence = {k: v for k, v in evidence.items() if k != "witness_signatures"}
        if evidence:
            body["evidence"] = evidence
        else:
            del body["evidence"]
    return body


def canonical_bytes(receipt: dict[str, Any], *, include_signature: bool) -> bytes:
    """JCS-canonical bytes of a receipt, with or without the ``signature`` field.

    ``evidence.witness_signatures`` is always detached (see :func:`detach_witnesses`):
    ``include_signature=False`` yields the bytes the issuer signs (§6.1) and
    ``include_signature=True`` the bytes the hash chain links (§6.4).
    """
    body = detach_witnesses(receipt)
    if not include_signature:
        body.pop("signature", None)
    # jcs is untyped (no py.typed); canonicalize returns bytes at runtime. The
    # limits of §6.1 are applied where a receipt is issued and verified, not here:
    # callers canonicalize objects other than receipts with this function too.
    return cast(bytes, jcs.canonicalize(body))


def chain_link(receipt: dict[str, Any]) -> str:
    """``sha256:<hex>`` over the JCS bytes of a *signed* receipt (§6.4) — the
    issuer-signed body *including* its ``signature`` and *excluding* the detached
    ``evidence.witness_signatures``, so a witness appended after issuance does not
    change the link a successor receipt already committed to."""
    digest = hashlib.sha256(canonical_bytes(receipt, include_signature=True)).hexdigest()
    return f"sha256:{digest}"


def receipt_hash(receipt: dict[str, Any]) -> str:
    """The hash other records cite a receipt by: 64 lowercase hex characters, the
    §6.4 chain-link digest without its ``sha256:`` prefix.

    One receipt has one hash. It covers the issuer's ``signature``, so it names
    the signed artifact and not just its content, and it leaves out the detached
    ``evidence.witness_signatures``, so a co-signature added later does not change
    what an earlier citation points at. It says nothing about validity: hash a
    receipt you have verified.
    """
    return chain_link(receipt).removeprefix("sha256:")


def render(receipt: dict[str, Any]) -> str:
    """A one-line, human-readable rendering of a receipt: its date and the summary the
    issuer wrote, plus the outcome when it is not a plain completion.

    Domain-agnostic on purpose — ARP does not know what a receipt is *about*, so it
    renders the issuer's own ``human_summary``. A domain layer can supply richer
    phrasing; this is the consistent baseline every consumer can fall back to.
    """
    action = receipt.get("action")
    action = action if isinstance(action, dict) else {}
    summary = str(action.get("human_summary") or action.get("category") or "receipt")
    outcome = str(action.get("outcome") or "completed")
    issued = str(receipt.get("issued_at") or "")
    date = issued[:10] if len(issued) >= 10 and issued[4:5] == "-" else issued
    line = f"{date} — {summary}" if date else summary
    if outcome != "completed":
        line += f" ({outcome})"
    return line


def build_action(
    *,
    category: str,
    human_summary: str,
    outcome: str = "completed",
    counterparty_did: str | None = None,
    counterparty_label: str | None = None,
    amount_cents: int | None = None,
    currency: str = "USD",
    granted_by_receipt_id: str | None = None,
    machine_payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    action: dict[str, Any] = {
        "category": category,
        "human_summary": human_summary,
        "outcome": outcome,
    }
    if counterparty_did:
        action["counterparty_did"] = counterparty_did
    if counterparty_label:
        action["counterparty_label"] = counterparty_label
    if amount_cents is not None:
        action["amount"] = {"currency": currency, "cents": amount_cents}
    if granted_by_receipt_id:
        action["granted_by_receipt_id"] = granted_by_receipt_id
    if machine_payload is not None:
        action["machine_payload"] = machine_payload
    return action


def _with_container(receipt: dict[str, Any], container: dict[str, Any]) -> dict[str, Any]:
    """A shallow copy of ``receipt`` whose hybrid container is ``container``."""
    body = dict(receipt)
    body["extensions"] = {**receipt["extensions"], PQ_EXTENSION_KEY: container}
    return body


def _canonical_for(receipt: dict[str, Any]) -> Callable[[dict[str, Any]], bytes]:
    """``container -> bytes``: the §6.1 canonical bytes of ``receipt`` (no
    ``signature``, witnesses detached) with ``container`` in place of the one it
    carries. This is the ``C`` of the post-quantum signing input."""

    def canonical_for(container: dict[str, Any]) -> bytes:
        return canonical_bytes(_with_container(receipt, container), include_signature=False)

    return canonical_for


def pq_signing_input(receipt: dict[str, Any]) -> bytes:
    """The exact bytes an ML-DSA key signs for a hybrid receipt
    (``pq-signatures.md`` §4): the profile identifier, one zero byte, then the
    receipt's §6.1 canonical bytes computed with every container entry's ``sig``
    absent.

    Raises ``ValueError`` if ``receipt`` carries no well-formed container, and
    :class:`sm_arp.PQUnavailableError` without the ``pq`` extra.
    """
    present, container = _pq.find_container(receipt)
    if not present:
        raise ValueError(f"receipt has no {PQ_EXTENSION_KEY!r} extension")
    return _pq.signing_input(container, _canonical_for(receipt))


def issue_receipt(
    issuer: ReceiptSigner,
    *,
    principal_did: str,
    action: dict[str, Any],
    authority_chain: list[str] | None = None,
    evidence: dict[str, Any] | None = None,
    previous_receipt_hash: str | None = None,
    receipt_id: str | None = None,
    issued_at: str | None = None,
    composition: dict[str, Any] | None = None,
    extensions: dict[str, Any] | None = None,
    jurisdiction: dict[str, Any] | None = None,
    accessibility: dict[str, Any] | None = None,
    pq_signer: Signer | Sequence[Signer] | None = None,
    include_pq_pub: bool = True,
    version: str = ARP_VERSION,
) -> dict[str, Any]:
    """Assemble and sign an ARP receipt with ``issuer``'s key.

    ``version`` is the wire version written and signed: ``"arp/0.1"`` (default)
    or ``"arp/0.2"``. An ``arp/0.2`` receipt that no verifier could accept is
    refused here with ``ValueError``: a grant or revocation whose
    ``principal_did`` is not the issuer, and an action in a high-stakes category
    (:data:`HIGH_STAKES_CATEGORIES`) with no ``granted_by_receipt_id``
    (``spec/arp/0.2/spec.md`` §3, §4).

    A receipt of either version that the structure stage of
    :func:`verify_receipt` would reject is refused the same way: an ``amount``
    that is not a currency code and a whole number of cents, a member the schemas
    do not define, the category ``other`` without
    ``machine_payload.action_type_label``, and so on. One thing a strict
    verifier rejects can still be written, as before, for tolerant verifiers: a
    category this version does not know.

    ``composition`` is not a receipt member (the spec defines none), so a strict
    verifier rejects every receipt that carries it. A non-empty value raises
    :class:`ValueError`; carry such data in ``extensions`` under a namespaced key.
    An empty value (``None``, ``{}``) is left out, as before. The keyword stays
    so that existing calls that pass it empty keep working.

    ``extensions`` is the receipt's §12.1 extensions object (keys
    ``<namespace>.<field>``); it is part of the signed body.

    ``jurisdiction`` is the receipt's §8 object (``principal_residence``,
    ``action_locus``, ``data_residency``, ``applicable_regimes``,
    ``consent_evidence_hash``) and ``accessibility`` its §9 object
    (``summary_language``, ``alt_summaries``, ``screen_reader_hints``,
    ``complexity_level``, ``requires_review``). Both are part of the signed body,
    and a member or value their schemas reject is refused with ``ValueError``,
    as for ``action``. Like ``evidence``, an empty object is left out. Omit a
    jurisdiction value the runtime is unsure of rather than guess it (§8).

    ``pq_signer`` makes the receipt a **hybrid** receipt
    (``spec/arp/0.1/pq-signatures.md``): an ML-DSA signer (or several) from the
    ``pq`` extra signs the receipt as well, and the signatures are stored in
    ``extensions["stellarminds.ai.hybrid_signatures"]``. The Ed25519 signature is
    then computed exactly as for any receipt, over a body that includes that
    container, so every ``arp/0.1`` verifier still accepts the receipt.
    ``include_pq_pub=False`` leaves the ML-DSA public key out of the container (it
    is 1,952 bytes for ML-DSA-65); a verifier then needs a key resolver.

    Without ``pq_signer`` the receipt is byte-for-byte what it always was.
    ``issuer`` stays an Ed25519 identity either way.
    """
    rid = receipt_id or new_receipt_id()
    iso = issued_at or now_iso()
    # fullmatch: ``$`` alone also matches before a trailing newline.
    if not isinstance(rid, str) or not _UUID_V4_RE.fullmatch(rid):
        raise ValueError(f"receipt_id {rid!r} is not a canonical UUIDv4")
    if not isinstance(iso, str) or not _RFC3339_UTC_RE.fullmatch(iso):
        raise ValueError(f"issued_at {iso!r} must be RFC 3339 UTC second precision")
    if extensions is not None and not isinstance(extensions, dict):
        raise ValueError("extensions must be an object")
    if jurisdiction is not None and not isinstance(jurisdiction, dict):
        raise ValueError("jurisdiction must be an object")
    if accessibility is not None and not isinstance(accessibility, dict):
        raise ValueError("accessibility must be an object")
    if composition:
        raise ValueError(
            "composition is not a receipt member, and a strict verifier rejects a "
            "receipt that carries one; put it in extensions under a namespaced key"
        )
    if pq_signer is not None and extensions and PQ_EXTENSION_KEY in extensions:
        raise ValueError(f"extensions already has {PQ_EXTENSION_KEY!r}; pass pq_signer or it")
    if not isinstance(version, str) or version not in SUPPORTED_VERSIONS:
        raise ValueError(f"version {version!r} is not one of {SUPPORTED_VERSIONS}")
    if version == ARP_VERSION_0_2:
        unmet = _unmet_v02_rule({"principal_did": principal_did, "issuer_did": issuer.did}, action)
        if unmet is not None:
            raise ValueError(f"not a valid arp/0.2 receipt: {unmet}")

    receipt: dict[str, Any] = {
        "version": version,
        "receipt_id": rid,
        "issuer_did": issuer.did,
        "principal_did": principal_did,
        "issued_at": iso,
        "action": action,
    }
    if authority_chain:
        receipt["authority_chain"] = authority_chain
    if evidence:
        receipt["evidence"] = evidence
    if previous_receipt_hash:
        receipt["previous_receipt_hash"] = previous_receipt_hash
    if jurisdiction:
        receipt["jurisdiction"] = deepcopy(jurisdiction)
    if accessibility:
        receipt["accessibility"] = deepcopy(accessibility)
    if extensions:
        receipt["extensions"] = dict(extensions)

    try:
        bounded_json.check(receipt, allow_floats=True)
    except ValueError as e:
        raise ValueError(f"not a valid receipt: {e} (spec §6.1)") from None

    if pq_signer is not None:
        # Nested signing (pq-signatures.md §4): the ML-DSA signature goes first, over
        # the body without `signature` and without any entry's `sig`; the Ed25519
        # signature below then covers the finished container.
        receipt.setdefault("extensions", {})
        receipt["extensions"][PQ_EXTENSION_KEY] = _pq.sign_container(
            pq_signer, _canonical_for(receipt), include_pub=include_pq_pub
        )

    sig = issuer.sign(canonical_bytes(receipt, include_signature=False))
    receipt["signature"] = base64.b64encode(sig).decode("ascii")
    # Never issue what no verifier accepts. Tolerant, so that a category this
    # version does not know can still be written, as before.
    malformed = _check_structure(receipt, strict=False)
    if malformed is not None:
        raise ValueError(f"not a valid receipt: {malformed.detail}")
    return receipt


@dataclass(frozen=True)
class PQDependency:
    """The signature report of a receipt a verdict depended on: the grant behind
    an action (§4.5), the revocation that withdrew that grant (§4.5 step 8), or
    the original of a reversal (§4.2).

    A verdict's own ``pq_status`` is about the receipt that was verified. What
    authorized or anchored it is another receipt, by another signature, and is
    reported here so that "the action's post-quantum signature verified" is never
    read as "so did the grant's".
    """

    #: ``"grant"``, ``"revocation"`` or ``"original"``.
    role: str
    #: The ``receipt_id`` the dependency was looked up under.
    receipt_id: str
    #: Its ``issuer_did`` (empty when it is not a string).
    issuer_did: str
    #: Its Ed25519 signature: ``True`` verified, ``False`` did not.
    classical_ok: bool | None
    pq_present: bool
    #: ``"verified"`` / ``"failed"`` / ``"not-checked"``, as for the receipt itself.
    pq_status: str
    pq_reason: str
    pq_key_source: str | None


@dataclass
class VerifyResult:
    """The verdict on a receipt.

    ``ok`` / ``stage`` / ``detail`` are the verdict, as always. The remaining
    fields report the two signatures separately and never change ``ok`` on their
    own: ``ok=True`` with ``pq_status="not-checked"`` means the receipt rests on
    its Ed25519 signature only. They are excluded from ``==``, so a result still
    compares equal to ``VerifyResult(ok, stage, detail)``.

    ``pq_status`` and the fields next to it describe the receipt that was
    verified, not the receipts its verdict depended on. Those are in
    ``pq_dependencies``.
    """

    ok: bool
    # structure | signature | pq_signature | freshness | reversal | authority_chain
    # | policy | hash_chain | accepted
    stage: str
    detail: str
    #: The Ed25519 signature: ``True`` verified, ``False`` did not, ``None`` not
    #: evaluated (verification stopped earlier, or this result is not about one).
    classical_ok: bool | None = dc_field(default=None, compare=False)
    #: The receipt carries the post-quantum container (``pq-signatures.md``).
    pq_present: bool = dc_field(default=False, compare=False)
    #: ``"verified"`` / ``"failed"`` / ``"not-checked"``. Not-checked is not verified.
    pq_status: str = dc_field(default=_pq.PQ_NOT_CHECKED, compare=False)
    #: Why ``pq_status`` is what it is (``pq-signatures.md`` §5.4). Verified:
    #: ``verified``. Not checked: ``policy-classical``, ``no-container``,
    #: ``key-unavailable``, ``key-untrusted`` (the signature verifies, but only
    #: under the receipt's own ``pub``, and the policy needs a key the verifier
    #: trusts), ``backend-unavailable``. Failed: ``malformed-container``,
    #: ``unknown-alg``, ``kid-mismatch``, ``key-conflict`` (``pub`` is not the key
    #: the resolver returned), ``bad-signature``, ``binding-mismatch``,
    #: ``invalid-subject`` (a binding store was given and ``issuer_did`` is not a
    #: canonical Ed25519 ``did:key``), ``resolver-error``, ``canonicalizer-error``.
    #: ``not-evaluated`` when the check did not run.
    pq_reason: str = dc_field(default=_pq.PQ_NOT_EVALUATED, compare=False)
    #: One sentence about the post-quantum outcome, for a human.
    pq_detail: str = dc_field(default="", compare=False)
    #: Where the ML-DSA key behind ``pq_status`` came from: ``"resolver"`` (the
    #: verifier's key resolver, asked about this receipt's issuer), ``"pinned"``
    #: (the key pinned for the issuer) or ``"inline"`` (only the receipt's own
    #: ``pub`` vouches for it). ``None`` when no key was looked at. ``"inline"``
    #: means nobody but the receipt vouched for the key. It names the key that
    #: decided ``pq_status``, so it can be set next to ``failed`` and, when a key
    #: was found but ML-DSA is unavailable, next to ``not-checked``.
    pq_key_source: str | None = dc_field(default=None, compare=False)
    #: The binding store held a pin for the issuer, so a verified signature from
    #: the pinned key was required, under ``auto`` as well as ``pq-required``.
    pq_pin_required: bool = dc_field(default=False, compare=False)
    #: One report per receipt this verdict depended on and authenticated: the
    #: grant of an authority chain, the original of a reversal. Under ``auto`` a
    #: dependency without a post-quantum signature does not reject the receipt;
    #: this is where a caller sees that it had none.
    pq_dependencies: tuple[PQDependency, ...] = dc_field(default=(), compare=False)

    @property
    def pq_verified(self) -> bool | None:
        """``True`` verified under a key the verifier vouches for
        (``pq_key_source`` ``resolver`` or ``pinned``), ``False`` failed, ``None``
        otherwise: not checked, or verified only under the receipt's own ``pub``
        (``pq_key_source == "inline"``), which anyone who can forge the Ed25519
        signature can produce. ``pq_status`` still says ``verified`` for the
        latter; this property is the one to read for "did a trusted key sign"."""
        if self.pq_status == _pq.PQ_VERIFIED and self.pq_key_source == _pq.PQ_KEY_INLINE:
            return None
        if self.pq_status == _pq.PQ_VERIFIED:
            return True
        if self.pq_status == _pq.PQ_FAILED:
            return False
        return None

    @property
    def policy_reason(self) -> str | None:
        """The code from :data:`POLICY_REASONS` when ``stage`` is ``"policy"``,
        else ``None``."""
        return self.detail.partition(":")[0] if self.stage == "policy" else None

    @classmethod
    def accepted(cls) -> VerifyResult:
        return cls(True, "accepted", "receipt verifies")


def _policy(reason: str, detail: str) -> VerifyResult:
    return VerifyResult(False, "policy", f"{reason}: {detail}")


def _carry_signatures(result: VerifyResult, signatures: VerifyResult) -> VerifyResult:
    """``result`` with the signature report (Ed25519 + post-quantum) of ``signatures``."""
    return replace(
        result,
        classical_ok=signatures.classical_ok,
        pq_present=signatures.pq_present,
        pq_status=signatures.pq_status,
        pq_reason=signatures.pq_reason,
        pq_detail=signatures.pq_detail,
        pq_key_source=signatures.pq_key_source,
        pq_pin_required=signatures.pq_pin_required,
    )


def _dependency(
    role: str, receipt_id: str, receipt: dict[str, Any], sig: VerifyResult
) -> PQDependency:
    issuer = receipt.get("issuer_did")
    return PQDependency(
        role=role,
        receipt_id=receipt_id,
        issuer_did=issuer if isinstance(issuer, str) else "",
        classical_ok=sig.classical_ok,
        pq_present=sig.pq_present,
        pq_status=sig.pq_status,
        pq_reason=sig.pq_reason,
        pq_key_source=sig.pq_key_source,
    )


_REQUIRED_TOP = (
    "version",
    "receipt_id",
    "issuer_did",
    "principal_did",
    "issued_at",
    "action",
    "signature",
)
# §3.2 — every optional top-level member a v0.1 receipt may carry. Anything else at
# the top level is an unknown member: §3 says a strict verifier MUST reject it (the
# `extensions` object is the sanctioned carrier for additions), a tolerant one MAY
# keep it. Mirrors `additionalProperties: false` in schema/arp/0.1/receipt.schema.json.
_OPTIONAL_TOP = (
    "authority_chain",
    "evidence",
    "previous_receipt_hash",
    "jurisdiction",
    "accessibility",
    "extensions",
)
KNOWN_TOP_LEVEL_MEMBERS = frozenset(_REQUIRED_TOP + _OPTIONAL_TOP)

VERIFIER_MODES = ("strict", "tolerant")


def _check_structure(r: dict[str, Any], *, strict: bool) -> VerifyResult | None:
    if not isinstance(r, dict):
        return VerifyResult(False, "structure", "receipt is not an object")
    try:
        # §6.1: only numbers JCS writes exactly, within the size limits.
        bounded_json.check(r, allow_floats=True)
    except ValueError as e:
        return VerifyResult(False, "structure", f"receipt is not portable JSON: {e}")
    for field in _REQUIRED_TOP:
        if field not in r:
            return VerifyResult(False, "structure", f"missing required field {field!r}")
    if strict:
        unknown = sorted((k for k in r if k not in KNOWN_TOP_LEVEL_MEMBERS), key=str)
        if unknown:
            return VerifyResult(False, "structure", f"unknown top-level member(s) {unknown}")
    if not isinstance(r["version"], str) or r["version"] not in SUPPORTED_VERSIONS:
        return VerifyResult(False, "structure", f"unsupported version {str(r['version'])[:40]!r}")
    action = r["action"]
    if not isinstance(action, dict):
        return VerifyResult(False, "structure", "action is not an object")
    for field in ("category", "human_summary", "outcome"):
        if field not in action:
            return VerifyResult(False, "structure", f"action missing {field!r}")
        if not isinstance(action[field], str):
            # A sender controls every member: a wrong type is a verdict, not an error.
            return VerifyResult(False, "structure", f"action {field!r} is not a string")
    if len(action["human_summary"]) > 280:
        return VerifyResult(False, "structure", "human_summary exceeds 280 code points")
    if action["outcome"] not in OUTCOMES:
        return VerifyResult(False, "structure", f"bad outcome {action['outcome']!r}")
    if strict and action["category"] not in KNOWN_CATEGORIES:
        return VerifyResult(False, "structure", f"unknown category {action['category']!r}")
    bad_identifier = _check_identifiers(r, action)
    if bad_identifier is not None:
        return bad_identifier
    # Everything else the schemas say about a receipt's members, in both modes.
    misshapen = shape_problem(r)
    if misshapen is not None:
        return VerifyResult(False, "structure", misshapen)
    return None


# The members that name something: this receipt, an agent, another receipt, the
# previous link, the moment. Each is (holder, member, pattern, what it must be).
# Required top-level members are always present by the time this is read; the
# rest are checked when present.
_IDENTIFIERS: tuple[tuple[str, str, re.Pattern[str], str], ...] = (
    ("receipt", "receipt_id", _UUID_V4_RE, "a canonical UUIDv4"),
    ("receipt", "issuer_did", _DID_KEY_RE, "a did:key"),
    ("receipt", "principal_did", _DID_KEY_RE, "a did:key"),
    ("receipt", "issued_at", _RFC3339_UTC_RE, "RFC 3339, UTC, second precision"),
    ("receipt", "previous_receipt_hash", _SHA256_RE, "sha256:<64 lowercase hex>"),
    ("action", "counterparty_did", _DID_KEY_RE, "a did:key"),
    ("action", "reversal_of_receipt_id", _UUID_V4_RE, "a canonical UUIDv4"),
    ("action", "granted_by_receipt_id", _UUID_V4_RE, "a canonical UUIDv4"),
)


def _check_identifiers(r: dict[str, Any], action: dict[str, Any]) -> VerifyResult | None:
    """§3.1, §3.3: every identifier matches its pattern as a whole.

    ``fullmatch``, never ``match`` with a ``$``: in Python ``$`` also matches
    before a final line feed, so ``"<uuid>\n"`` would pass as a ``receipt_id``
    and be a second receipt under what reads as the same id. The same holds for a
    DID, a chain link and a timestamp. Checked in strict and tolerant mode alike:
    tolerance is about unknown categories and members, not about what an id is.
    """
    for holder, member, pattern, expected in _IDENTIFIERS:
        owner = r if holder == "receipt" else action
        if member not in owner:
            continue
        value = owner[member]
        if not isinstance(value, str) or not pattern.fullmatch(value):
            where = member if holder == "receipt" else f"action.{member}"
            shown = value if not isinstance(value, str) else value[:80]
            return VerifyResult(False, "structure", f"{where} {shown!r} is not {expected}")
    if _parse_rfc3339(r["issued_at"]) is None:
        # The right shape, but no such instant: month 13, hour 99.
        return VerifyResult(False, "structure", f"issued_at {r['issued_at']!r} names no instant")
    return None


# Why a receipt cannot be turned into canonical bytes: it is not JSON (a NaN, a
# non-string key, a lone surrogate, an integer too large to serialize) or it is
# nested beyond what can be processed. Always a verdict, never an error.
_CANONICALIZATION_ERRORS = (ValueError, TypeError, RecursionError, OverflowError)

# base64 of a 64-byte Ed25519 signature. Longer text is refused without decoding.
_ED25519_SIGNATURE_CHARS = 88


def b64decode_canonical(text: object) -> bytes:
    """Decode standard padded base64, accepting only the one canonical spelling.

    Base64 text whose length is not a multiple of three bytes ends in a character
    with unused low bits. A lenient decoder ignores them, so a 64-byte signature
    has 16 spellings that decode to the same bytes. The signature is part of the
    bytes a chain link hashes (§6.4), so accepting them would let anyone holding a
    receipt produce copies that verify and hash differently. Re-encoding the
    decoded bytes must give back the text exactly.
    """
    if not isinstance(text, str):
        raise TypeError(f"expected a string, got {type(text).__name__}")
    raw = base64.b64decode(text, validate=True)
    if base64.b64encode(raw).decode("ascii") != text:
        raise ValueError("not the canonical base64 encoding of its bytes")
    return raw


# The name sm-arp 0.8.0 shipped. Kept for one release; use b64decode_canonical.
_b64decode_canonical = b64decode_canonical


def _verify_ed25519(r: dict[str, Any]) -> VerifyResult:
    """§6.3 steps 2-5: resolve ``issuer_did`` and check the Ed25519 signature.

    ``issuer_did`` and ``signature`` come from the sender. Both are bounded
    before they are decoded: ``issuer_did`` by :func:`pubkey_from_did` (an
    over-long value is refused in constant time, and only the canonical spelling
    of the key is accepted), ``signature`` here.
    """
    try:
        pubkey = pubkey_from_did(r["issuer_did"])
    except Exception as e:
        return VerifyResult(False, "signature", f"unresolvable issuer_did: {e}")
    try:
        signature = r["signature"]
        if isinstance(signature, str) and len(signature) > _ED25519_SIGNATURE_CHARS:
            raise ValueError(
                f"{len(signature)} characters; an Ed25519 signature has {_ED25519_SIGNATURE_CHARS}"
            )
        sig = b64decode_canonical(signature)
    except Exception as e:
        return VerifyResult(False, "signature", f"signature not base64: {e}")
    problem = ed25519_signature_problem(sig)
    if problem is not None:
        return VerifyResult(False, "signature", problem)
    try:
        # §6.1: a number JCS cannot write exactly has no canonical bytes of its own;
        # two receipts differing in it would share this signature.
        bounded_json.check(r, allow_floats=True)
        canonical = canonical_bytes(r, include_signature=False)
    except _CANONICALIZATION_ERRORS as e:
        return VerifyResult(False, "signature", f"receipt cannot be canonicalized: {e}")
    try:
        verify_ed25519(pubkey, sig, canonical)
    except InvalidSignature:
        return VerifyResult(False, "signature", "Ed25519 signature does not verify")
    return VerifyResult.accepted()


def _check_pq_args(
    pq_policy: str,
    pq_key_resolver: PQKeyResolver | None,
    pq_binding_store: BindingStore | None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> None:
    """Reject post-quantum arguments that are programming errors. They raise
    instead of returning a verdict, like an unknown ``mode``: an unknown policy
    must not silently select a weaker one, and a switch that widens what is
    trusted or writes a pin must be an actual ``bool``, not something truthy."""
    _pq.check_policy(pq_policy)
    for name, value in (("pq_trust_inline_pub", pq_trust_inline_pub), ("pq_pin_new", pq_pin_new)):
        if not isinstance(value, bool):
            raise TypeError(f"{name} must be a bool, got {type(value).__name__}")
    if pq_pin_new and pq_binding_store is None:
        # It would otherwise look like enrolment that never happens.
        raise ValueError("pq_pin_new needs pq_binding_store: there is nowhere to pin a key")
    if pq_policy == "classical":
        # Same reason: `classical` ignores the container, so neither switch could
        # do anything, and a call that asks for them would look like it had.
        for name, value in (
            ("pq_trust_inline_pub", pq_trust_inline_pub),
            ("pq_pin_new", pq_pin_new),
        ):
            if value:
                raise ValueError(f"{name} has no effect under pq_policy='classical'")
    if pq_key_resolver is not None and not callable(pq_key_resolver):
        raise TypeError(
            "pq_key_resolver must be callable: (issuer_did, alg, kid) -> public key bytes or None"
        )
    # Trust on first use with a resolver needs one that can say "this issuer is
    # enrolled" (pq-signatures.md §5.1); a bare one that answers None cannot.
    _pq.require_issuer_aware(pq_key_resolver, pq_trust_inline_pub)
    if pq_binding_store is not None and not (
        callable(getattr(pq_binding_store, "get", None))
        and callable(getattr(pq_binding_store, "pin", None))
    ):
        raise TypeError(
            "pq_binding_store must provide get(subject) and pin(subject, alg, kid, *, pub=None)"
        )


@dataclass
class _PQ:
    """The post-quantum arguments of one verification, validated once and handed
    unchanged to every check it makes: the receipt, and each receipt its verdict
    depends on. No nested check builds its own."""

    policy: str
    resolver: PQKeyResolver | None
    #: What the checks read pins from: the caller's store, or, with
    #: ``pq_pin_new``, the stage in front of it.
    store: BindingStore | None
    trust_inline_pub: bool
    #: Set with ``pq_pin_new``. Pins requested along the way wait here.
    stage: _pq.PinStage | None
    dependencies: list[PQDependency] = dc_field(default_factory=list)

    @classmethod
    def of(
        cls,
        pq_policy: str,
        pq_key_resolver: PQKeyResolver | None,
        pq_binding_store: BindingStore | None,
        pq_trust_inline_pub: bool,
        pq_pin_new: bool,
    ) -> _PQ:
        _check_pq_args(
            pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new
        )
        stage = (
            _pq.PinStage(pq_binding_store) if pq_pin_new and pq_binding_store is not None else None
        )
        store = cast("BindingStore | None", stage) if stage is not None else pq_binding_store
        return cls(pq_policy, pq_key_resolver, store, pq_trust_inline_pub, stage)

    def finish(self, result: VerifyResult) -> VerifyResult:
        """The result to return to the caller. Called exactly once, with the
        outcome of the whole verification.

        This is the only place a pin is written, and only for an accepted result:
        every stage has passed by now, so a receipt rejected anywhere (freshness,
        reversal, authority chain, hash chain, a dependency) leaves no pin.
        """
        if self.dependencies:
            result = replace(result, pq_dependencies=tuple(self.dependencies))
        if not result.ok or self.stage is None:
            return result
        conflict = self.stage.commit()
        if conflict is None:
            return result
        return replace(
            result,
            ok=False,
            stage="pq_signature",
            detail=conflict,
            pq_status=_pq.PQ_FAILED,
            pq_reason="binding-mismatch",
            pq_detail=conflict,
            pq_key_source=None,
        )


def _signatures(r: dict[str, Any], pq: _PQ) -> VerifyResult:
    """Both signatures of ``r``: Ed25519, then the container under ``pq``."""
    present, container = _pq.find_container(r)
    classical = _verify_ed25519(r)
    if not classical.ok:
        # The post-quantum check is not run on a receipt whose Ed25519 signature
        # failed: it is rejected either way, and nothing may be pinned from it.
        return replace(classical, classical_ok=False, pq_present=present)
    checked = _pq._check(
        present,
        container,
        _canonical_for(r),
        policy=pq.policy,
        resolver=pq.resolver,
        binding_store=pq.store,
        # The Ed25519 signature just verified under the key this did:key names. It
        # is the issuer the resolver is asked about and the subject of a pin.
        subject=r["issuer_did"],
        trust_inline_pub=pq.trust_inline_pub,
        pin_new=pq.stage is not None,
    )
    result = (
        VerifyResult.accepted()
        if checked.accepted
        else VerifyResult(False, "pq_signature", checked.detail)
    )
    return replace(
        result,
        classical_ok=True,
        pq_present=checked.present,
        pq_status=checked.status,
        pq_reason=checked.reason,
        pq_detail=checked.detail,
        pq_key_source=checked.key_source,
        pq_pin_required=checked.pin_required,
    )


def verify_signature(
    r: dict[str, Any],
    *,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> VerifyResult:
    """Check a receipt's signatures: Ed25519 (§6.3), then the optional
    post-quantum container (``pq-signatures.md``) under ``pq_policy``.

    The Ed25519 signature over the canonical bytes must verify under every
    policy; a failure is reported at stage ``signature``. What the container
    adds is decided by ``pq_policy``:

    * ``"classical"``: the container is ignored, and so are the resolver and the
      binding store.
    * ``"auto"`` (default): a container that can be checked (the ``pq`` extra is
      installed and a key is available) must verify. A wrong signature, a ``kid``
      that does not match the key, a malformed container or an unknown ``alg``
      rejects the receipt at stage ``pq_signature``. A container that cannot be
      checked leaves the receipt accepted on its Ed25519 signature, with
      ``pq_status == "not-checked"``. A key that comes from the receipt's own
      ``pub`` counts here and is reported as ``pq_key_source == "inline"``.
    * ``"pq-required"``: a container must be present, no entry may fail, and at
      least one entry must verify **under a key the verifier trusts**: one that
      ``pq_key_resolver`` returned, or the one pinned for ``issuer_did`` in
      ``pq_binding_store``. A signature that verifies only under the receipt's
      own ``pub`` does not count (``not-checked`` / ``key-untrusted``): whoever
      can forge the Ed25519 signature can put any key in ``pub``. A missing
      container, a missing key and a missing ``pq`` extra all reject at stage
      ``pq_signature``. With neither a resolver nor a pin, every receipt is
      rejected.

    **Keys.** ``pq_key_resolver(issuer_did, alg, kid)`` is asked for every entry,
    with or without ``pub``. ``issuer_did`` is this receipt's: the resolver
    answers "which key do I trust *for this issuer*", and a key it holds for
    another issuer is not such a key (see :data:`sm_arp.PQKeyResolver`). A key it
    returns is the one that is used: it must match ``kid`` (else
    ``kid-mismatch``), and an entry whose ``pub`` is a different key fails
    (``key-conflict``). Otherwise the key is the entry's ``pub``, or the key
    recorded in the issuer's pin. A resolver that raises or returns something
    other than key bytes or ``None`` rejects the receipt (``resolver-error``).

    **Binding store.** ``pq_binding_store`` is read, never written, unless
    ``pq_pin_new`` is set. It is looked up under the receipt's ``issuer_did``,
    which must then be the canonical Ed25519 ``did:key`` (else
    ``invalid-subject``). If the issuer has a pin, the pin is a commitment under
    ``"auto"`` as well as ``"pq-required"``: a signature from the pinned key must
    verify. A receipt with no container, or one that cannot be checked, is
    rejected (``pq_pin_required`` is true), and a verified signature from any
    other key is rejected with ``binding-mismatch``. A store without a pin for
    the issuer changes nothing. It is not consulted under ``"classical"``.

    ``pq_trust_inline_pub=True`` lets a key from ``pub`` alone satisfy
    ``"pq-required"``. That is trust on first use: it shows that *some* ML-DSA key
    signed the receipt, not that the key is the issuer's, and adds nothing against
    a forged Ed25519 signature. It applies only to an issuer the verifier has no
    record of: for an issuer that is pinned, or for which the resolver raised
    :class:`sm_arp.PQKeyNotEnrolledError`, a receipt key that differs from the
    enrolled one is never trusted (``key-untrusted`` / ``binding-mismatch``),
    never satisfies ``"pq-required"`` and is never pinned. Together with a
    ``pq_key_resolver`` it needs an issuer-aware resolver (one built by
    :func:`sm_arp.pq_issuer_key_resolver`, or marked with
    ``__sm_pq_issuer_aware__ = True``); otherwise ``ValueError`` is raised.
    ``pq_pin_new=True``
    pins the issuer's key when it has no pin yet, the receipt is accepted and
    every entry verified (the strongest suite present), and only a key the
    resolver returned for this issuer, under every policy: a key from ``pub``
    alone is pinned only when ``pq_trust_inline_pub`` is also set. It needs
    ``pq_binding_store``. The pin is written last, after everything the function
    checks has accepted the receipt; here that is the two signatures, and in
    :func:`verify_receipt` every stage that runs.

    The result reports both signatures separately (``classical_ok``,
    ``pq_present``, ``pq_status``, ``pq_reason``, ``pq_key_source``,
    ``pq_pin_required``). Never raises for a bad receipt; an unknown
    ``pq_policy``, a non-``bool`` switch, ``pq_pin_new`` without a store,
    either switch together with ``"classical"`` (where it could do nothing), and
    ``pq_trust_inline_pub`` with a resolver that is not issuer-aware raise. An
    exception raised by the binding store itself propagates.
    """
    pq = _PQ.of(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new)
    return pq.finish(_signatures(r, pq))


def _parse_rfc3339(value: object) -> datetime | None:
    """An aware ``datetime`` for an RFC 3339 timestamp string, or ``None`` when
    ``value`` is not a string, is not RFC 3339 ``date-time`` syntax (see
    ``_RFC3339_RE``), or names no valid instant. The offset is mandatory in that
    syntax, so the result is never naive. An instant that leaves years 0001-9999
    once its offset is applied is refused as well (``timestamps.in_utc_range``).
    So is hour 24, which RFC 3339 does not have: ``datetime.fromisoformat`` reads
    ``T24:00:00`` as the next midnight from Python 3.14 and refuses it before, and
    a verdict must not depend on the interpreter."""
    if not isinstance(value, str) or not _RFC3339_RE.fullmatch(value) or value[11:13] == "24":
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.utcoffset() is None or not in_utc_range(parsed):
        return None
    return parsed


def _check_window_args(now: datetime, max_skew_seconds: int) -> None:
    """Reject a reference instant or window that would make the freshness check
    meaningless. These are programming errors, so they raise instead of returning a
    verdict: a naive ``now`` cannot be compared with an aware ``issued_at``, and a
    negative or non-integer window (``True``, ``nan``) would silently accept or
    reject everything."""
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise ValueError("now must be a timezone-aware datetime")
    if (
        isinstance(max_skew_seconds, bool)
        or not isinstance(max_skew_seconds, int)
        or max_skew_seconds < 0
    ):
        raise ValueError(f"max_skew_seconds must be a non-negative int, got {max_skew_seconds!r}")


def verify_freshness(
    r: dict[str, Any],
    *,
    now: datetime,
    max_skew_seconds: int = DEFAULT_MAX_SKEW_SECONDS,
) -> VerifyResult:
    """§3.3 / §6.3 step 6: is ``issued_at`` within ``max_skew_seconds`` of ``now``?

    ``now`` is the verifier's reference instant. When a receipt is accepted as a
    live event (a log ingesting it, a counterparty acting on it) that is the
    verifier's current time. When a receipt is checked after the fact (audit,
    dispute, archival re-verification) the current time is the wrong reference,
    because every receipt eventually falls outside a window around it. Such a
    verifier either skips this check or passes an instant it has independent
    evidence for, such as when its log first recorded the receipt. The window is
    inclusive, and it rejects both stale and forward-dated receipts.
    """
    _check_window_args(now, max_skew_seconds)
    issued = _parse_rfc3339(r.get("issued_at") if isinstance(r, dict) else None)
    if issued is None:
        return VerifyResult(
            False, "freshness", "issued_at is not an RFC 3339 timestamp with a UTC offset"
        )
    # total_seconds() keeps the comparison in floats, so a huge window cannot overflow
    # a timedelta.
    skew = (issued - now).total_seconds()
    if skew > max_skew_seconds:
        return VerifyResult(
            False,
            "freshness",
            f"issued_at is {skew:.0f}s after the reference instant "
            f"(forward-dated; window ±{max_skew_seconds}s)",
        )
    if -skew > max_skew_seconds:
        return VerifyResult(
            False,
            "freshness",
            f"issued_at is {-skew:.0f}s before the reference instant "
            f"(stale; window ±{max_skew_seconds}s)",
        )
    return VerifyResult.accepted()


def verify_reversal(
    r: dict[str, Any],
    originals: Mapping[str, dict[str, Any]],
    *,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> VerifyResult:
    """§4.2: a reversal's issuer must be the issuer of the receipt it reverses.

    ``originals`` holds the receipts the verifier has, keyed by ``receipt_id``. The
    rule can only be checked against an original the verifier holds:

    * a receipt without ``action.reversal_of_receipt_id`` passes (not a reversal);
    * a reversal whose original is not in ``originals`` passes. The rule cannot
      be evaluated, and a caller that needs the original to be present checks
      ``reversal_of_receipt_id in originals`` itself;
    * a held original is authenticated before it is compared. Its index key must
      equal its own ``receipt_id`` and its Ed25519 signature must verify under its
      own ``issuer_did``. Then its ``issuer_did`` must equal ``r``'s. The original
      is authenticated under the same ``pq_policy`` (and resolver, binding store,
      ``pq_trust_inline_pub`` and ``pq_pin_new``) as the reversal: under
      ``"pq-required"`` an original without a post-quantum signature verified
      under a key trusted **for its issuer** authenticates nothing. Its signature
      report is in the result's ``pq_dependencies``.

    A reversal that names its own ``receipt_id`` fails, since a receipt cannot
    reverse itself.

    ``originals`` is the caller's index and is trusted as far as *which* receipt
    sits under an id. If receipts by several issuers can share a ``receipt_id``
    in your store, key the index so that cannot matter (by ``issuer_did`` and
    ``receipt_id``), or check the original's issuer against the one you expect.
    This function does not verify ``r`` itself; :func:`verify_receipt` does both.
    With ``pq_pin_new``, a key is pinned for the original's issuer only if the
    whole check accepts.
    """
    pq = _PQ.of(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new)
    return pq.finish(_reversal(r, originals, pq))


def _reversal(r: dict[str, Any], originals: Mapping[str, dict[str, Any]], pq: _PQ) -> VerifyResult:
    action = r.get("action") if isinstance(r, dict) else None
    if not isinstance(action, dict) or "reversal_of_receipt_id" not in action:
        return VerifyResult.accepted()
    target = action["reversal_of_receipt_id"]
    if not isinstance(target, str) or not target:
        return VerifyResult(False, "reversal", "reversal_of_receipt_id is not a non-empty string")
    if target == r.get("receipt_id"):
        return VerifyResult(False, "reversal", "receipt names itself as the receipt it reverses")
    if target not in originals:
        return VerifyResult.accepted()  # original not held: rule cannot be evaluated
    original = originals[target]
    if not isinstance(original, dict):
        return VerifyResult(False, "reversal", f"original {target} is not a receipt object")
    if original.get("receipt_id") != target:
        return VerifyResult(
            False, "reversal", f"originals index key {target} does not match its receipt_id"
        )
    authentic = _signatures(original, pq)
    pq.dependencies.append(_dependency("original", target, original, authentic))
    if not authentic.ok:
        return VerifyResult(False, "reversal", f"original {target} signature: {authentic.detail}")
    if original.get("issuer_did") != r.get("issuer_did"):
        return VerifyResult(
            False, "reversal", f"reversal issuer is not the issuer of original {target}"
        )
    return VerifyResult.accepted()


def _unmet_v02_rule(r: dict[str, Any], action: object) -> str | None:
    """The ``arp/0.2`` rule that ``action`` breaks in a receipt with ``r``'s
    ``principal_did`` and ``issuer_did``, or ``None``. These are the two rules
    that can be read off the receipt alone (``spec/arp/0.2/spec.md`` §3, §4).

    Whether the grant an action names is valid is a separate question, answered
    with the grant in hand by :func:`_authority_chain`.
    """
    if not isinstance(action, dict):
        return None  # the structure stage reports a missing or malformed action
    category = action.get("category")
    if not isinstance(category, str):
        return None
    if category in AUTHORITY_CATEGORIES and r.get("issuer_did") != r.get("principal_did"):
        return f"an {category} receipt must be issued by its principal"
    if category in HIGH_STAKES_CATEGORIES and not action.get("granted_by_receipt_id"):
        return f"a {category!r} action must name its grant in granted_by_receipt_id"
    return None


def dat_digest(dat: dict[str, Any]) -> str:
    """Canonical SHA-256 over the full *signed* DAT envelope — the value an
    ``authority_granted`` receipt commits to when it references a Delegated
    Authority Token (DAT SPEC §9.1).

    sm-arp (which commits to the digest) and sm-dat (which presents the DAT)
    compute it identically, so the cheap on-network receipt and the rich
    off-ledger grant cannot be separated or swapped.
    """
    return "sha256:" + hashlib.sha256(canonical_bytes(dat, include_signature=True)).hexdigest()


def dat_grant_payload(dat: dict[str, Any]) -> dict[str, Any]:
    """Build the ``machine_payload`` for an ``authority_granted`` receipt that
    references a DAT. Carries both the DAT reference (``dat_grant_id`` +
    ``dat_digest``) *and* the thin fields (``granted_scope`` /
    ``grant_expires_at`` / ``granted_to_did``), so a DAT-unaware verifier still
    works and a DAT-aware one can resolve and richly evaluate the grant.
    """
    return {
        "dat_grant_id": dat["grant_id"],
        "dat_digest": dat_digest(dat),
        "granted_to_did": dat["grantee_did"],
        "granted_scope": list(dat["scope"]["action_categories"]),
        "grant_expires_at": dat["not_after"],
    }


def verify_authority_chain(
    r: dict[str, Any],
    grants: dict[str, dict[str, Any]],
    *,
    revocations: Revocations | None = None,
    trusted_grant_issuers: Collection[str] | None = None,
    dats: dict[str, dict[str, Any]] | None = None,
    dat_verifier: Callable[[dict[str, Any], dict[str, Any]], VerifyResult] | None = None,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> VerifyResult:
    """Strict §4.5 check of ``action.granted_by_receipt_id`` against a grant index.

    **Who may grant.** The grant must be issued by its own principal: its
    ``issuer_did`` equals its ``principal_did`` (§4.5 step 3a). A grant's
    signature shows only that its issuer signed it, so without this rule an
    agent could write a grant to itself in someone else's name and act under
    it. ``trusted_grant_issuers`` is the exception the verifier controls: DIDs
    the verifier has itself established may issue grants on behalf of other
    principals (a delegate, an operator). A grant issued by one of them is
    accepted for any principal it names, so list only issuers trusted that far.
    Up to 0.6.0 this rule was not applied (CHANGELOG, 0.6.1).

    **Standing authority.** An ``arp/0.1`` action with no
    ``granted_by_receipt_id`` passes this check: authority chains are optional in
    ARP 0.1 (§4.6). A verifier that requires a grant for some category must
    refuse such an action itself.

    **arp/0.2** (``spec/arp/0.2/spec.md``). For a receipt whose ``version`` is
    ``arp/0.2`` three things differ. A grant or revocation receipt must itself be
    issued by its principal. An action in a high-stakes category
    (:data:`HIGH_STAKES_CATEGORIES`) must name a grant, so there is no standing
    authority for it. And ``trusted_grant_issuers`` is not consulted: only the
    principal grants.

    ``revocations`` is the ``authority_revoked`` receipts the verifier holds (a
    list, tuple or set of receipts, a mapping whose values are receipts, or one
    receipt; text and one-shot iterators raise ``TypeError``). With it, §4.5
    step 8 is applied: the action is rejected when the grant's principal revoked
    the grant before the action's ``issued_at``. A revocation counts when it
    names this grant in ``machine_payload.revokes_receipt_id``, its
    ``principal_did`` and ``issuer_did`` are both the grant's ``principal_did``,
    its ``issued_at`` is earlier than the action's (one that does not parse is
    treated as earlier), and its Ed25519 signature verifies. That is the
    classical signature under every ``pq_policy``: honouring a revocation only
    removes authority, so the weaker proof is the safe one to act on. The
    revocation's signature report is in ``pq_dependencies`` with role
    ``"revocation"``. Without ``revocations`` the step is not evaluated, and an
    accepted result says nothing about revocation.

    The thin path (default) checks the ``authority_granted`` receipt's
    ``granted_scope`` / ``grant_expires_at`` / ``granted_to_did``. When a grant
    references a DAT (DAT SPEC §9.1) and the caller opts in via ``dats`` and/or
    ``dat_verifier``, the bridge additionally:

    * verifies the receipt's committed ``dat_digest`` matches the presented DAT
      (integrity — the grant cannot be swapped),
    * checks ``granted_scope`` agrees with the DAT's ``scope.action_categories``
      (consistency — they cannot drift),
    * delegates the rich constraint evaluation (amount caps, budgets, attenuation)
      to ``dat_verifier(dat, receipt)`` — sm-arp never imports sm-dat; the
      verifier is injected.

    The grant itself is authenticated, not merely looked up: it must be a valid
    receipt of a version this library implements (the structure check of
    :func:`verify_receipt`, strict), an ``arp/0.2`` grant must be issued by its
    principal whatever ``trusted_grant_issuers`` says, its Ed25519
    signature must verify under its own ``issuer_did``, the index key must equal
    its ``receipt_id``, ``granted_to_did`` must be present and equal the action's
    ``issuer_did``, and ``grant_expires_at`` must be a well-formed RFC 3339
    timestamp that is later than the action's ``issued_at`` (an absent or
    unparseable expiry fails — a grant without an expiry is not "forever", it is
    malformed). A grant index entry is caller-supplied data; this function trusts
    none of it beyond what the grant's own signature proves. The grant is
    authenticated under ``pq_policy`` (and ``pq_key_resolver`` /
    ``pq_binding_store`` / ``pq_trust_inline_pub`` / ``pq_pin_new``): under
    ``"pq-required"`` a grant without a post-quantum signature verified under a
    trusted key authorizes nothing. The grant has its own issuer, and a key is
    trusted per issuer: the resolver is asked about the **grant's**
    ``issuer_did``, so the key the verifier holds for the agent that issued the
    action does not vouch for a grant in the principal's name. The grant's
    signature report is in the result's ``pq_dependencies``. With ``pq_pin_new``,
    a key is pinned for the grant's issuer only if the whole check accepts.

    Never raises for a malformed receipt, grant or DAT: each is a rejection at
    stage ``authority_chain``. An exception raised by ``dat_verifier`` propagates.

    The grant's own ``issued_at`` is not compared with the action's (§4.5 does
    not require it); :func:`verify_direct_grant` does compare them.

    Passing neither ``dats`` nor ``dat_verifier`` preserves the exact pre-bridge
    DAT behaviour.

    ``grants`` must be a mapping (``TypeError`` otherwise). An empty one is a
    verifier that holds no grants. ``None`` is not accepted: it would read as "I
    hold none" and is usually a lookup that failed.
    """
    if not isinstance(grants, Mapping):
        raise TypeError("grants is a mapping of receipt_id to grant receipt")
    held = _held_revocations(revocations)
    grantors = _held_grant_issuers(trusted_grant_issuers)
    pq = _PQ.of(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new)
    return pq.finish(
        _authority_chain(
            r,
            grants,
            pq,
            revocations=held,
            grant_issuers=grantors,
            dats=dats,
            dat_verifier=dat_verifier,
        )
    )


def _revocation_of(
    gid: str,
    grant: dict[str, Any],
    issued: datetime,
    revocations: tuple[Any, ...],
    pq: _PQ,
) -> VerifyResult | None:
    """§4.5 step 8: the rejection for an action taken at ``issued`` under grant
    ``gid`` if a held revocation withdrew that grant first, else ``None``.

    A revocation counts only when all of these hold:

    * its ``action.category`` is ``authority_revoked`` and its
      ``machine_payload.revokes_receipt_id`` is ``gid``;
    * its ``principal_did`` and its ``issuer_did`` are both the grant's
      ``principal_did``. Only the principal revokes (§4.6, and the action
      schema's "Issuer MUST match the original grant's principal_did"), so a
      revocation signed by anyone else, whatever principal it names, is ignored;
    * its ``issued_at`` is earlier than ``issued``, compared as instants. A
      revocation issued at the same instant or later does not reach back. One
      whose ``issued_at`` does not parse cannot be placed in time and is treated
      as earlier: the principal signed a withdrawal of this grant, and the
      verifier does not get to assume it came too late;
    * its Ed25519 signature verifies under its own ``issuer_did``.

    The last point is deliberately the *classical* signature, under every
    ``pq_policy``. Honouring a revocation only removes authority, so the weaker
    proof is the safe one to act on: under ``"pq-required"`` a revocation with
    no trusted post-quantum signature still revokes. Its full signature report
    is added to ``pq.dependencies`` with role ``"revocation"``. A revocation
    that does not count is not reported.

    ``revocations`` is what :func:`_held_revocations` made of the caller's
    argument. Its entries are sender data: an entry that is not a receipt
    object, or is malformed, revokes nothing and never raises.
    ``action.outcome`` is not consulted, as for the grant.
    """
    principal = grant.get("principal_did")
    for rev in revocations:
        if not isinstance(rev, dict):
            continue
        action = rev.get("action")
        if not isinstance(action, dict) or action.get("category") != "authority_revoked":
            continue
        payload = action.get("machine_payload")
        if not isinstance(payload, dict) or payload.get("revokes_receipt_id") != gid:
            continue
        if rev.get("principal_did") != principal or rev.get("issuer_did") != principal:
            continue
        revoked_at = _parse_rfc3339(rev.get("issued_at"))
        if revoked_at is not None and revoked_at >= issued:
            continue
        sig = _signatures(rev, pq)
        if sig.classical_ok is not True:
            continue
        rid = rev.get("receipt_id")
        rid = rid if isinstance(rid, str) else ""
        pq.dependencies.append(_dependency("revocation", rid, rev, sig))
        when = rev.get("issued_at") if revoked_at is not None else "an unparseable issued_at"
        return VerifyResult(
            False, "authority_chain", f"grant {gid} was revoked by {rid or 'a receipt'} ({when})"
        )
    return None


def _authority_chain(
    r: dict[str, Any],
    grants: dict[str, dict[str, Any]] | None,
    pq: _PQ,
    *,
    revocations: tuple[Any, ...] | None = None,
    grant_issuers: frozenset[str] = frozenset(),
    dats: dict[str, dict[str, Any]] | None = None,
    dat_verifier: Callable[[dict[str, Any], dict[str, Any]], VerifyResult] | None = None,
    grant_precedes_action: bool = False,
    dat_required: bool = False,
) -> VerifyResult:
    """§4.5 for either version. ``grants`` is ``None`` when the verifier holds no
    grant index: nothing to check for ``arp/0.1``, a rejection for an ``arp/0.2``
    action that needs a grant.

    ``grant_precedes_action`` and ``dat_required`` are local policy, off unless the
    caller asks, and refuse at stage ``policy``: the first a grant dated after the
    action, the second a grant that references a DAT nobody is going to evaluate."""
    action = r.get("action") if isinstance(r, dict) else None
    if not isinstance(action, dict):
        return VerifyResult(False, "authority_chain", "receipt has no action object")
    v02 = r.get("version") == ARP_VERSION_0_2
    if v02:
        if not isinstance(action.get("category"), str):
            return VerifyResult(False, "authority_chain", "action.category is not a string")
        unmet = _unmet_v02_rule(r, action)
        if unmet is not None:
            return VerifyResult(False, "authority_chain", f"arp/0.2: {unmet}")
        # arp/0.2 §3 has no delegate exception: only the principal grants.
        grant_issuers = frozenset()
    gid = action.get("granted_by_receipt_id")
    if not gid:
        return VerifyResult.accepted()  # standing authority; nothing to check
    if not isinstance(gid, str):
        return VerifyResult(False, "authority_chain", "granted_by_receipt_id is not a string")
    if grants is None:
        if v02 and action.get("category") in HIGH_STAKES_CATEGORIES:
            # The grant is required, and a verifier without it cannot say it is valid.
            return VerifyResult(
                False,
                "authority_chain",
                f"arp/0.2: a {action['category']!r} action needs its grant {gid}, "
                "and no grants were supplied",
            )
        return VerifyResult.accepted()  # an optional reference, not evaluated
    grant = grants.get(gid)
    if grant is None:
        return VerifyResult(False, "authority_chain", f"grant {gid} not found")
    if not isinstance(grant, dict) or not isinstance(grant.get("action"), dict):
        return VerifyResult(False, "authority_chain", f"grant {gid} is not a receipt object")
    if grant.get("receipt_id") != gid:
        return VerifyResult(
            False, "authority_chain", f"grant index key {gid} does not match grant receipt_id"
        )
    # The grant is a receipt, and is judged as one, by its own version. A signed
    # object of a version this library does not implement may carry rules or
    # limits that would be skipped here, so it authorizes nothing.
    malformed = _check_structure(grant, strict=True)
    if malformed is not None:
        return VerifyResult(
            False, "authority_chain", f"grant {gid} is not a valid receipt: {malformed.detail}"
        )
    if grant["version"] == ARP_VERSION_0_2:
        unmet = _unmet_v02_rule(grant, grant["action"])
        if unmet is not None:
            return VerifyResult(False, "authority_chain", f"grant {gid}: arp/0.2: {unmet}")
    grant_sig = _signatures(grant, pq)
    pq.dependencies.append(_dependency("grant", gid, grant, grant_sig))
    if not grant_sig.ok:
        return VerifyResult(False, "authority_chain", f"grant {gid} signature: {grant_sig.detail}")
    principal = r.get("principal_did")
    if not isinstance(principal, str) or grant.get("principal_did") != principal:
        return VerifyResult(False, "authority_chain", "principal mismatch with grant")
    # §4.5 step 3a. The signature above proves who signed the grant, not that
    # the signer may speak for the principal the grant names.
    grantor = grant.get("issuer_did")
    if grantor != principal and grantor not in grant_issuers:
        return VerifyResult(
            False, "authority_chain", f"grant {gid} was not issued by its principal"
        )
    if grant["action"].get("category") != "authority_granted":
        return VerifyResult(False, "authority_chain", f"{gid} is not an authority_granted receipt")
    if v02 and grant["action"].get("outcome") != "completed":
        # A receipt that says the granting failed, or is pending, grants nothing.
        return VerifyResult(False, "authority_chain", f"grant {gid} did not complete")
    mp = grant["action"].get("machine_payload")
    if not isinstance(mp, dict):
        return VerifyResult(False, "authority_chain", f"grant {gid} has no machine_payload")
    expires = _parse_rfc3339(mp.get("grant_expires_at"))
    if expires is None:
        return VerifyResult(
            False, "authority_chain", "grant_expires_at missing or not an RFC 3339 timestamp"
        )
    issued = _parse_rfc3339(r.get("issued_at"))
    if issued is None:
        return VerifyResult(False, "authority_chain", "issued_at is not an RFC 3339 timestamp")
    if expires <= issued:
        return VerifyResult(False, "authority_chain", f"grant expired ({mp['grant_expires_at']})")
    scope = mp.get("granted_scope")
    if not isinstance(scope, list) or not scope:
        return VerifyResult(False, "authority_chain", "granted_scope missing or empty")
    cat = action.get("category")
    if cat not in scope and "*" not in scope:
        return VerifyResult(
            False, "authority_chain", f"category {cat!r} outside grant scope {scope}"
        )
    grantee = mp.get("granted_to_did")
    if not isinstance(grantee, str) or not grantee:
        return VerifyResult(False, "authority_chain", "granted_to_did missing")
    if grantee != r.get("issuer_did"):
        return VerifyResult(False, "authority_chain", "issuer is not the grantee")

    # §4.5 step 8 — applied before the DAT bridge, so a revoked grant never
    # reaches ``dat_verifier``.
    if revocations is not None:
        revoked = _revocation_of(gid, grant, issued, revocations, pq)
        if revoked is not None:
            return revoked

    if grant_precedes_action:
        granted = _parse_rfc3339(grant.get("issued_at"))
        if granted is None or granted > issued:
            return _policy(
                "grant_after_action",
                f"grant {gid} is dated {grant.get('issued_at')}, "
                f"after the action ({r.get('issued_at')})",
            )

    # DAT bridge (opt-in) — resolve and richly evaluate a referenced DAT.
    dat_grant_id = mp.get("dat_grant_id")
    if dat_required and ("dat_grant_id" in mp or "dat_digest" in mp):
        if not isinstance(dat_grant_id, str) or not dat_grant_id:
            return VerifyResult(False, "authority_chain", "malformed DAT or DAT reference")
        if dats is None or dat_verifier is None:
            return _policy(
                "missing_context",
                f"grant {gid} references DAT {dat_grant_id[:80]!r}, whose limits need "
                "dats and dat_verifier to be evaluated",
            )
    if dat_grant_id and (dats is not None or dat_verifier is not None):
        try:
            dat = (dats or {}).get(dat_grant_id)
            if dat is None:
                return VerifyResult(
                    False, "authority_chain", f"DAT {dat_grant_id} referenced but not provided"
                )
            if mp.get("dat_digest") != dat_digest(dat):
                return VerifyResult(
                    False, "authority_chain", "dat_digest does not match the referenced DAT"
                )
            dat_cats = set(dat.get("scope", {}).get("action_categories", []))
            if scope and dat_cats and set(scope) != dat_cats:
                return VerifyResult(
                    False, "authority_chain", "granted_scope disagrees with DAT scope"
                )
        except (*_CANONICALIZATION_ERRORS, AttributeError, KeyError):
            # The grant and the DAT are sender data: an unhashable id or scope
            # entry, a DAT that is not an object or cannot be canonicalized.
            return VerifyResult(False, "authority_chain", "malformed DAT or DAT reference")
        if dat_verifier is not None:
            res = dat_verifier(dat, r)
            if not res.ok:
                return res

    return VerifyResult.accepted()


def verify_hash_chain(r: dict[str, Any], prior: dict[str, Any] | None) -> VerifyResult:
    """Check the per-issuer hash chain link (§6.4).

    This compares a hash. It does not authenticate ``prior``: any object whose
    canonical bytes hash to the declared link passes, under every ``pq_policy``.
    A caller that relies on the predecessor verifies it as a receipt in its own
    right. A ``prior`` that cannot be canonicalized is a ``hash_chain`` failure.
    """
    if not isinstance(r, dict):
        return VerifyResult(False, "hash_chain", "receipt is not an object")
    declared = r.get("previous_receipt_hash")
    if prior is None:
        if declared:
            return VerifyResult(
                False, "hash_chain", "genesis receipt declares a previous_receipt_hash"
            )
        return VerifyResult.accepted()
    if not declared:
        return VerifyResult(
            False, "hash_chain", "missing previous_receipt_hash on a non-genesis receipt"
        )
    try:
        link = chain_link(prior)
    except _CANONICALIZATION_ERRORS as e:
        return VerifyResult(False, "hash_chain", f"predecessor cannot be canonicalized: {e}")
    if declared != link:
        return VerifyResult(False, "hash_chain", "previous_receipt_hash does not match predecessor")
    return VerifyResult.accepted()


def verify_receipt(
    r: dict[str, Any],
    *,
    mode: str = "strict",
    grants: dict[str, dict[str, Any]] | None = None,
    revocations: Revocations | None = None,
    trusted_grant_issuers: Collection[str] | None = None,
    prior: dict[str, Any] | None = None,
    check_chain: bool = False,
    now: datetime | None = None,
    max_skew_seconds: int | None = None,
    originals: Mapping[str, dict[str, Any]] | None = None,
    accept_versions: Collection[str] | None = None,
    expected_categories: Collection[str] | None = None,
    require_grant_precedes_action: bool = False,
    require_revocation_evidence: bool = False,
    revocations_complete_as_of: datetime | None = None,
    max_revocation_age_seconds: int | None = None,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> VerifyResult:
    """Verify a receipt: structure → signature → post-quantum signature, then the
    opt-in stages.

    By default the structural envelope (§3) and the issuer's Ed25519 signature
    (§6.3) are checked, and then, for a receipt that carries post-quantum
    signatures (``pq-signatures.md``), those signatures under ``pq_policy``:

    * ``"auto"`` (default): a container that can be checked must verify; one that
      cannot (no ``pq`` extra installed, or no key) leaves the receipt accepted
      on its Ed25519 signature with ``pq_status == "not-checked"``. For an issuer
      that has a pin in ``pq_binding_store``, ``auto`` is as strict as
      ``pq-required``.
    * ``"pq-required"``: a post-quantum signature must verify under a key the
      verifier trusts, from ``pq_key_resolver`` or pinned in ``pq_binding_store``.
      The receipt's own ``pub`` is not such a key (``key-untrusted``). A missing
      container, key or ``pq`` extra rejects.
    * ``"classical"``: the container is ignored.

    ``pq_key_resolver(issuer_did, alg, kid)`` is the verifier's source of trusted
    ML-DSA public keys, **per issuer**: it is asked about the ``issuer_did`` of
    the receipt being checked, for every entry, and its answer wins over ``pub``.
    A key the verifier holds for one issuer does not vouch for another.
    ``pq_binding_store`` holds one pinned ML-DSA key per ``issuer_did``; it is
    only read unless ``pq_pin_new=True``. ``pq_trust_inline_pub=True`` lets a key
    from ``pub`` alone satisfy ``pq-required`` (trust on first use), only for an
    issuer that is neither pinned nor known to the resolver. A
    post-quantum failure is reported at stage ``pq_signature``. The same policy,
    resolver, store and switches authenticate the receipts this one depends on
    (the original of a reversal, the grant of an authority chain), each under
    its own ``issuer_did``. See :func:`verify_signature` for the full rules.

    The result always reports ``classical_ok``, ``pq_present``, ``pq_status``,
    ``pq_reason`` and ``pq_key_source`` next to the verdict. Those describe
    **this** receipt. The grant and the original are reported separately, in
    ``pq_dependencies``: under ``auto`` a hybrid action whose grant carries no
    post-quantum signature is accepted with ``pq_status == "verified"``, and the
    grant's entry there says ``not-checked``.

    **Pinning happens last.** With ``pq_pin_new=True`` a key is pinned (for this
    receipt's issuer, and for the issuer of a grant or original it depends on)
    only after every stage below has accepted the receipt. A receipt that is
    rejected at any stage, a stale replay included, leaves the store untouched.

    **What structure covers.** Everything the JSON Schemas in ``schema/arp/0.1/``
    say about a receipt: the required members, the action's category and outcome,
    the format of every identifier (§3.3: ``receipt_id``, the DIDs, ``issued_at``,
    which must also name a real instant, ``previous_receipt_hash`` and the
    action's two receipt references), and the shape of every other member of
    ``action``, ``authority_chain``, ``evidence``, ``jurisdiction``,
    ``accessibility`` and ``extensions``. A receipt the schemas reject is rejected
    here, in both modes. ``tolerant`` forgives two things only: a top-level member
    this version does not know, and a category it does not know.

    **arp/0.2.** A receipt whose ``version`` is ``arp/0.2`` is verified by the
    same rules, and the authority stage below always runs for it
    (``spec/arp/0.2/spec.md`` §3, §4). A grant or revocation must be issued by
    its principal. An action in a high-stakes category
    (:data:`HIGH_STAKES_CATEGORIES`) must name a grant, and is **rejected when
    ``grants`` is not given**: the grant is required, and a verifier that does
    not hold it cannot say it is valid. ``trusted_grant_issuers`` is not
    consulted for an ``arp/0.2`` receipt. To check only who signed a receipt,
    use :func:`verify_signature`.

    **The issuer chooses the version.** An agent with no grant can still issue
    an ``arp/0.1`` receipt for a purchase, and it verifies, as it always has. If
    you rely on the ``arp/0.2`` rules, say so: ``accept_versions=("arp/0.2",)``
    rejects every other version at stage ``structure``. The default accepts
    both.

    Each other stage needs context the receipt does not carry, so each runs only
    when the caller supplies that context, in this order:

    * **freshness** (§3.3, §6.3 step 6), when ``now`` is given: ``issued_at`` must
      be within ``max_skew_seconds`` (default 300) of ``now``. Pass the current
      time when accepting a receipt as a live event. Omit ``now`` when
      re-verifying an old receipt for audit, or pass an independently evidenced
      instant. See :func:`verify_freshness`.
    * **reversal** (§4.2), when ``originals`` is given: a reversal's issuer must
      equal the issuer of the original it reverses, if the verifier holds that
      original. See :func:`verify_reversal`.
    * **authority chain** (§4.5), when a ``grants`` index is given, and always
      for an ``arp/0.2`` receipt.
    * **hash chain** (§6.4), when ``check_chain=True``, with ``prior`` being the
      predecessor or ``None`` for a genesis receipt.

    The **authority chain** (§4.5) is checked when ``grants`` is given, as
    :func:`verify_authority_chain` does: the grant must be issued by its own
    principal, or by a DID in ``trusted_grant_issuers``. ``revocations`` adds
    §4.5 step 8 to that check: the ``authority_revoked`` receipts the verifier
    holds. An action whose grant the principal revoked before the action's
    ``issued_at`` is rejected at stage ``authority_chain``. ``issued_at`` is the
    issuer's own claim, so pass ``now`` as well when the receipt is a live
    event: the freshness window is what stops an agent from dating an action to
    before a revocation.

    **Local policy.** Four arguments, all off by default, let a relying party
    refuse a receipt that ``arp/0.1`` and ``arp/0.2`` accept. A refusal is at stage
    ``policy`` with a code in :attr:`VerifyResult.policy_reason`
    (:data:`POLICY_REASONS`); it means "not one I act on", not "invalid".
    :func:`verify_as_relying_party` turns the checks of a live relying party on
    together.

    * ``expected_categories``: the categories the caller is prepared to act on. The
      issuer writes ``action.category``, so an agent can record spending as
      ``other``, which needs no grant. Any other category is refused
      (``unexpected_category``). Use it with ``accept_versions``.
    * ``require_grant_precedes_action``: refuse an action whose evaluated grant is
      dated after it (``grant_after_action``; the same instant passes). It compares
      two claims made on two clocks, the principal's and the agent's, so it finds
      honest mistakes and careless forgeries, and an agent can date its action to
      pass it. It needs ``grants``, and says nothing about an action that names no
      grant.
    * ``require_revocation_evidence``: refuse an action in a high-stakes category,
      or one that names a grant, unless the caller can say that the grant had not
      been revoked. The caller passes ``revocations`` (an empty list is a
      statement, ``None`` is not: ``revocation_evidence_missing``) and
      ``revocations_complete_as_of``.

      ``revocations_complete_as_of=T`` is **the caller's own statement** that
      ``revocations`` holds every ``authority_revoked`` receipt this grant's
      principal had issued with an ``issued_at`` earlier than ``T``. §4.5 step 8
      asks about revocations dated before the action, so ``T`` must not be earlier
      than the action's ``issued_at`` (``revocation_evidence_stale``).
      ``max_revocation_age_seconds`` (default 0) allows ``T`` to be that much
      earlier; a revocation dated inside the gap can then be missed. With ``now``,
      a ``T`` later than ``now`` plus the freshness window is refused
      (``revocation_evidence_future``): nobody holds the future's revocations.
      ARP defines neither how revocations are obtained nor how a set is known to
      be complete. This library cannot check the statement; it only refuses to go
      on without it.

    ``mode`` is ``"strict"`` (default) or ``"tolerant"``. Any other value is a
    programming error and raises ``ValueError`` rather than silently weakening
    verification. So do a naive ``now``, a negative or non-integer
    ``max_skew_seconds``, a ``max_skew_seconds`` given without ``now`` (it
    would otherwise look like a freshness check that never runs), ``revocations``
    or ``trusted_grant_issuers`` given without ``grants`` (for the same reason),
    an ``accept_versions`` that is empty or names a version this library does
    not implement (``TypeError`` if it is text),
    an ``expected_categories`` that is empty or names a category this library does
    not know, ``require_grant_precedes_action`` without ``grants``,
    ``revocations_complete_as_of`` or ``max_revocation_age_seconds`` without
    ``require_revocation_evidence``, a naive ``revocations_complete_as_of``,
    ``revocations`` given as text or as a one-shot iterator (``TypeError``), an unknown
    ``pq_policy``, a ``pq_trust_inline_pub`` or ``pq_pin_new`` that is not a
    ``bool``, ``pq_pin_new`` without ``pq_binding_store``, either switch
    together with ``"classical"``, and ``pq_trust_inline_pub`` together with a
    ``pq_key_resolver`` that is not issuer-aware. Nothing the sender of a receipt controls
    raises: a wrong type, a value that is not JSON, an over-long identifier and
    deep nesting are all rejections.
    """
    if mode not in VERIFIER_MODES:
        raise ValueError(f"unknown verifier mode {mode!r}; expected one of {VERIFIER_MODES}")
    if revocations is not None and grants is None:
        raise ValueError("revocations has no effect without grants")
    if trusted_grant_issuers is not None and grants is None:
        raise ValueError("trusted_grant_issuers has no effect without grants")
    held = _held_revocations(revocations)
    grantors = _held_grant_issuers(trusted_grant_issuers)
    versions = _accepted_versions(accept_versions)
    policy = _Policy.of(
        expected_categories,
        require_grant_precedes_action,
        require_revocation_evidence,
        revocations_complete_as_of,
        max_revocation_age_seconds,
    )
    if policy.grant_precedes_action and grants is None:
        raise ValueError("require_grant_precedes_action has no effect without grants")
    pq = _PQ.of(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new)
    window = DEFAULT_MAX_SKEW_SECONDS if max_skew_seconds is None else max_skew_seconds
    if now is None:
        if max_skew_seconds is not None:
            raise ValueError("max_skew_seconds has no effect without now")
    else:
        _check_window_args(now, window)
    return pq.finish(
        _receipt(
            r,
            pq,
            strict=mode == "strict",
            grants=grants,
            revocations=held,
            grant_issuers=grantors,
            prior=prior,
            check_chain=check_chain,
            now=now,
            window=window,
            originals=originals,
            versions=versions,
            policy=policy,
        )
    )


@dataclass(frozen=True)
class _Policy:
    """The local policy of one verification, validated. The default asks nothing."""

    categories: frozenset[str] | None = None
    grant_precedes_action: bool = False
    revocation_evidence: bool = False
    complete_as_of: datetime | None = None
    max_age: int = 0
    #: A grant that references a DAT must have it evaluated.
    dat_required: bool = False

    @classmethod
    def of(
        cls,
        expected_categories: Collection[str] | None,
        grant_precedes_action: bool,
        revocation_evidence: bool,
        complete_as_of: datetime | None,
        max_age: int | None,
        dat_required: bool = False,
    ) -> _Policy:
        for name, value in (
            ("require_grant_precedes_action", grant_precedes_action),
            ("require_revocation_evidence", revocation_evidence),
        ):
            if not isinstance(value, bool):
                raise TypeError(f"{name} must be a bool, got {type(value).__name__}")
        if not revocation_evidence:
            for name, given in (
                ("revocations_complete_as_of", complete_as_of),
                ("max_revocation_age_seconds", max_age),
            ):
                if given is not None:
                    raise ValueError(f"{name} has no effect without require_revocation_evidence")
        if complete_as_of is not None and (
            not isinstance(complete_as_of, datetime) or complete_as_of.utcoffset() is None
        ):
            raise ValueError("revocations_complete_as_of must be a timezone-aware datetime")
        if max_age is not None and (
            isinstance(max_age, bool) or not isinstance(max_age, int) or max_age < 0
        ):
            raise ValueError(
                f"max_revocation_age_seconds must be a non-negative int, got {max_age!r}"
            )
        return cls(
            _expected_categories(expected_categories),
            grant_precedes_action,
            revocation_evidence,
            complete_as_of,
            max_age or 0,
            dat_required,
        )

    def unproven_revocation(
        self,
        r: dict[str, Any],
        revocations: tuple[Any, ...] | None,
        now: datetime | None,
        window: int,
    ) -> VerifyResult | None:
        """Why the caller cannot say that the grant behind ``r`` stood when ``r``
        says the action was taken, or ``None``."""
        action = r["action"]
        if (
            action["category"] not in HIGH_STAKES_CATEGORIES
            and "granted_by_receipt_id" not in action
        ):
            return None
        complete = self.complete_as_of
        if revocations is None or complete is None:
            absent = "revocations" if revocations is None else "revocations_complete_as_of"
            return _policy("revocation_evidence_missing", f"{absent} was not given")
        if now is not None and (complete - now).total_seconds() > window:
            return _policy(
                "revocation_evidence_future",
                f"revocations_complete_as_of {complete.isoformat()} is later than now",
            )
        issued = _parse_rfc3339(r["issued_at"])
        if issued is None or (issued - complete).total_seconds() > self.max_age:
            return _policy(
                "revocation_evidence_stale",
                f"revocations are complete as of {complete.isoformat()}, "
                f"and the action is dated {r['issued_at']}",
            )
        return None


def _receipt(
    r: dict[str, Any],
    pq: _PQ,
    *,
    strict: bool,
    grants: dict[str, dict[str, Any]] | None = None,
    revocations: tuple[Any, ...] | None = None,
    grant_issuers: frozenset[str] = frozenset(),
    prior: dict[str, Any] | None = None,
    check_chain: bool = False,
    now: datetime | None = None,
    window: int = DEFAULT_MAX_SKEW_SECONDS,
    originals: Mapping[str, dict[str, Any]] | None = None,
    versions: frozenset[str] = frozenset(SUPPORTED_VERSIONS),
    authority: bool = True,
    policy: _Policy = _Policy(),  # noqa: B008 - frozen, asks nothing
    dats: dict[str, dict[str, Any]] | None = None,
    dat_verifier: Callable[[dict[str, Any], dict[str, Any]], VerifyResult] | None = None,
) -> VerifyResult:
    """Every stage of :func:`verify_receipt`, with arguments already validated.
    Nothing is pinned here: the caller passes the result to ``pq.finish``."""
    structural = _check_structure(r, strict=strict)
    if structural is None and r["version"] not in versions:
        structural = VerifyResult(
            False,
            "structure",
            f"version {r['version']!r} is not one this verifier accepts {tuple(sorted(versions))}",
        )
    if structural is not None:
        return replace(structural, pq_present=_pq.find_container(r)[0])
    sig = _signatures(r, pq)
    if not sig.ok:
        return sig
    if policy.categories is not None and r["action"]["category"] not in policy.categories:
        return _carry_signatures(
            _policy(
                "unexpected_category",
                f"{r['action']['category'][:80]!r} is not one of {sorted(policy.categories)}",
            ),
            sig,
        )
    if now is not None:
        fresh = verify_freshness(r, now=now, max_skew_seconds=window)
        if not fresh.ok:
            return _carry_signatures(fresh, sig)
    if originals is not None:
        reversal = _reversal(r, originals, pq)
        if not reversal.ok:
            return _carry_signatures(reversal, sig)
    if authority and (grants is not None or r["version"] == ARP_VERSION_0_2):
        # arp/0.2 makes this stage mandatory (spec/arp/0.2/spec.md §3, §4).
        chain = _authority_chain(
            r,
            grants,
            pq,
            revocations=revocations,
            grant_issuers=grant_issuers,
            dats=dats,
            dat_verifier=dat_verifier,
            grant_precedes_action=policy.grant_precedes_action,
            dat_required=policy.dat_required,
        )
        if not chain.ok:
            return _carry_signatures(chain, sig)
    if policy.revocation_evidence:
        unproven = policy.unproven_revocation(r, revocations, now, window)
        if unproven is not None:
            return _carry_signatures(unproven, sig)
    if check_chain:
        hc = verify_hash_chain(r, prior)
        if not hc.ok:
            return _carry_signatures(hc, sig)
    return sig


def verify_as_relying_party(
    r: dict[str, Any],
    *,
    now: datetime | None = None,
    expected_categories: Collection[str] | None = None,
    grants: Mapping[str, dict[str, Any]] | None = None,
    revocations: Revocations | None = None,
    revocations_complete_as_of: datetime | None = None,
    prior: dict[str, Any] | None = None,
    expect_genesis: bool = False,
    originals: Mapping[str, dict[str, Any]] | None = None,
    dats: dict[str, dict[str, Any]] | None = None,
    dat_verifier: Callable[[dict[str, Any], dict[str, Any]], VerifyResult] | None = None,
    max_skew_seconds: int = DEFAULT_MAX_SKEW_SECONDS,
    max_revocation_age_seconds: int = 0,
    require_grant_precedes_action: bool = False,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> VerifyResult:
    """The strict preset: may I act on this receipt now?

    :func:`verify_receipt` skips every check whose context it is not given. This
    function runs them all, and **refuses the receipt when the caller left out
    something a check needs** (stage ``policy``, ``missing_context``), so that a
    lookup that failed is not read as a check that passed. It is local policy over
    ``arp/0.2``, not a rule of it.

    Required, each refused when ``None``:

    * ``now``: the caller's current time, for the freshness window;
    * ``expected_categories``: what the caller is prepared to act on;
    * ``grants`` and ``revocations``: what it holds. An empty collection says "I
      hold none" and is accepted as an answer;
    * ``revocations_complete_as_of``: see :func:`verify_receipt`. It must cover the
      action's ``issued_at``, less ``max_revocation_age_seconds``;
    * ``prior``, the issuer's previous receipt, **or** ``expect_genesis=True``: the
      caller has established from its own record that there is no previous receipt,
      or that this issuer keeps no chain. A receipt that declares a predecessor is
      refused under ``expect_genesis``.

    Then, in order: strict mode; ``arp/0.2`` only; both signatures under
    ``pq_policy``; category; freshness; the reversal rule; the authority chain with
    revocations, by which only the principal grants; revocation evidence; the hash
    chain. Three gaps of the individual checks are closed here as well:

    * a reversal whose original is not in ``originals`` is refused
      (``missing_context``), where :func:`verify_reversal` passes it;
    * a grant that references a DAT is refused unless ``dats`` and ``dat_verifier``
      are given to evaluate it. :func:`verify_receipt` reads only the grant's
      categories, expiry and grantee, and says nothing about the DAT's limits;
    * ``prior`` must itself be a well-formed receipt by the same issuer whose
      Ed25519 signature verifies. :func:`verify_hash_chain` compares a hash only.

    **What an accepted result still does not say.** That the receipt is not a
    replay: keep a durable record of ``(issuer_did, receipt_id)`` (§11.2). That the
    amount, the count or the counterparty is one the principal allowed: a grant
    lists categories. That the grant still stands at ``now`` rather than at
    ``issued_at``: :func:`verify_direct_grant` answers that. That a post-quantum
    signature was checked, unless ``pq_policy="pq-required"``. That a category which
    needs no grant was authorised: ``arp/0.2`` asks a grant of
    :data:`HIGH_STAKES_CATEGORIES` only.

    Caller mistakes raise as for :func:`verify_receipt`; so do ``prior`` together
    with ``expect_genesis`` and a ``grants`` that is not a mapping. Nothing in the
    receipt raises. An exception raised by ``dat_verifier`` propagates.
    """
    if not isinstance(expect_genesis, bool):
        raise TypeError("expect_genesis must be a bool")
    if expect_genesis and prior is not None:
        raise ValueError("expect_genesis says there is no prior receipt, and prior was given")
    if grants is not None and not isinstance(grants, Mapping):
        raise TypeError("grants is a mapping of receipt_id to grant receipt")
    held = _held_revocations(revocations)
    policy = _Policy.of(
        expected_categories,
        require_grant_precedes_action,
        True,
        revocations_complete_as_of,
        max_revocation_age_seconds,
        dat_required=True,
    )
    pq = _PQ.of(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new)
    missing = [
        name
        for name, value in (
            ("now", now),
            ("expected_categories", expected_categories),
            ("grants", grants),
            ("revocations", revocations),
            ("revocations_complete_as_of", revocations_complete_as_of),
            ("prior or expect_genesis", True if expect_genesis else prior),
        )
        if value is None
    ]
    if now is None or missing:
        return _policy("missing_context", f"not given: {', '.join(missing)}")
    _check_window_args(now, max_skew_seconds)
    result = _receipt(
        r,
        pq,
        strict=True,
        grants=cast("dict[str, dict[str, Any]]", grants),
        revocations=held,
        prior=prior,
        check_chain=True,
        now=now,
        window=max_skew_seconds,
        originals=originals,
        versions=frozenset({ARP_VERSION_0_2}),
        policy=policy,
        dats=dats,
        dat_verifier=dat_verifier,
    )
    if result.ok:
        gap = _unheld_original(r, originals) or _unauthentic_prior(r, prior)
        if gap is not None:
            result = _carry_signatures(gap, result)
    return pq.finish(result)


def _unheld_original(
    r: dict[str, Any], originals: Mapping[str, dict[str, Any]] | None
) -> VerifyResult | None:
    target = r["action"].get("reversal_of_receipt_id")
    if target is None or (originals is not None and target in originals):
        return None
    return _policy("missing_context", f"the original {target} this receipt reverses is not held")


def _unauthentic_prior(r: dict[str, Any], prior: dict[str, Any] | None) -> VerifyResult | None:
    """Why ``prior`` is not the same issuer's own receipt, or ``None`` (§6.4: a
    chain is per issuer)."""
    if prior is None:
        return None
    malformed = _check_structure(prior, strict=True)
    if malformed is not None:
        return VerifyResult(
            False, "hash_chain", f"predecessor is not a valid receipt: {malformed.detail}"
        )
    if prior["issuer_did"] != r["issuer_did"]:
        return VerifyResult(False, "hash_chain", "predecessor is another issuer's receipt")
    signed = _verify_ed25519(prior)
    if not signed.ok:
        return VerifyResult(False, "hash_chain", f"predecessor signature: {signed.detail}")
    return None


def verify_direct_grant(
    action: dict[str, Any],
    grant: dict[str, Any],
    *,
    at: datetime,
    revocations: Revocations | None = None,
    dats: dict[str, dict[str, Any]] | None = None,
    dat_verifier: Callable[[dict[str, Any], dict[str, Any]], VerifyResult] | None = None,
    require_dat: bool = False,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> VerifyResult:
    """Authenticate both receipts and evaluate one direct grant at a trusted instant.

    ``revocations`` is the ``authority_revoked`` receipts the verifier holds, as
    for :func:`verify_receipt`. With it, the grant is refused when its principal
    revoked it before ``at`` (not only before the action): this function answers
    whether the grant stands at the trusted instant, the same instant its expiry
    is measured against. A revocation counts under the conditions of §4.5 step 8.
    Without ``revocations`` revocation is not evaluated, and an accepted result
    says nothing about it.

    Both receipts are verified as :func:`verify_receipt` does, under
    ``pq_policy`` (default ``"auto"``), ``pq_key_resolver``, ``pq_binding_store``,
    ``pq_trust_inline_pub`` and ``pq_pin_new``, each under its own ``issuer_did``:
    the resolver is asked about the grant's issuer for the grant and about the
    action's issuer for the action. On success the result carries the action
    receipt's signature report; the grant's is in ``pq_dependencies``. With
    ``pq_pin_new``, keys are pinned only if the whole evaluation accepts.
    """
    held = _held_revocations(revocations)
    pq = _PQ.of(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new)
    return pq.finish(
        _direct_grant(
            action,
            grant,
            pq,
            at=at,
            revocations=held,
            dats=dats,
            dat_verifier=dat_verifier,
            require_dat=require_dat,
        )
    )


def _direct_grant(
    action: dict[str, Any],
    grant: dict[str, Any],
    pq: _PQ,
    *,
    at: datetime,
    revocations: tuple[Any, ...] | None,
    dats: dict[str, dict[str, Any]] | None,
    dat_verifier: Callable[[dict[str, Any], dict[str, Any]], VerifyResult] | None,
    require_dat: bool,
) -> VerifyResult:
    failure = VerifyResult(False, "authority_chain", "invalid direct grant or validity interval")
    signatures = failure
    try:
        if at.utcoffset() is None:
            return failure
        action, grant = deepcopy(action), deepcopy(grant)
        if action["receipt_id"] == grant["receipt_id"]:
            return failure
        for role, item in (("grant", grant), ("action", action)):
            # The action's grant is judged below, more strictly than the
            # authority stage would, so that stage is not run for the action.
            # What an arp/0.2 action must satisfy on its own is checked here.
            verified = _receipt(item, pq, strict=True, authority=role == "grant")
            if (
                role == "action"
                and verified.ok
                and item["version"] == ARP_VERSION_0_2
                and _unmet_v02_rule(item, item["action"]) is not None
            ):
                return failure
            if role == "grant" and verified.classical_ok is not None:
                pq.dependencies.append(
                    _dependency("grant", str(item["receipt_id"]), item, verified)
                )
            if not verified.ok:
                return verified
            signatures = verified
            if not _UUID_V4_RE.fullmatch(item["receipt_id"]):
                return failure
        payload = grant["action"]["machine_payload"]
        if (
            grant["action"]["category"] != "authority_granted"
            or grant["action"]["outcome"] != "completed"
            or action["action"].get("granted_by_receipt_id") != grant["receipt_id"]
            or grant["issuer_did"] != grant["principal_did"]
            or grant["principal_did"] != action["principal_did"]
            or payload.get("granted_to_did") != action["issuer_did"]
            or payload.get("granted_scope") != [action["action"]["category"]]
        ):
            return failure
        start, issued, end = (
            _parse_rfc3339(stamp)
            for stamp in (grant["issued_at"], action["issued_at"], payload["grant_expires_at"])
        )
        if start is None or issued is None or end is None:
            return failure
        if not (start <= issued <= at < end):
            return failure
        if revocations is not None:
            # Before the DAT bridge, so a revoked grant never reaches the callback.
            revoked = _revocation_of(grant["receipt_id"], grant, at, revocations, pq)
            if revoked is not None:
                return revoked
        if require_dat or "dat_grant_id" in payload or "dat_digest" in payload:
            dat_id = payload.get("dat_grant_id")
            if not isinstance(dat_id, str) or not dat_id:
                return failure
            dat = deepcopy((dats or {}).get(dat_id))
            if not dat or dat.get("grant_id") != dat_id:
                return failure
            if not dat or dat_verifier is None or dat_digest(dat) != payload.get("dat_digest"):
                return failure
            if dat["scope"]["action_categories"] != payload["granted_scope"]:
                return failure
            result = dat_verifier(dat, action)
            if not isinstance(result, VerifyResult) or result.ok is not True:
                return failure
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        return failure
    return _carry_signatures(VerifyResult.accepted(), signatures)
