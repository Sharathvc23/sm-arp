"""Verifiable Receipts Profile (VRP 0.1).

The receipt + ledger commitment + scoring primitives that compose ARP receipts
into a portable, reputation-aware credential: the ``behavioral_merkle_root``, the
0.1 scoring method, and the Receipts Ledger object. Deterministic —
any party (issuer, verifier, resolver) recomputes the same root and score.

Wire names (two-phase rename, starting in 0.6.0). Each scoring method and the
ledger media type have two names:

  old name (deprecated)                          new name
  ``nanda-rep/0.1``                              ``sm-rep/0.1``
  ``nanda-rep/0.2``                              ``sm-rep/0.2``
  ``application/vnd.nanda.receipts-ledger+json`` ``application/vnd.sm.receipts-ledger+json``

Verifying accepts both names, now and later: a value already in a ledger or a
signed object is never rewritten, so stored data keeps verifying byte for byte.
Writing uses the old names by default throughout 0.6.x (``SCORING_METHOD``,
``SCORING_METHOD_V2`` and ``LEDGER_MEDIA_TYPE`` keep their 0.5.2 values), because
sm-arp 0.5.2 and earlier score any name other than ``nanda-rep/0.2`` with the 0.1
formula and never check corroboration. The new names are opt-in
(``NEUTRAL_SCORING_METHOD``, ``NEUTRAL_SCORING_METHOD_V2``,
``NEUTRAL_LEDGER_MEDIA_TYPE``) and become the default in 0.7.0.

``sm-rep/0.3`` (``SCORING_METHOD_V3``) has one name. It is the 0.2 method with two
more rules: a receipt earns weight only in the ledger of its own issuer or
principal, and a receipt that carries the counterpart link (the counterparty's own
record of an interaction, ``spec/arp/0.1/cosign.md`` §4) earns none and adds no edge
to the collusion graph. It is opt-in: nothing writes it by default.

A scoring method that is none of these names is refused.

CRITICAL: ``behavioral_merkle_root`` here is NOT an RFC 6962 inclusion-proof tree;
the two are different commitments and MUST NEVER be interchanged:

  * an RFC 6962 tree uses domain-separated leaf/node hashes (0x00 / 0x01) with odd
    nodes promoted — for inclusion/consistency proofs over an append-only log.
  * ``behavioral_merkle_root`` (here) uses plain SHA-256 of the JCS bytes for
    leaves and plain SHA-256(left||right) for nodes, with odd nodes DUPLICATED —
    the commitment a resolver recomputes from a published Receipts Ledger.
    Because the last node is duplicated, a list that repeats its last receipt has
    the same root as the list without the repeat; ``verify_ledger`` therefore
    refuses a ledger that lists a receipt twice.

Purity: nothing here imports the ARP verifier. "A receipt is valid" is supplied
by the caller as an ``is_valid`` callable, so this module composes with any
verifier without a cross-package import.

A ledger is recomputed by a second party, so ``is_valid`` must give the same
verdict on both sides. Under the default ``pq_policy="auto"`` it need not: a
receipt with a wrong post-quantum signature is accepted where the ``pq`` extra is
missing and rejected where it is installed. Fix the policy explicitly in
``is_valid`` (``"classical"``, or ``"pq-required"`` with keys both sides trust).
Attestations and witness co-signatures here are Ed25519 only.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import math
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from typing import Any

import base58
import jcs
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .identity import did_from_sk, pubkey_from_did, verify_ed25519
from .receipts import b64decode_canonical, canonical_bytes, chain_link

_ED25519_MULTICODEC = b"\xed\x01"
# An agent-facts attestation's lifecycle states (VRP 0.2 §A).
LIFECYCLE_STATES = ("active", "suspended", "revoked")

# The old names (deprecated). They are what 0.5.2 and earlier wrote.
LEGACY_SCORING_METHOD = "nanda-rep/0.1"
LEGACY_SCORING_METHOD_V2 = "nanda-rep/0.2"
LEGACY_LEDGER_MEDIA_TYPE = "application/vnd.nanda.receipts-ledger+json"

# The new names. Opt-in for writing in 0.6.x; the default from 0.7.0.
NEUTRAL_SCORING_METHOD = "sm-rep/0.1"
# VRP 0.3 §A-C: counterparty-corroborated, collusion-resistant. A receipt counts
# toward reputation only if a DISTINCT counterparty co-signed it (§A) and it
# survives collusion severance (§B); see ``cosign_receipt`` / ``is_corroborated``.
NEUTRAL_SCORING_METHOD_V2 = "sm-rep/0.2"
NEUTRAL_LEDGER_MEDIA_TYPE = "application/vnd.sm.receipts-ledger+json"

# The names WRITTEN BY DEFAULT. Throughout 0.6.x they keep their 0.5.2 values (the
# old names), so that a verifier on sm-arp 0.5.2 or earlier still applies the
# corroboration gate to a corroborated ledger, and so that a package that takes its
# default from these constants keeps the same default. In 0.7.0 they become the new
# names. Do not compare a stored name with these constants by equality: use
# ``is_corroborated_method`` / ``is_known_scoring_method``, which accept both names.
SCORING_METHOD = LEGACY_SCORING_METHOD
SCORING_METHOD_V2 = LEGACY_SCORING_METHOD_V2
LEDGER_MEDIA_TYPE = LEGACY_LEDGER_MEDIA_TYPE

# The 0.2 method, plus: a receipt earns weight only in the ledger of its own issuer
# or principal, and a receipt carrying the counterpart link earns none and adds no
# edge to the collusion graph. Defined after the rename, so it has one name.
SCORING_METHOD_V3 = "sm-rep/0.3"

#: The ``extensions`` key of the counterpart link (``sm_arp.cosign.COUNTERPART_KEY``;
#: repeated here because that module imports this one).
_COUNTERPART_KEY = "stellarminds.ai.counterpart"

#: Old name -> new name, for every renamed scoring method.
SCORING_METHOD_ALIASES: dict[str, str] = {
    LEGACY_SCORING_METHOD: NEUTRAL_SCORING_METHOD,
    LEGACY_SCORING_METHOD_V2: NEUTRAL_SCORING_METHOD_V2,
}
#: The only scoring methods this release writes or verifies: both names of 0.1 and
#: of 0.2, and 0.3.
KNOWN_SCORING_METHODS: frozenset[str] = frozenset(
    (
        LEGACY_SCORING_METHOD,
        LEGACY_SCORING_METHOD_V2,
        NEUTRAL_SCORING_METHOD,
        NEUTRAL_SCORING_METHOD_V2,
        SCORING_METHOD_V3,
    )
)
#: Every media type a reader accepts for a Receipts Ledger, the new name first.
LEDGER_MEDIA_TYPES: tuple[str, ...] = (NEUTRAL_LEDGER_MEDIA_TYPE, LEGACY_LEDGER_MEDIA_TYPE)


def canonical_scoring_method(method: str) -> str:
    """The new name of ``method``: ``nanda-rep/0.1`` -> ``sm-rep/0.1`` and
    ``nanda-rep/0.2`` -> ``sm-rep/0.2``. Any other string, including a new name
    or an unknown one, is returned unchanged."""
    return SCORING_METHOD_ALIASES.get(method, method)


def is_known_scoring_method(method: object) -> bool:
    """True for either name of the 0.1 or the 0.2 method and for ``sm-rep/0.3``,
    and for nothing else (not a look-alike that differs in case or spacing, not a
    non-string)."""
    return isinstance(method, str) and method in KNOWN_SCORING_METHODS


def is_corroborated_method(method: object) -> bool:
    """True for the 0.2 scoring method under either name (``sm-rep/0.2`` or the
    deprecated ``nanda-rep/0.2``). False for anything else, including a value that
    is not a string and including ``sm-rep/0.3``: that method has rules of its own
    (:func:`is_pair_aware_method`), so code that scores with
    :func:`reputation_score_v2` when this is true never applies the 0.2 formula to
    a 0.3 ledger."""
    return isinstance(method, str) and canonical_scoring_method(method) == NEUTRAL_SCORING_METHOD_V2


def is_pair_aware_method(method: object) -> bool:
    """True for ``sm-rep/0.3`` and nothing else: the method that scores with
    :func:`reputation_score_v3`."""
    return isinstance(method, str) and method == SCORING_METHOD_V3


def publishes_corroboration_rate(method: object) -> bool:
    """True for the methods whose ledger carries ``corroboration_rate``: 0.2 (either
    name) and 0.3."""
    return is_corroborated_method(method) or is_pair_aware_method(method)


def is_ledger_media_type(media_type: object) -> bool:
    """True for the Receipts Ledger media type under either name."""
    return isinstance(media_type, str) and media_type in LEDGER_MEDIA_TYPES


# 0.1 per-category weights (published as part of the scoring method).
# Consequential actions count for more than routine ones; administrative/governance
# categories are reputation-neutral; a breached commitment earns nothing.
DEFAULT_CATEGORY_WEIGHTS: dict[str, float] = {
    # financial / high-consequence
    "purchase": 5.0,
    "payment_sent": 5.0,
    "payment_received": 5.0,
    # commitments
    "commitment_entered": 4.0,
    "commitment_fulfilled": 4.0,
    "commitment_breached": 0.0,
    # attestations / governance-bearing
    "attestation_issued": 2.0,
    "attestation_received": 2.0,
    "vote_cast": 2.0,
    "decision_made": 2.0,
    "data_shared": 2.0,
    # routine
    "message_sent": 1.0,
    "message_received": 1.0,
    "appointment_booked": 1.0,
    "appointment_cancelled": 1.0,
    "subscription_changed": 1.0,
    "record_filed": 1.0,
    "account_created": 1.0,
    "account_closed": 1.0,
    # administrative — reputation-neutral
    "authority_granted": 0.0,
    "authority_revoked": 0.0,
    "other": 0.0,
}


# ── behavioral Merkle root ───────────────────────────


def _ordered_leaf_hashes(receipts: Sequence[dict[str, Any]]) -> list[bytes]:
    """Leaf hashes in the canonical order: by ``issued_at`` then ``receipt_id``
    ascending. Each leaf = SHA-256 of the receipt's JCS bytes INCLUDING its
    signature."""
    ordered = sorted(receipts, key=lambda r: (r.get("issued_at", ""), r.get("receipt_id", "")))
    return [hashlib.sha256(jcs.canonicalize(r)).digest() for r in ordered]


def behavioral_merkle_root(receipts: Sequence[dict[str, Any]]) -> str | None:
    """The ``sha256:<hex>`` commitment over ``receipts``.

    Plain binary Merkle tree: node = SHA-256(left || right); at any level with an
    odd count, the final node is DUPLICATED. Returns None for an empty ledger
    (its facet SHOULD be omitted). A single receipt's root is its leaf hash.
    """
    level = _ordered_leaf_hashes(receipts)
    if not level:
        return None
    while len(level) > 1:
        if len(level) % 2 == 1:
            level = [*level, level[-1]]  # duplicate the final node
        level = [hashlib.sha256(level[i] + level[i + 1]).digest() for i in range(0, len(level), 2)]
    return "sha256:" + level[0].hex()


# ── 0.1 scoring (nanda-rep/0.1, sm-rep/0.1) ────────────────────────────

IsValid = Callable[[dict[str, Any]], bool]


def validity_rate(receipts: Sequence[dict[str, Any]], *, is_valid: IsValid) -> float:
    """Fraction (0.0-1.0) of receipts that verify under their stated rules.
    Empty ledger -> 0.0."""
    if not receipts:
        return 0.0
    valid = sum(1 for r in receipts if is_valid(r))
    return valid / len(receipts)


def reputation_score(
    receipts: Sequence[dict[str, Any]],
    *,
    is_valid: IsValid,
    weights: dict[str, float] = DEFAULT_CATEGORY_WEIGHTS,
) -> float:
    """Sum of per-category weights over the VALID receipts. Reproducible
    by anyone with the ledger + this weight table."""
    total = 0.0
    for r in receipts:
        if is_valid(r):
            category = (r.get("action") or {}).get("category", "")
            total += weights.get(category, 0.0)
    return total


# ── Receipts Ledger ────────────────────────────────────


def build_ledger(
    *,
    subject: str,
    receipts: Sequence[dict[str, Any]],
    is_valid: IsValid,
    as_of: str,
    weights: dict[str, float] = DEFAULT_CATEGORY_WEIGHTS,
    inline: bool = True,
    method: str = SCORING_METHOD,
) -> dict[str, Any]:
    """Assemble a Receipts Ledger document (media type ``LEDGER_MEDIA_TYPE``).

    Self-describing: carries the root + derived scores so a resolver can both
    recompute and detect divergence. ``as_of`` is caller-supplied (this module
    takes no wall-clock). With ``inline=False`` the receipts are emitted as
    ``{receipt_id, receipt_hash}`` references. ``method`` selects the scoring
    method and is recorded as given: the 0.1 method (default ``SCORING_METHOD``,
    ``nanda-rep/0.1`` in 0.6.x) or the corroborated, collusion-resistant 0.2
    method (``SCORING_METHOD_V2``, §C), which also publishes
    ``corroboration_rate``. To write the new names, pass
    ``NEUTRAL_SCORING_METHOD`` or ``NEUTRAL_SCORING_METHOD_V2``; each scores
    exactly as its old name. ``SCORING_METHOD_V3`` (``sm-rep/0.3``) scores with
    :func:`reputation_score_v3`: ``subject`` must then be the DID that the
    receipts name as issuer or principal, because no other receipt earns weight.

    Raises ``ValueError`` if ``method`` is not one of the names in
    ``KNOWN_SCORING_METHODS``, if ``subject`` is not a non-empty string under
    ``sm-rep/0.3``, or if a receipt (same ``issuer_did`` and ``receipt_id``) is
    listed twice: :func:`verify_ledger` refuses such a ledger.
    """
    if not is_known_scoring_method(method):
        raise ValueError(f"unknown scoring method {method!r}")
    if is_pair_aware_method(method) and not (isinstance(subject, str) and subject):
        raise ValueError("sm-rep/0.3 needs the ledger's subject: a non-empty string")
    duplicate = _duplicate_receipt(receipts)
    if duplicate is not None:
        raise ValueError(f"receipt {duplicate} is listed more than once")
    root = behavioral_merkle_root(receipts)
    if inline:
        receipts_field: list[dict[str, Any]] = list(receipts)
    else:
        receipts_field = [
            {
                "receipt_id": r.get("receipt_id"),
                # The receipt's chain link (spec.md §6.4): the one way a record
                # cites a receipt by hash. It leaves out detached witnesses, so a
                # co-signature added later does not change the reference.
                "receipt_hash": chain_link(r),
            }
            for r in receipts
        ]
    rep, corroboration = _scores(
        receipts, method, subject=subject, is_valid=is_valid, weights=weights
    )
    ledger: dict[str, Any] = {
        "subject": subject,
        "scoring_method": method,
        "behavioral_merkle_root": root,
        "reputation_score": rep,
        "validity_rate": validity_rate(receipts, is_valid=is_valid),
        "receipt_count": len(receipts),
        "as_of": as_of,
        "receipts": receipts_field,
    }
    if corroboration is not None:
        ledger["corroboration_rate"] = corroboration
    return ledger


def _scores(
    receipts: Sequence[dict[str, Any]],
    method: str,
    *,
    subject: object,
    is_valid: IsValid,
    weights: dict[str, float],
) -> tuple[float, float | None]:
    """``(reputation_score, corroboration_rate)`` under ``method``, a known scoring
    method. The rate is ``None`` for a method that does not publish one. The one
    place a method name is turned into a formula, for writing and for verifying."""
    if is_pair_aware_method(method):
        return (
            reputation_score_v3(receipts, subject=subject, is_valid=is_valid, weights=weights),
            corroboration_rate_v3(receipts, subject=subject, is_valid=is_valid),
        )
    if is_corroborated_method(method):
        return (
            reputation_score_v2(receipts, is_valid=is_valid, weights=weights),
            corroboration_rate(receipts, is_valid=is_valid),
        )
    return reputation_score(receipts, is_valid=is_valid, weights=weights), None


def facet_from_ledger(
    ledger: dict[str, Any],
    *,
    ledger_uri: str,
    attested_by: str | None = None,
    ledger_media_type: str = LEDGER_MEDIA_TYPE,
) -> dict[str, Any]:
    """Project a Receipts Ledger into the agent-facts ``verifiable_receipts`` facet
    - the lightweight pointer published in discovery metadata.

    ``ledger_media_type`` defaults to ``LEDGER_MEDIA_TYPE`` (the old name in 0.6.x);
    pass ``NEUTRAL_LEDGER_MEDIA_TYPE`` to write the new name. Any other value
    raises ``ValueError``. The facet copies the ledger's ``scoring_method`` as
    written."""
    if not is_ledger_media_type(ledger_media_type):
        raise ValueError(f"unknown ledger media type {ledger_media_type!r}")
    facet: dict[str, Any] = {
        "ledger_uri": ledger_uri,
        "ledger_media_type": ledger_media_type,
        "behavioral_merkle_root": ledger.get("behavioral_merkle_root"),
        "receipt_count": ledger.get("receipt_count"),
        "reputation_score": ledger.get("reputation_score"),
        "validity_rate": ledger.get("validity_rate"),
        "scoring_method": ledger.get("scoring_method", SCORING_METHOD),
        "as_of": ledger.get("as_of"),
    }
    if ledger.get("corroboration_rate") is not None:
        facet["corroboration_rate"] = ledger.get("corroboration_rate")
    if attested_by is not None:
        facet["attested_by"] = attested_by
    return facet


@dataclass
class LedgerVerification:
    ok: bool
    # unsupported_method | method_mismatch | root_mismatch | score_mismatch |
    # count_mismatch | duplicate_receipt | not_recomputable | accepted
    stage: str
    detail: str
    # The method the ledger was scored with, by its new name (``sm-rep/0.1``,
    # ``sm-rep/0.2`` or ``sm-rep/0.3``; ``sm-rep/0.1`` for a ledger without
    # ``scoring_method``). ``None``
    # when no method was applied: the ledger is not an object or its method is unknown.
    method: str | None = None

    @classmethod
    def accepted(cls, method: str | None = None) -> LedgerVerification:
        return cls(True, "accepted", "ledger recomputes to its published values", method)


def _published_number(ledger: dict[str, Any], name: str) -> float | None:
    """A published score as a finite float, or ``None`` when it is not a JSON
    number: absent, a string, a bool, NaN or an infinity. ``abs(x - nan)`` is
    never greater than a tolerance, so a NaN would otherwise match any value."""
    value = ledger.get(name, 0)
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    number = float(value)
    return number if math.isfinite(number) else None


def _duplicate_receipt(receipts: Sequence[dict[str, Any]]) -> str | None:
    """The first ``(issuer_did, receipt_id)`` that occurs twice, as text, or ``None``.

    ``behavioral_merkle_root`` duplicates the last node of an odd level, so a
    ledger and the same ledger with its last receipt repeated (once, or so as to
    fill the level) have the SAME root. Each repeat would add its category weight
    to the score again. A receipt is unique per issuer (ARP §11.1), so a ledger
    that repeats one is refused rather than recomputed.
    """
    seen: set[tuple[str, str]] = set()
    for r in receipts:
        key = (str(r.get("issuer_did")), str(r.get("receipt_id")))
        if key in seen:
            return f"{key[1]} from {key[0]}"
        seen.add(key)
    return None


def verify_ledger(
    ledger: dict[str, Any],
    *,
    is_valid: IsValid,
    weights: dict[str, float] = DEFAULT_CATEGORY_WEIGHTS,
    score_tolerance: float = 1e-9,
    expected_method: str | None = None,
) -> LedgerVerification:
    """Recompute the root + reputation values from the ledger's inline receipts and
    confirm they match the published values.

    The result's ``method`` is the method actually applied, by its new name. A ledger
    scored with the 0.1 method (its ``scoring_method`` is a 0.1 name, or missing)
    that carries a ``corroboration_rate`` is ``score_mismatch``: the 0.1 method never
    checks that field, so it must not be there to be trusted. ``expected_method``,
    when given, is the method the caller relies on (for example the
    ``scoring_method`` of an attested facet or a credential): a ledger scored with
    another method is ``method_mismatch``, the old and new names of a method
    counting as one. An ``expected_method`` that is not one of the known names
    raises ``ValueError`` (it is the caller's input, not the sender's).

    A resolver SHOULD reject/down-rank a ledger whose recomputed values diverge.
    Requires inline receipts; a ref-only ledger is ``not_recomputable`` here (the
    caller must fetch the receipts first). A ledger that lists one receipt twice
    is ``duplicate_receipt``: the root cannot tell it from the ledger without the
    repeat. A published score that is not a finite JSON number is
    ``score_mismatch``. A ``scoring_method`` that is not one of the names in
    ``KNOWN_SCORING_METHODS`` is ``unsupported_method``: it is refused, not scored
    with the 0.1 formula (a ledger without ``scoring_method`` is the 0.1 method, as
    in every earlier release). A ledger scored with ``sm-rep/0.3`` whose ``subject``
    is not a non-empty string is ``not_recomputable``: that method scores a receipt
    by whose it is. The ledger is sender data: this function returns a
    verdict for any input and does not raise (an exception from ``is_valid``
    propagates).
    """
    if expected_method is not None and not is_known_scoring_method(expected_method):
        raise ValueError(f"unknown expected_method {expected_method!r}")
    if not isinstance(ledger, dict):
        return LedgerVerification(False, "not_recomputable", "ledger is not an object")
    # Fail closed on a method this release does not know. Scoring it with the 0.1
    # formula would accept a ledger that claims a corroborated method without the
    # corroboration gate.
    method = ledger.get("scoring_method", SCORING_METHOD)
    if not is_known_scoring_method(method):
        shown = method[:80] if isinstance(method, str) else type(method).__name__
        return LedgerVerification(False, "unsupported_method", f"unknown scoring_method {shown!r}")
    applied = canonical_scoring_method(method)
    if expected_method is not None and canonical_scoring_method(expected_method) != applied:
        return LedgerVerification(
            False,
            "method_mismatch",
            f"ledger is scored with {applied}, the caller expects "
            f"{canonical_scoring_method(expected_method)}",
            applied,
        )
    if not publishes_corroboration_rate(method) and "corroboration_rate" in ledger:
        # The 0.1 method never checks corroboration_rate: an unchecked field must
        # not survive an accepted verdict.
        return LedgerVerification(
            False,
            "score_mismatch",
            f"corroboration_rate published for a ledger scored with {applied}",
            applied,
        )
    result = _verify_ledger_values(
        ledger, method, is_valid=is_valid, weights=weights, score_tolerance=score_tolerance
    )
    return replace(result, method=applied)


def _verify_ledger_values(
    ledger: dict[str, Any],
    method: str,
    *,
    is_valid: IsValid,
    weights: dict[str, float],
    score_tolerance: float,
) -> LedgerVerification:
    """The structural and recomputation checks of :func:`verify_ledger`, for a
    ledger whose ``method`` is known."""
    subject = ledger.get("subject")
    if is_pair_aware_method(method) and not (isinstance(subject, str) and subject):
        return LedgerVerification(
            False, "not_recomputable", "sm-rep/0.3 needs a subject: a non-empty string"
        )
    receipts = ledger.get("receipts")
    if not isinstance(receipts, list) or any(
        not isinstance(r, dict) or "action" not in r for r in receipts
    ):
        return LedgerVerification(False, "not_recomputable", "ledger receipts are not inline")

    declared = ledger.get("receipt_count")
    if isinstance(declared, bool) or declared != len(receipts):
        return LedgerVerification(False, "count_mismatch", f"count {declared} != {len(receipts)}")

    duplicate = _duplicate_receipt(receipts)
    if duplicate is not None:
        return LedgerVerification(
            False, "duplicate_receipt", f"receipt {duplicate} is listed more than once"
        )

    try:
        recomputed_root = behavioral_merkle_root(receipts)
    except (TypeError, ValueError, RecursionError, OverflowError) as e:
        # Mixed-type sort keys, or a receipt that is not JSON.
        return LedgerVerification(False, "not_recomputable", f"root cannot be computed: {e}")
    if recomputed_root != ledger.get("behavioral_merkle_root"):
        return LedgerVerification(False, "root_mismatch", "recomputed root differs from published")

    # Either name of a method scores the same (``nanda-rep/0.2`` is ``sm-rep/0.2``).
    recomputed_score, recomputed_corr = _scores(
        receipts, method, subject=subject, is_valid=is_valid, weights=weights
    )
    published = _published_number(ledger, "reputation_score")
    if published is None or abs(recomputed_score - published) > score_tolerance:
        return LedgerVerification(False, "score_mismatch", "recomputed reputation_score differs")

    recomputed_validity = validity_rate(receipts, is_valid=is_valid)
    published = _published_number(ledger, "validity_rate")
    if published is None or abs(recomputed_validity - published) > score_tolerance:
        return LedgerVerification(False, "score_mismatch", "recomputed validity_rate differs")

    if recomputed_corr is not None:
        published = _published_number(ledger, "corroboration_rate")
        if published is None or abs(recomputed_corr - published) > score_tolerance:
            return LedgerVerification(
                False, "score_mismatch", "recomputed corroboration_rate differs"
            )

    return LedgerVerification.accepted()


# ── VRP 0.3 §A — counterparty corroboration ──────────────────────────
#
# A receipt is *corroborated* iff a DISTINCT counterparty co-signed it: an entry
# in ``evidence.witness_signatures`` by ``action.counterparty_did`` whose signature
# verifies over the corroboration payload. This is independent, offline-recomputable
# evidence — the counterparty's own key attests the interaction. It is the gate
# the 0.2 method (``SCORING_METHOD_V2``, either name) applies before a receipt builds reputation.
# Pure: no ARP verifier import; "is this receipt valid" stays the caller's ``is_valid``.


def did_key_from_pubkey(pubkey: bytes) -> str:
    """``did:key`` for a 32-byte Ed25519 public key (multicodec ``0xed01`` +
    base58btc). The pubkey-bytes form of did:key derivation — the inverse of
    :func:`pubkey_from_did_key`. (``sm_arp.identity.did_from_sk`` derives the same
    string from a private seed.)"""
    return "did:key:z" + base58.b58encode(_ED25519_MULTICODEC + pubkey).decode("ascii")


def pubkey_from_did_key(did: str) -> bytes:
    """Inverse of :func:`did_key_from_pubkey`: the 32-byte Ed25519 public key behind
    a ``did:key:z…``. Raises ``ValueError`` on anything but the canonical spelling
    of an Ed25519 did:key; a value longer than an Ed25519 did:key can be is refused
    before it is decoded (see :func:`sm_arp.identity.pubkey_from_did`)."""
    return pubkey_from_did(did).public_bytes_raw()


def _corroboration_payload(receipt: dict[str, Any]) -> bytes:
    """The JCS bytes a counterparty signs: the receipt minus the two mutable
    signature carriers — top-level ``signature`` and ``evidence.witness_signatures``
    (an otherwise-empty ``evidence`` is dropped so the bytes are stable). These are
    exactly the bytes the issuer signed (ARP §6.1) — one detached-witness rule
    governs the issuer signature, the chain link and corroboration — so the
    counterparty signs *what happened* (action, counterparty, evidence, chain links)
    without depending on the issuer's signature or any other witness."""
    return canonical_bytes(receipt, include_signature=False)


def _witness_did(entry: dict[str, Any]) -> object:
    """The DID a ``witness_signatures`` entry names. ``witness_did`` is the spec's
    key (ARP §5); ``signer_did`` is the accepted alias some writers (sm-oversight's
    quorum) emit. ``witness_did`` wins when both are present."""
    return entry["witness_did"] if "witness_did" in entry else entry.get("signer_did")


def _counterparty(receipt: object) -> str | None:
    """The receipt's counterparty did, iff it is a non-empty string distinct from
    the issuer (no self-corroboration, VRP 0.3 §A.1). ``None`` for anything that
    is not a receipt object with an action object."""
    if not isinstance(receipt, dict):
        return None
    action = receipt.get("action")
    cp = action.get("counterparty_did") if isinstance(action, dict) else None
    if not isinstance(cp, str) or not cp or cp == receipt.get("issuer_did"):
        return None
    return cp


#: A base64 Ed25519 signature is 88 characters; longer text is refused undecoded.
_MAX_SIGNATURE_CHARS = 88


def is_corroborated(receipt: dict[str, Any]) -> bool:
    """True iff a DISTINCT counterparty co-signed this receipt (VRP 0.3 §A): a
    ``witness_signatures`` entry by ``counterparty_did`` whose signature verifies
    over the corroboration payload. Fully recomputable from the receipt + the
    counterparty's ``did:key`` — the same check any verifier or resolver runs.

    Never raises: a value that is not a receipt, a receipt that cannot be
    canonicalized, and entries of any shape are all "not corroborated"."""
    cp = _counterparty(receipt)
    if cp is None:
        return False
    evidence = receipt.get("evidence")
    witnesses = evidence.get("witness_signatures") if isinstance(evidence, dict) else None
    if not isinstance(witnesses, list) or not witnesses:
        return False
    try:
        payload = _corroboration_payload(receipt)
        key = pubkey_from_did(cp)
    except (ValueError, TypeError, RecursionError, OverflowError):
        return False
    for entry in witnesses:
        if not isinstance(entry, dict) or _witness_did(entry) != cp:
            continue
        signature = entry.get("signature")
        if not isinstance(signature, str) or len(signature) > _MAX_SIGNATURE_CHARS:
            continue
        try:
            verify_ed25519(key, b64decode_canonical(signature), payload)
            return True
        except (InvalidSignature, ValueError, TypeError, binascii.Error):
            continue
    return False


def cosign_receipt(
    receipt: dict[str, Any], *, signing_key_bytes: bytes, witness_did: str | None = None
) -> dict[str, Any]:
    """Produce a counterparty co-signature for ``receipt`` (VRP 0.3 §A): the
    ``{"witness_did", "signature"}`` entry to append to ``evidence.witness_signatures``.
    The signer SHOULD be the receipt's ``counterparty_did``; ``witness_did`` defaults
    to the signer's ``did:key``. Deterministic, so the bytes the counterparty signs
    are byte-identical to what :func:`is_corroborated` verifies — and independent of
    how the receipt reached the counterparty.

    **This is the bare signing step and checks nothing.** It signs whatever object
    it is given: it does not verify the receipt, does not check that the signer is
    the named counterparty, and records nothing. A co-signature says "I am the
    other party and this happened as described", so an agent answering another
    agent uses :func:`sm_arp.witness_receipt`, which does those checks first
    (``cosign.md`` §2). Call this directly only on a receipt already checked."""
    sk = Ed25519PrivateKey.from_private_bytes(signing_key_bytes)
    did = witness_did or did_from_sk(signing_key_bytes)
    signature = sk.sign(_corroboration_payload(receipt))
    return {"witness_did": did, "signature": base64.b64encode(signature).decode("ascii")}


# ── VRP 0.3 §B — collusion severance ─────────────────────────────────
#
# Corroboration alone is gameable: a set of distinct-but-colluding dids can
# co-sign each other's receipts. 0.3 voids corroborations from collusion
# structure. Build the directed corroboration graph (issuer -> counterparty over
# corroborated, valid receipts), take its strongly-connected components, treat the
# largest as the honest anchor, and SEVER any other component that is isolated from
# the anchor (no cross-traffic) AND is either a dense ring (size >= 3, density
# >= 0.8) or a mutual-only pair. Recomputable offline from the receipts + did:keys.


def _corroboration_graph(
    receipts: Sequence[dict[str, Any]], *, is_valid: IsValid
) -> dict[str, dict[str, int]]:
    """Directed graph over corroborated, ARP-valid receipts: issuer -> counterparty."""
    graph: dict[str, dict[str, int]] = {}
    for r in receipts:
        if not is_valid(r) or not is_corroborated(r):
            continue
        a, b = r.get("issuer_did", ""), _counterparty(r) or ""
        graph.setdefault(a, {})
        graph.setdefault(b, {})
        graph[a][b] = graph[a].get(b, 0) + 1
    return graph


def _sccs(graph: dict[str, dict[str, int]]) -> list[list[str]]:
    """Tarjan strongly-connected components, deterministic; largest first.

    Iterative, with an explicit stack: a ledger is sender data, and a recursive
    walk raised ``RecursionError`` on a corroboration path longer than Python's
    recursion limit (about 1,000 dids).
    """
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    comps: list[list[str]] = []
    counter = 0

    for root in sorted(graph):
        if root in index:
            continue
        index[root] = low[root] = counter
        counter += 1
        stack.append(root)
        on_stack.add(root)
        work: list[tuple[str, list[str], int]] = [(root, sorted(graph.get(root, {})), 0)]
        while work:
            v, succ, i = work[-1]
            if i < len(succ):
                work[-1] = (v, succ, i + 1)
                w = succ[i]
                if w not in index:
                    index[w] = low[w] = counter
                    counter += 1
                    stack.append(w)
                    on_stack.add(w)
                    work.append((w, sorted(graph.get(w, {})), 0))
                elif w in on_stack:
                    low[v] = min(low[v], index[w])
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[v])
            if low[v] == index[v]:
                comp: list[str] = []
                while True:
                    w = stack.pop()
                    on_stack.discard(w)
                    comp.append(w)
                    if w == v:
                        break
                comps.append(sorted(comp))
    return sorted(comps, key=lambda c: (-len(c), c))


def _internal_density(graph: dict[str, dict[str, int]], members: set[str]) -> float:
    if len(members) < 2:
        return 0.0
    edges = sum(1 for a in members for b in graph.get(a, {}) if b in members and b != a)
    possible = len(members) * (len(members) - 1)
    return edges / possible if possible else 0.0


def _cross_edges(graph: dict[str, dict[str, int]], comp: set[str], other: set[str]) -> int:
    out = sum(1 for a in comp for b in graph.get(a, {}) if b in other)
    inc = sum(1 for a in other for b in graph.get(a, {}) if b in comp)
    return out + inc


def _severed_dids(graph: dict[str, dict[str, int]]) -> set[str]:
    """Dids in collusion structure ISOLATED from the honest anchor (VRP 0.3 §B):
    dense rings (size >= 3, density >= 0.8) AND mutual-only pairs (size 2)."""
    comps = _sccs(graph)
    if not comps:
        return set()
    anchor = set(comps[0])  # the largest SCC = the honest core
    severed: set[str] = set()
    for comp in comps[1:]:
        members = set(comp)
        if _cross_edges(graph, members, anchor) > 0:
            continue  # an honest agent transacted with it — not isolated
        if len(members) >= 3 and _internal_density(graph, members) >= 0.8:
            severed |= members
        elif len(members) == 2:
            a, b = comp
            if b in graph.get(a, {}) and a in graph.get(b, {}):  # mutual-only pair
                severed |= members
    return severed


def _effective_receipts(
    receipts: Sequence[dict[str, Any]], *, is_valid: IsValid
) -> list[dict[str, Any]]:
    """ARP-valid + corroborated + not touching a severed collusion component."""
    severed = _severed_dids(_corroboration_graph(receipts, is_valid=is_valid))
    out: list[dict[str, Any]] = []
    for r in receipts:
        if not is_valid(r) or not is_corroborated(r):
            continue
        if r.get("issuer_did") in severed or _counterparty(r) in severed:
            continue
        out.append(r)
    return out


# ── VRP 0.3 §C — 0.2 scoring (nanda-rep/0.2, sm-rep/0.2) ───────────────────────────────


def reputation_score_v2(
    receipts: Sequence[dict[str, Any]],
    *,
    is_valid: IsValid,
    weights: dict[str, float] = DEFAULT_CATEGORY_WEIGHTS,
) -> float:
    """0.2 score (``nanda-rep/0.2`` / ``sm-rep/0.2``, VRP 0.3 §C): category weights over
    GATED receipts — ARP-valid AND corroborated AND not collusion-severed. Uncorroborated/severed
    receipts earn zero (they still count toward :func:`validity_rate`)."""
    return sum(
        weights.get((r.get("action") or {}).get("category", ""), 0.0)
        for r in _effective_receipts(receipts, is_valid=is_valid)
    )


def corroboration_rate(receipts: Sequence[dict[str, Any]], *, is_valid: IsValid) -> float:
    """Share of ARP-valid receipts that are corroborated and not severed. 0.0 if none."""
    valid = [r for r in receipts if is_valid(r)]
    if not valid:
        return 0.0
    return len(_effective_receipts(receipts, is_valid=is_valid)) / len(valid)


# ── 0.3 scoring (sm-rep/0.3): the subject's own receipts, a pair counted once ──
#
# Two things the 0.2 method does not look at:
#
#   * whose a receipt is. 0.2 gives weight to every corroborated receipt in the list,
#     so a ledger about S that lists receipts issued by X for X scores them for S.
#   * the counterpart link. When both sides of one interaction record it, the
#     counterparty's receipt points at the original (``spec/arp/0.1/cosign.md`` §4).
#     Counted like any receipt it would double the interaction, and its edge
#     (counterparty -> issuer) next to the original's (issuer -> counterparty) makes
#     every honest pair look like two agents vouching for each other.


def _carries_counterpart_link(receipt: dict[str, Any]) -> bool:
    """True if the receipt's ``extensions`` has the counterpart key at all, whatever
    its value. A malformed link still marks the receipt as a counterpart: the key
    is inside the issuer's signature, so nobody else can add it, and reading a
    broken link as "not a counterpart" would let a receipt earn weight by breaking
    its own link."""
    extensions = receipt.get("extensions")
    return isinstance(extensions, dict) and _COUNTERPART_KEY in extensions


def _is_subjects(receipt: dict[str, Any], subject: object) -> bool:
    """True if ``subject`` is the receipt's ``issuer_did`` or its ``principal_did``:
    the agent that acted, or the one it acted for."""
    return (
        isinstance(subject, str)
        and bool(subject)
        and subject in (receipt.get("issuer_did"), receipt.get("principal_did"))
    )


def _effective_receipts_v3(
    receipts: Sequence[dict[str, Any]], *, subject: object, is_valid: IsValid
) -> tuple[list[dict[str, Any]], int]:
    """``(earning, eligible)`` under ``sm-rep/0.3``.

    ``eligible`` counts the receipts that could earn: ARP-valid, the subject's own
    (:func:`_is_subjects`), and not a counterpart. ``earning`` are those of them
    that are also corroborated and not severed.

    The collusion graph is built from every valid, corroborated receipt in the list
    that is not a counterpart, whoever issued it: other agents' receipts cannot
    earn here, but they are the traffic that shows who is connected to whom.
    """
    originals = [r for r in receipts if is_valid(r) and not _carries_counterpart_link(r)]
    corroborated = [r for r in originals if is_corroborated(r)]
    severed = _severed_dids(_corroboration_graph(corroborated, is_valid=lambda _r: True))
    backed = {id(r) for r in corroborated}
    eligible = [r for r in originals if _is_subjects(r, subject)]
    earning = [
        r
        for r in eligible
        if id(r) in backed
        and r.get("issuer_did") not in severed
        and _counterparty(r) not in severed
    ]
    return earning, len(eligible)


def reputation_score_v3(
    receipts: Sequence[dict[str, Any]],
    *,
    subject: object,
    is_valid: IsValid,
    weights: dict[str, float] = DEFAULT_CATEGORY_WEIGHTS,
) -> float:
    """0.3 score (``sm-rep/0.3``): category weights over the receipts that are
    ARP-valid, corroborated, not collusion-severed, **the subject's own** (it is
    their ``issuer_did`` or ``principal_did``) and **not a counterpart** (they do
    not carry the counterpart link). Everything else earns zero and still counts
    toward :func:`validity_rate`."""
    earning, _ = _effective_receipts_v3(receipts, subject=subject, is_valid=is_valid)
    return sum(weights.get((r.get("action") or {}).get("category", ""), 0.0) for r in earning)


def corroboration_rate_v3(
    receipts: Sequence[dict[str, Any]], *, subject: object, is_valid: IsValid
) -> float:
    """Under ``sm-rep/0.3``: of the receipts that could earn (ARP-valid, the
    subject's own, not a counterpart), the share that does (corroborated and not
    severed). 0.0 if none could."""
    earning, eligible = _effective_receipts_v3(receipts, subject=subject, is_valid=is_valid)
    return len(earning) / eligible if eligible else 0.0


# ── Agent-facts attestation (VRP 0.2 §A/§B) ──────────────────────────
#
# An authority (e.g. a chapter) signs a facts record so a resolver can establish,
# WITHOUT trusting any host, that this exact standing was vouched for, for this exact
# identity, over this exact ledger. The signature covers a digest of the whole record
# (identity + verifiable_receipts facet), so neither can be swapped under it. Verifying
# the attestation (§B) is separate from recomputing the ledger (``verify_ledger``); the
# caller decides whether it trusts ``attested_by``.


def facts_digest(facts_record: dict[str, Any]) -> str:
    """``"sha256:<hex>"`` over the facts record with its ``attestation`` member
    removed (RFC 8785 / JCS). Covers identity + the verifiable_receipts facet in one
    commitment, so neither can be swapped under the authority's signature."""
    record = {k: v for k, v in facts_record.items() if k != "attestation"}
    return "sha256:" + hashlib.sha256(jcs.canonicalize(record)).hexdigest()


def _attestation_claim(
    *,
    attested_by: str,
    subject: Any,
    digest: str,
    ledger_uri: str | None,
    root: str | None,
    lifecycle: str,
    version: int,
    as_of: str,
) -> dict[str, Any]:
    """The signed claim, sans signature. ``ledger_uri``/``behavioral_merkle_root`` are
    present iff the record carries a facet."""
    claim: dict[str, Any] = {
        "attested_by": attested_by,
        "subject": subject,
        "facts_digest": digest,
        "lifecycle": lifecycle,
        "revoked": lifecycle == "revoked",
        "version": version,
        "as_of": as_of,
    }
    if ledger_uri is not None:
        claim["ledger_uri"] = ledger_uri
    if root is not None:
        claim["behavioral_merkle_root"] = root
    return claim


def build_attestation(
    *,
    facts_record: dict[str, Any],
    signing_key_bytes: bytes,
    as_of: str,
    version: int = 1,
    lifecycle: str = "active",
    attested_by: str | None = None,
) -> dict[str, Any]:
    """Sign an agent-facts attestation over ``facts_record`` (VRP 0.2 §A).

    The authority's Ed25519 ``signing_key_bytes`` signs the JCS bytes of the claim
    (sans signature). Returns the attestation object (claim + ``signature``) to attach
    to the facts record as its ``attestation`` member. ``attested_by`` defaults to the
    did:key derived from the signing key."""
    if lifecycle not in LIFECYCLE_STATES:
        raise ValueError(f"lifecycle must be one of {LIFECYCLE_STATES}")
    sk = Ed25519PrivateKey.from_private_bytes(signing_key_bytes)
    pubkey = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    facet = facts_record.get("verifiable_receipts") or {}
    claim = _attestation_claim(
        attested_by=attested_by or did_key_from_pubkey(pubkey),
        subject=facts_record.get("id"),
        digest=facts_digest(facts_record),
        ledger_uri=facet.get("ledger_uri"),
        root=facet.get("behavioral_merkle_root"),
        lifecycle=lifecycle,
        version=version,
        as_of=as_of,
    )
    signature = sk.sign(jcs.canonicalize(claim))
    return {**claim, "signature": base64.b64encode(signature).decode("ascii")}


@dataclass
class AttestationVerification:
    ok: bool
    # accepted | no_claim | attestation_missing | attestation_invalid |
    # facts_digest_mismatch | subject_mismatch | facet_binding_mismatch |
    # revoked | stale_attestation
    stage: str
    detail: str

    @classmethod
    def accepted(cls) -> AttestationVerification:
        return cls(True, "accepted", "attestation binds this standing to this identity")


def verify_attestation(
    facts_record: dict[str, Any],
    *,
    min_version: int | None = None,
) -> AttestationVerification:
    """Verify the agent-facts attestation on ``facts_record`` (VRP 0.2 §B steps 1-7).

    Establishes that the standing was vouched for, by ``attested_by``, for this exact
    agent identity, over this exact ledger — without trusting any host. Does NOT fetch
    or recompute the ledger itself (that is :func:`verify_ledger`, §B step 8). The
    caller decides whether it trusts ``attested_by``."""
    if not isinstance(facts_record, dict):
        return AttestationVerification(
            False, "attestation_invalid", "facts record is not an object"
        )
    facet = facts_record.get("verifiable_receipts")
    att = facts_record.get("attestation")

    # §B.1 — a facet that asserts standing must carry an attestation.
    if att is None:
        if facet is None:
            return AttestationVerification(True, "no_claim", "record asserts no standing")
        return AttestationVerification(False, "attestation_missing", "facet without attestation")

    if not isinstance(att, dict) or (facet is not None and not isinstance(facet, dict)):
        return AttestationVerification(
            False, "attestation_invalid", "attestation or facet is not an object"
        )

    # §B.2 — signature over the claim (sans signature) under attested_by.
    claim = {k: v for k, v in att.items() if k != "signature"}
    try:
        signature = att.get("signature")
        if not isinstance(signature, str) or len(signature) > _MAX_SIGNATURE_CHARS:
            raise ValueError("signature is not a base64 Ed25519 signature")
        pubkey = pubkey_from_did_key(str(att.get("attested_by", "")))
        verify_ed25519(
            Ed25519PublicKey.from_public_bytes(pubkey),
            b64decode_canonical(signature),
            jcs.canonicalize(claim),
        )
    except (InvalidSignature, ValueError, TypeError, binascii.Error, RecursionError, OverflowError):
        return AttestationVerification(False, "attestation_invalid", "signature does not verify")

    # The signed claim's lifecycle and version must be values build_attestation
    # can produce: an unknown lifecycle is not "active", and a version that is not
    # an integer (1.9, "2", true) cannot be compared against a floor.
    if claim.get("lifecycle") not in LIFECYCLE_STATES:
        return AttestationVerification(
            False, "attestation_invalid", f"unknown lifecycle {claim.get('lifecycle')!r}"
        )
    version = claim.get("version")
    if isinstance(version, bool) or not isinstance(version, int):
        return AttestationVerification(False, "attestation_invalid", "version is not an integer")

    # revoked/lifecycle internal consistency (both are inside the signed claim).
    if bool(claim.get("revoked")) != (claim.get("lifecycle") == "revoked"):
        return AttestationVerification(
            False, "attestation_invalid", "revoked/lifecycle inconsistent"
        )

    # §B.3 — facts digest still matches the record (metadata not altered post-sign).
    if claim.get("facts_digest") != facts_digest(facts_record):
        return AttestationVerification(
            False, "facts_digest_mismatch", "facts record altered after signing"
        )

    # §B.4 — subject is this record's identity.
    if claim.get("subject") != facts_record.get("id"):
        return AttestationVerification(False, "subject_mismatch", "claim subject != record id")

    # §B.5 — the claim's ledger pointer + root match the published facet.
    if facet is not None and (
        claim.get("ledger_uri") != facet.get("ledger_uri")
        or claim.get("behavioral_merkle_root") != facet.get("behavioral_merkle_root")
    ):
        return AttestationVerification(
            False, "facet_binding_mismatch", "claim facet != published facet"
        )

    # §B.6 — lifecycle gate.
    if claim.get("lifecycle") == "revoked":
        return AttestationVerification(False, "revoked", "subject is revoked")

    # §B.7 — freshness / monotonic version (caller supplies the floor it has seen).
    if min_version is not None and version < min_version:
        return AttestationVerification(
            False, "stale_attestation", "version below the floor seen for subject"
        )

    return AttestationVerification.accepted()


__all__ = [
    "DEFAULT_CATEGORY_WEIGHTS",
    "KNOWN_SCORING_METHODS",
    "LEDGER_MEDIA_TYPE",
    "LEDGER_MEDIA_TYPES",
    "LEGACY_LEDGER_MEDIA_TYPE",
    "LEGACY_SCORING_METHOD",
    "LEGACY_SCORING_METHOD_V2",
    "LIFECYCLE_STATES",
    "NEUTRAL_LEDGER_MEDIA_TYPE",
    "NEUTRAL_SCORING_METHOD",
    "NEUTRAL_SCORING_METHOD_V2",
    "SCORING_METHOD",
    "SCORING_METHOD_ALIASES",
    "SCORING_METHOD_V2",
    "SCORING_METHOD_V3",
    "AttestationVerification",
    "LedgerVerification",
    "behavioral_merkle_root",
    "build_attestation",
    "build_ledger",
    "canonical_scoring_method",
    "corroboration_rate",
    "corroboration_rate_v3",
    "cosign_receipt",
    "did_key_from_pubkey",
    "facet_from_ledger",
    "facts_digest",
    "is_corroborated",
    "is_corroborated_method",
    "is_known_scoring_method",
    "is_ledger_media_type",
    "is_pair_aware_method",
    "pubkey_from_did_key",
    "publishes_corroboration_rate",
    "reputation_score",
    "reputation_score_v2",
    "reputation_score_v3",
    "validity_rate",
    "verify_attestation",
    "verify_ledger",
]
