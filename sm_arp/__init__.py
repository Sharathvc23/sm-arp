"""sm-arp — the Agency Receipt Protocol, as a consumable library.

One canonical implementation of building, signing, and verifying ARP receipts
(``arp/0.1`` and ``arp/0.2``), plus a SQLite receipt log. Every runtime imports this rather than
vendoring its own copy, so the receipt envelope cannot drift between an issuer
(server side / Issuer Log) and a principal's agent (client side / Agency Log)
— drift is exactly what the conformance suite exists to catch.

    from sm_arp import Identity, build_action, issue_receipt, verify_receipt, IssuerLog

    me = Identity.generate()
    r = issue_receipt(me, principal_did=me.did,
                      action=build_action(category="data_shared", human_summary="…"))
    assert verify_receipt(r).ok
    IssuerLog("log.sqlite").append(r)

Receipts are signed with Ed25519. With the ``pq`` extra (``pip install
'sm-arp[pq]'``) a receipt can also carry an ML-DSA (FIPS 204) signature:
``issue_receipt(..., pq_signer=...)`` adds it, and ``verify_receipt(...,
pq_policy=...)`` says what a verifier requires of it. A hybrid receipt is still a
valid ``arp/0.1`` receipt for every existing verifier. ``pq_policy="pq-required"``
needs an ML-DSA key the verifier trusts for the receipt's issuer
(``pq_key_resolver(issuer_did, alg, kid)`` or a pin in ``pq_binding_store``); the
key a receipt carries itself is not one, and neither is a key the verifier holds
for some other issuer. See ``spec/arp/0.1/pq-signatures.md``.

``issue_receipt`` writes ``arp/0.1`` unless given ``version="arp/0.2"``.
``verify_receipt`` accepts both. ``arp/0.2`` has the same receipt and two
mandatory rules: a grant or revocation is issued by its principal, and an action
in a high-stakes category needs a grant the verifier holds. See
``spec/arp/0.2/spec.md``.
"""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError as _PackageNotFoundError
from importlib.metadata import version as _dist_version

from .cosign import (
    COSIGN_CAPABILITY,
    COSIGN_METHOD,
    COSIGN_REASONS,
    COSIGN_REQUEST_TYPE,
    COSIGN_RESPONSE_TYPE,
    COUNTERPART_CATEGORIES,
    COUNTERPART_KEY,
    MAX_CARRIED_GRANTS,
    CosignOutcome,
    CosignResult,
    answer_cosign_request,
    apply_cosign_response,
    attach_witness,
    carried_grants,
    cosign_request,
    counterpart_link,
    counterpart_of,
    is_counterpart,
    issue_counterpart,
    verify_counterpart,
    witness_receipt,
)
from .identity import Identity, did_from_sk, ed25519_key_problem, gen_key, pubkey_from_did
from .pq import (
    PQ_EXTENSION_KEY,
    PQ_ISSUER_AWARE_ATTR,
    PQ_ISSUER_AWARE_MARKER,
    PQ_KEY_SOURCES,
    PQ_POLICIES,
    PQ_PROFILE,
    PQKeyNotEnrolledError,
    PQKeyResolver,
    PQUnavailableError,
    is_issuer_aware,
    pq_available,
    pq_issuer_key_resolver,
)
from .receipts import (
    ARP_VERSION,
    ARP_VERSION_0_2,
    AUTHORITY_CATEGORIES,
    DEFAULT_MAX_SKEW_SECONDS,
    HIGH_STAKES_CATEGORIES,
    KNOWN_CATEGORIES,
    KNOWN_TOP_LEVEL_MEMBERS,
    OUTCOMES,
    SUPPORTED_VERSIONS,
    VERIFIER_MODES,
    PQDependency,
    VerifyResult,
    b64decode_canonical,
    build_action,
    canonical_bytes,
    chain_link,
    dat_digest,
    dat_grant_payload,
    detach_witnesses,
    issue_receipt,
    new_receipt_id,
    now_iso,
    pq_signing_input,
    receipt_hash,
    render,
    verify_authority_chain,
    verify_direct_grant,
    verify_freshness,
    verify_hash_chain,
    verify_receipt,
    verify_reversal,
    verify_signature,
)
from .store import AgencyLog, AppendRefused, IssuerLog, ReceiptLog

# Derived from installed distribution metadata, never hand-maintained.
#
# sm-arp previously exported no ``__version__`` at all, which is worse than a
# wrong one: ``getattr(sm_arp, "__version__", default)`` silently returns the
# CALLER's fallback, so a consumer's defensive version check reports whatever it
# guessed and looks like it succeeded. sm-arp is the most depended-on package in
# the org, so that silence propagated furthest.
#
# A literal would be a second copy of pyproject's ``version`` with nothing
# comparing them — the shape that shipped sm-provision 0.1.0 as "0.0.1" and
# sm-authority 0.1.0 as "0.0.1". Deriving it makes pyproject the single declared
# source and the installed wheel unable to misreport itself.
try:  # pragma: no cover - trivial branch, both sides asserted in tests
    __version__ = _dist_version("sm-arp")
except _PackageNotFoundError:  # running from a source tree, not installed
    __version__ = "0.0.0.dev0"

__all__ = [
    "ARP_VERSION",
    "ARP_VERSION_0_2",
    "AUTHORITY_CATEGORIES",
    "COSIGN_CAPABILITY",
    "COSIGN_METHOD",
    "COSIGN_REASONS",
    "COSIGN_REQUEST_TYPE",
    "COSIGN_RESPONSE_TYPE",
    "COUNTERPART_CATEGORIES",
    "COUNTERPART_KEY",
    "DEFAULT_MAX_SKEW_SECONDS",
    "HIGH_STAKES_CATEGORIES",
    "KNOWN_CATEGORIES",
    "KNOWN_TOP_LEVEL_MEMBERS",
    "MAX_CARRIED_GRANTS",
    "OUTCOMES",
    "PQ_EXTENSION_KEY",
    "PQ_ISSUER_AWARE_ATTR",
    "PQ_ISSUER_AWARE_MARKER",
    "PQ_KEY_SOURCES",
    "PQ_POLICIES",
    "PQ_PROFILE",
    "SUPPORTED_VERSIONS",
    "VERIFIER_MODES",
    "AgencyLog",
    "AppendRefused",
    "CosignOutcome",
    "CosignResult",
    "Identity",
    "IssuerLog",
    "PQDependency",
    "PQKeyNotEnrolledError",
    "PQKeyResolver",
    "PQUnavailableError",
    "ReceiptLog",
    "VerifyResult",
    "__version__",
    "answer_cosign_request",
    "apply_cosign_response",
    "attach_witness",
    "b64decode_canonical",
    "build_action",
    "canonical_bytes",
    "carried_grants",
    "chain_link",
    "cosign_request",
    "counterpart_link",
    "counterpart_of",
    "dat_digest",
    "dat_grant_payload",
    "detach_witnesses",
    "did_from_sk",
    "ed25519_key_problem",
    "gen_key",
    "is_counterpart",
    "is_issuer_aware",
    "issue_counterpart",
    "issue_receipt",
    "new_receipt_id",
    "now_iso",
    "pq_available",
    "pq_issuer_key_resolver",
    "pq_signing_input",
    "pubkey_from_did",
    "receipt_hash",
    "render",
    "verify_authority_chain",
    "verify_counterpart",
    "verify_direct_grant",
    "verify_freshness",
    "verify_hash_chain",
    "verify_receipt",
    "verify_reversal",
    "verify_signature",
    "witness_receipt",
]

from .identity import Signer
from .task_acceptance import (
    ExchangeResult,
    artifact,
    create_agreement,
    criteria_digest,
    digest,
    export_bundle,
    issue_decision,
    issue_dispute,
    record_delivery,
    verify_exchange,
)
from .task_status_feed import (
    SqliteTaskMonitorFeed,
    SqliteTaskStatusFeed,
    StatusFeedClient,
    status_feed_server,
)
from .task_status_monitor import TaskStatusMonitor, verify_status_conflict
from .task_status_publication import publish_status_evidence, verify_status_publication
from .task_status_registration import verify_registration, verify_registration_challenge
from .task_status_store import SqliteTaskStatusLog
from .task_store import TaskLog

__all__ += [
    "ExchangeResult",
    "Signer",
    "SqliteTaskMonitorFeed",
    "SqliteTaskStatusFeed",
    "SqliteTaskStatusLog",
    "StatusFeedClient",
    "TaskLog",
    "TaskStatusMonitor",
    "artifact",
    "create_agreement",
    "criteria_digest",
    "digest",
    "export_bundle",
    "issue_decision",
    "issue_dispute",
    "publish_status_evidence",
    "record_delivery",
    "status_feed_server",
    "verify_exchange",
    "verify_registration",
    "verify_registration_challenge",
    "verify_status_conflict",
    "verify_status_publication",
]
