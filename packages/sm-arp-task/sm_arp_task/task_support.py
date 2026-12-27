"""Helpers shared by the task-acceptance profiles, not by the receipt core.

Strict RFC 3339 parsing and the list of public reason codes. Receipt
verification does not use them; they are kept apart so that the task profiles
can move to their own package (``sm-arp-task``) without touching the core.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from sm_arp import identity as _identity
from sm_arp.timestamps import in_utc_range


def verify_ed25519(key: Ed25519PublicKey, signature: bytes, data: bytes) -> None:
    """Verify an Ed25519 signature by the rule of spec §6.3, as the receipt core
    and the Node SDKs do: the key and R are points not of small order, S < L,
    then the equation. Raises ``cryptography.exceptions.InvalidSignature``.

    sm-arp 0.9.0, which this package still accepts, has no such check; with it
    the plain check is used, which accepts an R of small order (a signer with a
    zero nonce writes one). Drop the fallback once this package requires a core
    that has ``sm_arp.identity.verify_ed25519``."""
    rule = getattr(_identity, "verify_ed25519", None)
    if rule is None:
        key.verify(signature, data)
    else:
        rule(key, signature, data)


# A parser, callback, or remote feed can raise ValueError with arbitrary text.
# Its spelling alone cannot establish that the text is one of our public codes.
# Keep this list explicit so new verifier errors need a deliberate API decision.
_KNOWN_REASON_CODES = (
    frozenset(
        [
            "acceptance_contradiction",
            "agreement_parties",
            "agreement_unconfirmed",
            "bundle_limit",
            "bundle_not_registered",
            "category_mismatch",
            "checkpoint_projection_mismatch",
            "checkpoint_regression",
            "checkpoint_unavailable",
            "concurrent_sync",
            "conflicting_evaluations",
            "consistent_checkpoints",
            "criteria_mismatch",
            "criterion_results_mismatch",
            "decision_binding",
            "decision_conflict",
            "decision_parties",
            "decision_requires_held_pins",
            "decision_time_order",
            "delegated_signer_requires_grant",
            "delivery_binding",
            "delivery_conflict",
            "delivery_deadline",
            "delivery_not_found",
            "delivery_parties",
            "delivery_time_order",
            "dispute_binding",
            "dispute_parties",
            "dispute_time_order",
            "duplicate_artifact",
            "duplicate_criterion",
            "duplicate_foreign_receipt",
            "duplicate_grant",
            "duplicate_json_key",
            "duplicate_task_record",
            "empty_log",
            "empty_partial_acceptance",
            "evaluation_before_delivery",
            "evaluation_binding",
            "event_too_large",
            "evidence_digest_mismatch",
            "feed_http_error",
            "feed_redirect_refused",
            "feed_requires_loopback",
            "feed_response_too_large",
            "feed_unavailable",
            "foreign_evidence_missing",
            "foreign_evidence_required",
            "fork_detected",
            "forked_monitor",
            "future_checkpoint",
            "future_evaluation",
            "grant_time_order",
            "incomplete_event_log",
            "inconsistent_history",
            "insecure_status_feed",
            "invalid_accepted_artifacts",
            "invalid_age_window",
            "invalid_bundle",
            "invalid_check_time",
            "invalid_checkpoint",
            "invalid_checkpoint_window",
            "invalid_conflict_evidence",
            "invalid_did",
            "invalid_digest",
            "invalid_evaluation",
            "invalid_evaluation_result",
            "invalid_evaluation_signature",
            "invalid_evaluations",
            "invalid_evaluator_policy",
            "invalid_event",
            "invalid_event_page",
            "invalid_event_range",
            "invalid_evidence_digests",
            "invalid_feed_config",
            "invalid_feed_token",
            "invalid_foreign_policy",
            "invalid_grant",
            "invalid_inclusion_deadline",
            "invalid_inclusion_proof",
            "invalid_interval",
            "invalid_json",
            "invalid_json_object",
            "invalid_monitor",
            "invalid_monitor_signature",
            "invalid_monitor_threshold",
            "invalid_monitors",
            "invalid_profile",
            "invalid_proof",
            "invalid_proof_index",
            "invalid_registration",
            "invalid_request",
            "invalid_result",
            "invalid_seed_file",
            "invalid_stored_attestation",
            "invalid_stored_conflict",
            "invalid_stored_publication",
            "invalid_time",
            "invalid_token_file",
            "invalid_view",
            "json_limit",
            "missing_grant",
            "missing_result_evidence",
            "monitor_database_unavailable",
            "monitor_identity_mismatch",
            "monitor_is_log",
            "monitor_log_identity_mismatch",
            "monitor_storage_corrupt",
            "monitor_storage_gap",
            "monitor_wal_unavailable",
            "non_finite_number",
            "not_a_party",
            "not_json",
            "omitted_registered_record",
            "outcome_mismatch",
            "parties_must_differ",
            "peer_checkpoint_unavailable",
            "peer_feed_required",
            "peer_history_required",
            "peer_token_file_required",
            "policy_not_pinned",
            "publication_conflict",
            "publication_directory_permissions",
            "publication_requires_posix",
            "receipt_conflict",
            "receipt_freshness",
            "rejection_contradiction",
            "revision_gap",
            "revision_link",
            "secret_file_permissions",
            "stale_checkpoint",
            "status_acknowledgment_mismatch",
            "status_bundle_mismatch",
            "status_checkpoint_projection",
            "status_checkpoint_regression",
            "status_checkpoint_signature",
            "status_latest_mismatch",
            "status_log_identity_mismatch",
            "status_storage_corrupt",
            "status_storage_gap",
            "status_wal_unavailable",
            "task_not_registered",
            "unknown_criterion",
            "unknown_endpoint",
            "unknown_result_evidence",
            "unreferenced_foreign_receipt",
            "unsafe_integer",
            "unsupported_bundle",
            "unsupported_number",
            "unsupported_or_malformed_receipt",
            "unsupported_policy",
            "unsupported_verification_option",
            "untrusted_checkpoint",
            "untrusted_evaluator",
            "untrusted_previous_checkpoint",
            "unauthorized",
            "wrong_agreement",
            "wrong_agreement_kind",
            "wrong_decision_signer",
            "wrong_provider",
            "wrong_record_kind",
        ]
    )
    | frozenset(
        "receipt_" + stage
        for stage in (
            "structure",
            "signature",
            "authority_chain",
            "hash_chain",
            "freshness",
            "reversal",
            "pq_signature",
        )
    )
    | frozenset(
        "foreign_" + reason
        for reason in (
            "authority_required",
            "invalid_authority_policy",
            "invalid_clock_skew",
            "invalid_signature",
            "malformed_receipt",
            "reference_mismatch",
            "unsupported_context",
            "unsupported_delegation",
            "unsupported_key_rotation",
            "unsupported_timestamp",
            "unsupported_version",
            "untrusted_key",
            "UNGROUNDED_PRINCIPAL",
            "PRINCIPAL_GRANT_MISMATCH",
            "GRANT_NOT_VALID_AT_ACTION_TIME",
            "GRANT_VALIDITY_UNRESOLVED",
            "GRANT_SCOPE_EXCEEDED",
        )
    )
)


def reason_code(exc: BaseException, fallback: str) -> str:
    """Return a known verifier code, or ``fallback``.

    A decoder can raise ``ValueError`` with a single word copied from input.
    Checking the spelling alone would expose it as a reason.
    """
    return code_text(str(exc), fallback) if isinstance(exc, ValueError) else fallback


def code_text(value: Any, fallback: str) -> str:
    """Return an explicitly known reason code, or ``fallback``.

    For text that arrives from somewhere else, such as an error body a remote
    feed returned, before it is stored or reported as this process's reason.
    """
    return value if isinstance(value, str) and value in _KNOWN_REASON_CODES else fallback


def rfc3339(value: Any, *, allow_lowercase: bool = False) -> datetime:
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}"
        r"(?:\.[0-9]+)?(?:[Zz]|[+-][0-9]{2}:[0-9]{2})",
        value,
    ):
        raise ValueError("invalid_time")
    if not allow_lowercase and ("t" in value or "z" in value):
        raise ValueError("invalid_time")
    if value[-1] not in "Zz" and (int(value[-5:-3]) >= 24 or int(value[-2:]) >= 60):
        raise ValueError("invalid_time")
    try:
        parsed = datetime.fromisoformat(value.upper().replace("Z", "+00:00"))
    except ValueError:
        # No such calendar date or clock time. The message would quote the input.
        raise ValueError("invalid_time") from None
    if not in_utc_range(parsed):
        raise ValueError("invalid_time")
    return parsed
