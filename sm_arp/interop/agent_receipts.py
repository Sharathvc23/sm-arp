"""Offline Agent Receipts v0.7.0 schema/signature and optional grant verification."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.resources import files
from typing import Any, cast

import jcs
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator, FormatChecker

from ..bounded_json import loads, snapshot
from ..identity import ed25519_key_problem

FORMAT = "agent-receipts"
VERSION = "0.7.0"
CANONICALIZATION = "rfc8785/full-receipt"
GrantResolver = Callable[[str, str], Mapping[str, Any] | None]
KeyBindings = Mapping[tuple[str, str], bytes]


def _time(value: Any) -> int:
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}"
        r"(?:\.[0-9]+)?(?:[Zz]|[+-][0-9]{2}:[0-9]{2})",
        value,
    ):
        raise ValueError("invalid_time")
    dt = datetime.fromisoformat(value.upper().replace("Z", "+00:00"))
    delta = dt.astimezone(UTC) - datetime(1970, 1, 1, tzinfo=UTC)
    return delta.days * 86_400_000 + delta.seconds * 1000 + delta.microseconds // 1000


_FORMATS = FormatChecker()


def _date_time(value: Any) -> bool:
    _time(value)
    return True


_FORMATS.checks("date-time", raises=(ValueError, OverflowError))(_date_time)
_SCHEMA = json.loads(files("sm_arp").joinpath("schemas/agent-receipts-upstream.json").read_text())
_VALIDATOR = Draft202012Validator(_SCHEMA, format_checker=_FORMATS)


def canonical(receipt: Mapping[str, Any], *, include_proof: bool) -> bytes:
    r = snapshot(receipt, allow_floats=True)
    if not include_proof:
        r.pop("proof", None)
    return cast(bytes, jcs.canonicalize(r))


def reference(receipt: Mapping[str, Any]) -> dict[str, str]:
    r = snapshot(receipt, allow_floats=True)
    if r.get("version") != VERSION or not _VALIDATOR.is_valid(r):
        raise ValueError("unsupported_or_malformed_receipt")
    return {
        "format": FORMAT,
        "version": VERSION,
        "canonicalization": CANONICALIZATION,
        "digest": "sha256:" + hashlib.sha256(canonical(r, include_proof=True)).hexdigest(),
        "issuer": r["issuer"]["id"],
        "receipt_id": r["id"],
        "relationship": "supporting_evidence",
    }


@dataclass(frozen=True)
class ExternalResult:
    ok: bool
    reason: str
    signature: str = "not_checked"
    authority: str = "not_checked"
    chain: str = "not_checked"
    timestamp: str = "issuer_asserted"
    custody: str = "not_checked"


def _authority(receipt: dict[str, Any], resolver: GrantResolver, skew_ms: int) -> str:
    subject = receipt["credentialSubject"]
    auth = subject.get("authorization", {})
    ref = auth.get("grant_ref")
    if not isinstance(ref, str) or not ref:
        return "UNGROUNDED_PRINCIPAL"
    try:
        grant = resolver(ref, subject["principal"]["id"])
        if grant is None:
            return "UNGROUNDED_PRINCIPAL"
        grant = snapshot(dict(grant))
        if not all(isinstance(grant.get(k), str) and grant[k] for k in ("subject", "issuer")):
            return "UNGROUNDED_PRINCIPAL"
        scopes = grant.get("scopes")
        if (
            not isinstance(scopes, list)
            or not scopes
            or not all(isinstance(s, str) and s for s in scopes)
        ):
            return "UNGROUNDED_PRINCIPAL"
        revocation = grant.get("revocation")
        if revocation not in ("not_revoked", "revoked", "unknown"):
            return "UNGROUNDED_PRINCIPAL"
        start = _time(grant["valid_from"])
        expiry = _time(grant["expires_at"]) if "expires_at" in grant else None
        revoked = _time(grant["revoked_at"]) if "revoked_at" in grant else None
        if (expiry is not None and expiry <= start) or (
            revoked is not None and revocation != "revoked"
        ):
            return "UNGROUNDED_PRINCIPAL"
        if grant["subject"] != subject["principal"]["id"]:
            return "PRINCIPAL_GRANT_MISMATCH"
        at = _time(subject["action"]["timestamp"])
        ends = [x for x in (expiry, revoked) if x is not None]
        end = min(ends) if ends else None
        low, high = at - skew_ms, at + skew_ms
        if (end is not None and (end <= start or low >= end)) or high < start:
            return "GRANT_NOT_VALID_AT_ACTION_TIME"
        if low < start or (end is not None and high >= end):
            return "GRANT_VALIDITY_UNRESOLVED"
        if revocation == "unknown" or (revocation == "revoked" and revoked is None):
            return "GRANT_VALIDITY_UNRESOLVED"
        if not set(auth["scopes"]) <= set(scopes):
            return "GRANT_SCOPE_EXCEEDED"
        return "valid_at_claimed_time"
    except Exception:
        # Resolver exceptions are an unresolved authority check, never permission.
        return "UNGROUNDED_PRINCIPAL"


def verify_external(
    receipt: Any,
    *,
    keys: KeyBindings,
    expected: Mapping[str, str] | None = None,
    grant_resolver: GrantResolver | None = None,
    require_authority: bool = False,
    clock_skew_ms: int = 0,
) -> ExternalResult:
    """Verify a bounded subset; unsupported timestamp/rotation/delegation evidence fails."""
    if type(clock_skew_ms) is not int or not 0 <= clock_skew_ms <= 86_400_000:
        return ExternalResult(False, "invalid_clock_skew")
    if not isinstance(require_authority, bool):
        return ExternalResult(False, "invalid_authority_policy")
    try:
        r = (
            loads(receipt, allow_floats=True)
            if isinstance(receipt, str | bytes)
            else snapshot(receipt, allow_floats=True)
        )
        if not isinstance(r, dict) or r.get("version") != VERSION:
            return ExternalResult(False, "unsupported_version")
        if not _VALIDATOR.is_valid(r):
            return ExternalResult(False, "malformed_receipt")
        if r["@context"] != [
            "https://www.w3.org/ns/credentials/v2",
            "https://agentreceipts.ai/context/v4",
        ]:
            return ExternalResult(False, "unsupported_context")
        subject, proof = r["credentialSubject"], r["proof"]
        if not re.fullmatch(r"urn:receipt:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", r["id"]):
            return ExternalResult(False, "malformed_receipt")
        if not re.fullmatch(
            r"act_[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", subject["action"]["id"]
        ):
            return ExternalResult(False, "malformed_receipt")
        if expected is not None and dict(expected) != reference(r):
            return ExternalResult(False, "reference_mismatch")
        issuer, method = r["issuer"]["id"], proof["verificationMethod"]
        key = keys.get((issuer, method))
        if not isinstance(key, bytes) or len(key) != 32 or ed25519_key_problem(key) is not None:
            return ExternalResult(False, "untrusted_key")
        encoded = proof["proofValue"]
        if not re.fullmatch(r"u[A-Za-z0-9_-]{86}", encoded):
            return ExternalResult(False, "invalid_signature")
        signature = base64.urlsafe_b64decode(encoded[1:] + "==")
        if "u" + base64.urlsafe_b64encode(signature).decode().rstrip("=") != encoded:
            return ExternalResult(False, "invalid_signature")
        Ed25519PublicKey.from_public_bytes(key).verify(signature, canonical(r, include_proof=False))
        if "trusted_timestamp" in subject["action"]:
            return ExternalResult(False, "unsupported_timestamp", "verified")
        if "keyRotation" in subject:
            return ExternalResult(False, "unsupported_key_rotation", "verified")
        if "delegation" in subject:
            return ExternalResult(False, "unsupported_delegation", "verified")
        authority = "not_checked"
        applies = require_authority or subject["action"]["risk_level"] in ("high", "critical")
        if require_authority and grant_resolver is None:
            return ExternalResult(False, "authority_required", "verified")
        if grant_resolver is not None and applies:
            authority = _authority(r, grant_resolver, clock_skew_ms)
            if authority != "valid_at_claimed_time":
                return ExternalResult(False, authority, "verified", authority)
        elif grant_resolver is not None:
            authority = "not_applicable"
        return ExternalResult(True, "schema_and_signature_verified", "verified", authority)
    except InvalidSignature:
        return ExternalResult(False, "invalid_signature")
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        return ExternalResult(False, "malformed_receipt")
