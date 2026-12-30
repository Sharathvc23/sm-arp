"""ARP conformance harness, for ``arp/0.1`` and ``arp/0.2``.

Public entry points:

    verify_receipt(receipt: dict, *, mode: str = "strict", prior_receipts=None,
                   originals=None, now=None, max_skew_seconds=None,
                   grants=None, revocations=None,
                   pq_policy="auto", pq_key_resolver=None, pq_binding_store=None,
                   pq_trust_inline_pub=False, pq_pin_new=False) -> VerificationResult

Loads JSON Schemas with $ref resolution, validates the receipt envelope,
verifies the Ed25519 signature against canonicalized bytes, and then, each only
when the caller supplies the context it needs: ``issued_at`` freshness against a
reference instant (``now``, spec §3.3), a reversal's issuer against the original
it reverses (``originals``, spec §4.2), and the hash chain (``prior_receipts``,
spec §6.4; ``compute_chain_link(prior_receipt)`` gives the link).

The receipt's ``version`` selects the schema. An ``arp/0.2`` receipt is the same
envelope with two mandatory authority rules (``spec/arp/0.2/spec.md`` §3, §4),
checked with the ``grants`` and ``revocations`` the verifier holds. See
:func:`verify_authority`.

A receipt that carries post-quantum signatures (the optional profile in
``spec/arp/0.1/pq-signatures.md``) has them checked after the Ed25519 signature,
under ``pq_policy``. ``pq-required`` counts only a key the verifier trusts (its
``pq_key_resolver``, or a pin in ``pq_binding_store``), not the key a receipt
carries itself. The plain ``arp/0.1`` corpus carries no post-quantum signature,
so its run is the same under every policy. The profile's own vectors live in
``vectors/arp/0.1-pq-signatures/`` and are run by ``test_arp_v01_pq.py``.

The harness is intentionally framework-agnostic: nothing in this package
imports any runtime-specific modules. Any ARP implementation can
run these vectors against its own emit pipeline by importing
``verify_receipt`` from here.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import jcs
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

SCHEMA_ROOT = Path(__file__).resolve().parent.parent.parent / "schema" / "arp"
# The directory every definition lives in. ``arp/0.2`` adds one file, its own
# ``receipt.schema.json``, which references these.
SCHEMA_DIR = SCHEMA_ROOT / "0.1"
SUPPORTED_VERSIONS = ("arp/0.1", "arp/0.2")
# arp/0.2 §4: an action in one of these categories needs a grant the verifier holds.
HIGH_STAKES_CATEGORIES = frozenset(
    {"purchase", "payment_sent", "payment_received", "commitment_entered"}
)
AUTHORITY_CATEGORIES = frozenset({"authority_granted", "authority_revoked"})


# ── public types ───────────────────────────────────────────────────


@dataclass
class VerificationResult:
    """Outcome of verifying one receipt.

    The ``stage`` field names the stage at which verification reached a
    decision — useful for asserting against negative-vector expectations
    (e.g., expect ``schema`` failure for a malformed receipt rather than
    a ``signature`` failure).
    """

    ok: bool
    # one of: schema, signature, pq_signature, freshness, reversal, hash_chain, accepted
    stage: str
    detail: str
    # The post-quantum signature report (pq-signatures.md §6), separate from the
    # verdict: `ok=True` with `pq_status="not-checked"` means the receipt rests on
    # its Ed25519 signature only.
    pq_present: bool = False
    pq_status: str = "not-checked"  # verified | failed | not-checked
    pq_reason: str = "not-evaluated"
    # Where the key behind `pq_status` came from: resolver | pinned | inline, or
    # None when no key was used. "inline" means only the receipt's own `pub`
    # vouches for the key.
    pq_key_source: str | None = None
    # The Ed25519 signature: True verified, False did not, None not reached.
    classical_ok: bool | None = None
    # The binding store held a pin for the issuer, so a verified signature from
    # the pinned key was required, under `auto` as well.
    pq_pin_required: bool = False

    @classmethod
    def accepted(cls) -> VerificationResult:
        return cls(ok=True, stage="accepted", detail="receipt verifies")


# ── schema loading + ref resolution ────────────────────────────────


# Keywords whose value is data, not schema: a "pattern" member inside them is not
# a pattern.
_DATA_KEYWORDS = frozenset({"const", "default", "enum", "examples"})


def _whole_value_pattern(pattern: str) -> str:
    r"""Rewrite a schema pattern so that a final ``$`` means the end of the value.

    JSON Schema patterns are ECMA 262, where ``$`` matches only at the very end.
    Python's ``$`` also matches just before a final line feed, so ``^[0-9a-f]+$``
    would accept ``"abc\n"``: a second spelling of an id, a hash or a ``did:key``.
    ``\Z`` is Python's "very end".
    """
    if pattern.endswith("$") and not pattern.endswith("\\$"):
        return pattern[:-1] + "\\Z"
    return pattern


def _anchor_patterns(node: Any) -> Any:
    """A copy of a schema with every ``pattern`` value and every
    ``patternProperties`` key passed through :func:`_whole_value_pattern`.

    Done once, to the schema, so the stock validator applies the rule wherever a
    pattern is used: ``pattern``, ``patternProperties``, and the
    ``additionalProperties`` check that reads the same keys.
    """
    if isinstance(node, list):
        return [_anchor_patterns(item) for item in node]
    if not isinstance(node, dict):
        return node
    out: dict[str, Any] = {}
    for key, value in node.items():
        if key in _DATA_KEYWORDS:
            out[key] = value
        elif key == "pattern" and isinstance(value, str):
            out[key] = _whole_value_pattern(value)
        elif key == "patternProperties" and isinstance(value, dict):
            out[key] = {_whole_value_pattern(p): _anchor_patterns(s) for p, s in value.items()}
        else:
            out[key] = _anchor_patterns(value)
    return out


def _load_schema(path: Path) -> dict[str, Any]:
    schema: dict[str, Any] = _anchor_patterns(json.loads(path.read_text()))
    return schema


def _load_registry() -> Registry:
    """Build a referencing.Registry that resolves the ARP schema $refs.

    Schemas reference each other by relative filename (action.schema.json,
    common.schema.json, etc.). The registry maps each filename onto its
    canonical $id so cross-file $refs resolve cleanly.
    """
    registry: Registry = Registry()
    for path in sorted(SCHEMA_DIR.glob("*.schema.json")):
        schema = _load_schema(path)
        # The $id is the canonical IRI; we also alias the bare filename so
        # in-file $refs like {"$ref": "action.schema.json"} resolve.
        resource = Resource.from_contents(schema, default_specification=DRAFT202012)
        registry = registry.with_resource(uri=schema["$id"], resource=resource)
        registry = registry.with_resource(uri=path.name, resource=resource)
    return registry


def _build_validators() -> dict[str, Draft202012Validator]:
    """One validator per wire version, keyed by the ``version`` value.

    The ``arp/0.2`` receipt schema references the ``arp/0.1`` files by relative
    path, which resolves against its ``$id`` to their ``$id``s. It is registered
    under its ``$id`` only: the bare-filename alias belongs to the 0.1 file.
    """
    registry = _load_registry()
    validators: dict[str, Draft202012Validator] = {}
    for version in SUPPORTED_VERSIONS:
        schema = _load_schema(SCHEMA_ROOT / version.rsplit("/", 1)[-1] / "receipt.schema.json")
        resource = Resource.from_contents(schema, default_specification=DRAFT202012)
        registry = registry.with_resource(uri=schema["$id"], resource=resource)
        validators[version] = Draft202012Validator(schema, registry=registry)
    return validators


_VALIDATORS = _build_validators()
# ``rfc3339Timestamp`` as the schema spells it, matched as a whole value.
_RFC3339 = re.compile(
    _whole_value_pattern(
        json.loads((SCHEMA_DIR / "common.schema.json").read_text())["$defs"]["rfc3339Timestamp"][
            "pattern"
        ]
    )
)


# ── core verification ──────────────────────────────────────────────


VERIFIER_MODES = ("strict", "tolerant")
DEFAULT_MAX_SKEW_SECONDS = 300  # spec §3.3 default accept window


def _detach_witnesses(receipt: dict[str, Any]) -> dict[str, Any]:
    """The receipt without ``evidence.witness_signatures`` (spec §5, §6.1), dropping
    an ``evidence`` object the removal leaves empty. Witness co-signatures are
    detached evidence appended by third parties after issuance: they are outside
    the issuer's signature and outside the hash chain. Never mutates its input."""
    body = dict(receipt)
    evidence = body.get("evidence")
    if isinstance(evidence, dict) and "witness_signatures" in evidence:
        evidence = {k: v for k, v in evidence.items() if k != "witness_signatures"}
        if evidence:
            body["evidence"] = evidence
        else:
            del body["evidence"]
    return body


def _canonical_bytes_for_signing(receipt: dict[str, Any]) -> bytes:
    """JCS-canonical bytes of the receipt with the signature field removed and the
    witness evidence detached (spec §6.1)."""
    body = _detach_witnesses(receipt)
    body.pop("signature", None)
    return jcs.canonicalize(body)


#: Longest ``issuer_did`` that is decoded at all. An Ed25519 ``did:key`` has 56
#: characters; base58 decoding costs the square of the length, so anything longer
#: is refused before it is decoded (pq-signatures.md §5.6).
MAX_DID_KEY_CHARS = 64
_ED25519_MULTICODEC = b"\xed\x01"
# The y-coordinates (sign bit cleared) of the eight small-order edwards25519 points,
# with the non-canonical forms p and p + 1. A key equal to one of them identifies
# nobody: one constant signature verifies every message under it, so it is refused.
_ED25519_SMALL_ORDER_Y = frozenset(
    bytes.fromhex(encoded)
    for encoded in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    )
)
# base64 of a 64-byte Ed25519 signature.
_ED25519_SIGNATURE_CHARS = 88
# Why a receipt cannot be canonicalized or validated: not JSON (NaN, Infinity, a
# lone surrogate, an integer out of range) or nested too deeply. A verdict, never
# an error.
_UNPROCESSABLE = (ValueError, TypeError, RecursionError, OverflowError)


def _pubkey_from_did(did_key: object) -> Ed25519PublicKey:
    """Decode a did:key string into an Ed25519PublicKey.

    Expects the multibase-z-base58btc form over multicodec 0xed01 || pubkey32, in
    its one canonical spelling. A non-string, a value longer than
    :data:`MAX_DID_KEY_CHARS` (refused before decoding) or another spelling of the
    same key (trailing whitespace, for one) raises ``ValueError``.
    """
    import base58

    if not isinstance(did_key, str):
        raise ValueError(f"issuer_did must be a string, got {type(did_key).__name__}")
    if len(did_key) > MAX_DID_KEY_CHARS:
        raise ValueError(
            f"issuer_did is {len(did_key)} characters; the limit is {MAX_DID_KEY_CHARS}"
        )
    if not did_key.startswith("did:key:z"):
        raise ValueError(f"Unsupported DID method: {did_key!r}")
    body = did_key[len("did:key:z") :]
    decoded = base58.b58decode(body)
    if len(decoded) != 34 or decoded[:2] != _ED25519_MULTICODEC:
        raise ValueError("Not a did:key Ed25519 record")
    if base58.b58encode(decoded).decode("ascii") != body:
        raise ValueError("issuer_did is not the canonical spelling of its key")
    pubkey32 = decoded[2:]
    problem = _ed25519_point_problem(pubkey32)
    if problem is not None:
        raise ValueError(f"issuer_did {problem}")
    return Ed25519PublicKey.from_public_bytes(pubkey32)


_P = 2**255 - 19
#: The order of the edwards25519 base point (RFC 8032 §5.1).
_L = 2**252 + 27742317777372353535851937790883648493
_EDWARDS_D = -121665 * pow(121666, -1, _P) % _P


def _ed25519_signature_problem(signature: bytes) -> str | None:
    """§6.3 step 5: R a point of the curve and not of small order, S below L. A
    library may accept either; the cofactorless equation is then exact."""
    r_problem = _ed25519_point_problem(signature[:32])
    if r_problem is not None:
        return f"signature R {r_problem}"
    if int.from_bytes(signature[32:], "little") >= _L:
        return "signature S is not below L"
    return None


def _ed25519_point_problem(encoded: bytes) -> str | None:
    """Why 32 bytes are not a point a key or a signature's R may be (§6.3): one of
    the small-order encodings, y >= p, or no x on the curve for y (RFC 8032
    §5.1.3, x = 0 only with a clear sign bit). ``None`` when they are."""
    masked = encoded[:31] + bytes([encoded[31] & 0x7F])
    if masked in _ED25519_SMALL_ORDER_Y:
        return "is a small-order Ed25519 point; it identifies nobody"
    y = int.from_bytes(masked, "little")
    if y >= _P:
        return "is not a canonical Ed25519 encoding (y >= p)"
    x2 = (y * y - 1) * pow(_EDWARDS_D * y * y + 1, _P - 2, _P) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * pow(2, (_P - 1) // 4, _P) % _P
    if (x * x - x2) % _P or (x == 0 and encoded[31] >> 7):
        return "is not a point of edwards25519"
    return None


def _canonical_issuer(did_key: object) -> bool:
    """Whether ``did_key`` is an Ed25519 did:key in its one canonical spelling."""
    try:
        _pubkey_from_did(did_key)
    except Exception:
        return False
    return True


def verify_signature(receipt: dict[str, Any]) -> VerificationResult:
    """Verify the Ed25519 signature over canonical bytes (no schema check).

    Never raises for a bad receipt: every sender-controlled field is bounded
    before it is decoded, and a receipt that cannot be canonicalized is a
    ``signature`` failure."""
    if not isinstance(receipt, dict):
        return VerificationResult(
            False, "signature", "receipt is not a JSON object", classical_ok=False
        )
    sig_b64 = receipt.get("signature", "")
    issuer_did = receipt.get("issuer_did", "")
    if not sig_b64 or not issuer_did:
        return VerificationResult(
            False, "signature", "missing signature or issuer_did", classical_ok=False
        )
    try:
        pubkey = _pubkey_from_did(issuer_did)
    except Exception as e:
        return VerificationResult(
            False, "signature", f"invalid issuer_did: {e}", classical_ok=False
        )

    try:
        if isinstance(sig_b64, str) and len(sig_b64) > _ED25519_SIGNATURE_CHARS:
            raise ValueError(f"{len(sig_b64)} characters")
        sig_bytes = base64.b64decode(sig_b64, validate=True)
        # §6.3 step 4: only the canonical spelling. Unused trailing bits that a
        # lenient decoder ignores would give one signature several encodings,
        # and so one receipt several chain links (§6.4).
        if base64.b64encode(sig_bytes).decode("ascii") != sig_b64:
            raise ValueError("not the canonical base64 encoding of its bytes")
    except Exception as e:
        return VerificationResult(
            False, "signature", f"signature base64 decode failed: {e}", classical_ok=False
        )

    if len(sig_bytes) != 64:
        return VerificationResult(
            False, "signature", f"signature length {len(sig_bytes)} ≠ 64", classical_ok=False
        )

    try:
        canonical = _canonical_bytes_for_signing(receipt)
    except _UNPROCESSABLE as e:
        return VerificationResult(
            False, "signature", f"receipt cannot be canonicalized: {e}", classical_ok=False
        )
    sig_problem = _ed25519_signature_problem(sig_bytes)
    if sig_problem is not None:
        return VerificationResult(False, "signature", sig_problem, classical_ok=False)
    try:
        pubkey.verify(sig_bytes, canonical)
    except InvalidSignature:
        return VerificationResult(
            False, "signature", "Ed25519 verification failed", classical_ok=False
        )
    return replace(VerificationResult.accepted(), classical_ok=True)


# ── post-quantum signatures (optional profile, pq-signatures.md) ───

PQ_EXTENSION_KEY = "stellarminds.ai.hybrid_signatures"
PQ_POLICIES = ("classical", "auto", "pq-required")


def _pq_container(receipt: dict[str, Any]) -> tuple[bool, Any]:
    """``(present, value)`` of the hybrid container in ``receipt['extensions']``."""
    extensions = receipt.get("extensions") if isinstance(receipt, dict) else None
    if not isinstance(extensions, dict) or PQ_EXTENSION_KEY not in extensions:
        return False, None
    return True, extensions[PQ_EXTENSION_KEY]


#: ``resolver(issuer_did, alg, kid) -> raw public key | None``: the ML-DSA key the
#: verifier trusts **for that issuer**. A key is trusted only for the issuer it
#: was registered for (pq-signatures.md §5.1). A resolver that holds keys for the
#: issuer, and is asked about a ``kid`` that is none of them, may raise an
#: exception whose class is named ``PQKeyNotEnrolledError`` (such as
#: ``sm_arp.PQKeyNotEnrolledError``; the harness matches the name so that it
#: imports no implementation): that entry then has no key, and trust on first use
#: is refused for the issuer (pq-signatures.md §5.1).
PQKeyResolver = Callable[[str, str, str], "bytes | None"]

#: The attribute that marks a resolver as issuer-aware (pq-signatures.md §5.1):
#: trust on first use together with a resolver needs it.
PQ_ISSUER_AWARE_MARKER = "__sm_pq_issuer_aware__"
#: Former name of :data:`PQ_ISSUER_AWARE_MARKER`, kept as an alias.
PQ_ISSUER_AWARE_ATTR = PQ_ISSUER_AWARE_MARKER


def _is_not_enrolled(exc: BaseException) -> bool:
    """Whether ``exc`` is a resolver's "issuer enrolled, kid unknown" answer."""
    return any(cls.__name__ == "PQKeyNotEnrolledError" for cls in type(exc).__mro__)


class _PinStage:
    """A binding store that holds new pins back until the verdict is in.

    Reads go through to the verifier's store; a pin requested while verifying is
    kept here and is visible to the rest of that verification. :meth:`commit`
    writes it, and is called only when the whole receipt has been accepted.
    """

    def __init__(self, store: Any) -> None:
        self._store = store
        self._staged: dict[str, Any] = {}

    def get(self, subject: str) -> Any:
        staged = self._staged.get(subject)
        return staged if staged is not None else self._store.get(subject)

    def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:
        from sm_signing import BindingConflict, PinnedBinding

        existing = self.get(subject)
        if existing is not None:
            if (existing.alg, existing.kid) == (alg, kid):
                return existing
            raise BindingConflict(f"{subject} is already pinned to {existing.alg} {existing.kid}")
        binding = PinnedBinding(subject=subject, alg=alg, kid=kid, first_seen=0.0, pub=pub)
        self._staged[subject] = binding
        return binding

    def commit(self) -> str | None:
        """Write the staged pins. ``None`` on success, else why one was refused.

        Every staged issuer is read first, so a conflict that already exists
        writes nothing. The writes are not one transaction: if another writer
        pins a different key for a staged issuer between that read and its write,
        the result is a rejection and pins already written for the other issuers
        stay (pq-signatures.md §6.3).
        """
        staged, self._staged = self._staged, {}
        if not staged:
            return None
        from sm_signing import BindingConflict

        for subject, binding in staged.items():
            current = self._store.get(subject)
            if current is not None and (current.alg, current.kid) != (binding.alg, binding.kid):
                return f"{subject} was pinned to {current.alg} {current.kid} during verification"
        for subject, binding in staged.items():
            try:
                written = self._store.pin(subject, binding.alg, binding.kid, pub=binding.pub)
            except BindingConflict as exc:
                return str(exc)
            if (written.alg, written.kid) != (binding.alg, binding.kid):
                return f"{subject} is pinned to {written.alg} {written.kid}"
        return None


def _check_pq_args(
    policy: str, key_resolver: Any, binding_store: Any, trust_inline_pub: Any, pin_new: Any
) -> None:
    """Caller mistakes raise; they never select a weaker check."""
    if not isinstance(policy, str) or policy not in PQ_POLICIES:
        raise ValueError(f"unknown pq_policy {policy!r}; expected one of {PQ_POLICIES}")
    for name, value in (("trust_inline_pub", trust_inline_pub), ("pin_new", pin_new)):
        if not isinstance(value, bool):
            raise TypeError(f"{name} must be a bool, got {type(value).__name__}")
    if pin_new and binding_store is None:
        raise ValueError("pin_new needs a binding store")
    if policy == "classical" and (trust_inline_pub or pin_new):
        raise ValueError("trust_inline_pub and pin_new have no effect under policy 'classical'")
    if key_resolver is not None and not callable(key_resolver):
        raise TypeError("pq_key_resolver must be callable: (issuer_did, alg, kid) -> bytes | None")
    if (
        trust_inline_pub
        and key_resolver is not None
        and getattr(key_resolver, PQ_ISSUER_AWARE_MARKER, False) is not True
    ):
        # A resolver that answers None for an enrolled issuer's unknown kid cannot
        # be told apart from one that never heard of the issuer (pq-signatures.md §5.1).
        raise ValueError(
            "trust_inline_pub with a key resolver needs an issuer-aware resolver: one built "
            f"by pq_issuer_key_resolver(...), or marked with {PQ_ISSUER_AWARE_MARKER} = True"
        )
    if binding_store is not None and not (
        callable(getattr(binding_store, "get", None))
        and callable(getattr(binding_store, "pin", None))
    ):
        raise TypeError("pq_binding_store must have get(subject) and pin(subject, alg, kid, pub=)")


def verify_pq_signatures(
    receipt: dict[str, Any],
    *,
    policy: str = "auto",
    key_resolver: PQKeyResolver | None = None,
    binding_store: Any = None,
    trust_inline_pub: bool = False,
    pin_new: bool = False,
) -> VerificationResult:
    """Check both signatures of a receipt: Ed25519 first, then the post-quantum
    container (pq-signatures.md §5, §6.3).

    The Ed25519 signature is always checked first. A receipt whose Ed25519
    signature fails is rejected at stage ``signature``, its container is not
    examined, and nothing is pinned. Only the signatures are checked here; with
    ``pin_new``, :func:`verify_receipt` pins after every other stage as well.
    """
    _check_pq_args(policy, key_resolver, binding_store, trust_inline_pub, pin_new)
    return _authenticate(
        receipt,
        policy=policy,
        key_resolver=key_resolver,
        binding_store=binding_store,
        trust_inline_pub=trust_inline_pub,
        pin_new=pin_new,
    )


def _verify_pq(
    receipt: dict[str, Any],
    *,
    policy: str,
    key_resolver: PQKeyResolver | None,
    binding_store: Any,
    trust_inline_pub: bool,
    pin_new: bool,
) -> VerificationResult:
    """Check the post-quantum container of a receipt whose Ed25519 signature has
    already verified (pq-signatures.md §5, §6.3). Called only by
    :func:`_authenticate`, after :func:`verify_signature` accepted the receipt.

    The container layout, the signing input and the policies are those of the
    hybrid profile, implemented by the ``sm-signing`` package (the ``pq`` extra).
    This function supplies what is ARP's own: where the container lives, how the
    receipt is canonicalized (§6.1, with every entry's ``sig`` removed), and that
    the identity a key is trusted for, and pinned to, is the receipt's
    ``issuer_did``.

    ``key_resolver(issuer_did, alg, kid)`` is the verifier's source of trusted
    keys, per issuer: it is asked about this receipt's ``issuer_did``, for every
    entry, and its answer wins over the entry's ``pub``. When it is given and
    answers ``None``, a signature that verifies only under ``pub`` is not counted
    (``not-checked`` / ``key-untrusted``) unless ``trust_inline_pub`` is set.
    ``binding_store`` holds pinned keys per ``issuer_did``; it is read, and
    written only with ``pin_new``, and then only with a key the resolver returned
    for this issuer (or, with ``trust_inline_pub``, the receipt's own key). Under
    ``pq-required`` a signature counts only under a key from the resolver or the
    pin, unless ``trust_inline_pub`` is set; for a pinned issuer ``auto`` is as
    strict.

    ``trust_inline_pub`` applies only to an issuer the verifier has no record of:
    when the resolver raised ``PQKeyNotEnrolledError`` for this issuer, or the
    issuer is pinned, a receipt key that differs from the enrolled one is never
    trusted and never pinned.

    Without the ``pq`` extra a container is not examined: ``auto`` accepts and
    reports ``not-checked`` / ``backend-unavailable``, unless the issuer is pinned
    in ``binding_store``; ``pq-required`` rejects.
    """
    present, container = _pq_container(receipt)
    subject = receipt.get("issuer_did") if isinstance(receipt, dict) else None

    def done(
        ok: bool,
        status: str,
        reason: str,
        detail: str,
        key_source: str | None = None,
        pin_required: bool = False,
    ) -> VerificationResult:
        return VerificationResult(
            ok,
            "accepted" if ok else "pq_signature",
            detail,
            pq_present=present,
            pq_status=status,
            pq_reason=reason,
            pq_key_source=key_source,
            classical_ok=True,
            pq_pin_required=pin_required,
        )

    required = policy == "pq-required"
    if policy == "classical":
        return done(True, "not-checked", "policy-classical", "container ignored by policy")
    if not present and binding_store is None:
        return done(not required, "not-checked", "no-container", "no post-quantum container")
    if binding_store is not None and not _canonical_issuer(subject):
        # A pin is looked up under issuer_did, so it must be the one spelling of
        # one key; any other value is not a second, unpinned name.
        return done(
            False,
            "failed",
            "invalid-subject",
            "a binding store needs issuer_did to be a canonical Ed25519 did:key",
        )
    try:
        # KeySource marks a release that applies the trusted-key rule; an older
        # install is treated as absent instead of being asked to enforce it.
        from sm_signing import KeySource, verify_hybrid  # noqa: F401
    except ImportError:
        reason = "backend-unavailable" if present else "no-container"
        detail = "post-quantum container not checked: the 'pq' extra is not installed"
        if binding_store is None:
            return done(not required, "not-checked", reason, detail)
        pinned = binding_store.get(subject) is not None
        return done(not required and not pinned, "not-checked", reason, detail, pin_required=pinned)
    if present and container is None:
        return done(False, "failed", "malformed-container", "container must be a JSON object")

    def canonical_without_sigs(stripped: dict[str, Any]) -> bytes:
        body = dict(receipt)
        body["extensions"] = {**receipt["extensions"], PQ_EXTENSION_KEY: stripped}
        return _canonical_bytes_for_signing(body)

    resolved: dict[tuple[str, str], bytes] = {}
    enrolled: list[str] = []
    resolver = None
    if key_resolver is not None:
        issuer = subject if isinstance(subject, str) else ""

        def resolver(alg: Any, kid: str) -> Any:
            # Narrowed to this receipt's issuer: a key held for another issuer
            # is never an answer for this one.
            try:
                key = key_resolver(issuer, str(alg), kid)
            except Exception as exc:
                if not _is_not_enrolled(exc):
                    raise
                enrolled.append(kid)  # no key; and no trust on first use
                return None
            if isinstance(key, bytes | bytearray | memoryview):
                resolved[(str(alg), kid)] = bytes(key)
            return key

    try:
        result = verify_hybrid(
            container if present else None,
            canonical_without_sigs,
            classical_ok=True,
            policy=policy,
            resolver=resolver,
            binding_store=binding_store,
            subject=subject if binding_store is not None else None,
            trust_inline_pub=trust_inline_pub,
            pin_new=False,
        )
    except RecursionError:
        return done(False, "failed", "malformed-container", "container nested too deeply")
    ok, status, reason = bool(result.accepted), str(result.pq_status), str(result.reason)
    source = None if result.key_source is None else str(result.key_source)
    detail, pin_required = str(result.detail), bool(result.pin_required)
    # Trust on first use is only for an issuer the resolver does not know (§5.1).
    trust_inline = trust_inline_pub and not enrolled
    if key_resolver is not None and not trust_inline and (status, source) == ("verified", "inline"):
        # An unknown key is not an inline key (§5.1).
        ok, status, reason = policy == "auto" and not pin_required, "not-checked", "key-untrusted"
        detail = "the signature verifies only under the receipt's own 'pub'; " + (
            "the resolver holds other keys for this issuer"
            if enrolled
            else "the resolver holds no such key for this issuer"
        )
    if not (pin_new and ok and status == "verified" and not pin_required):
        return done(ok, status, reason, detail, source, pin_required)
    entries = tuple(result.entries)
    if any(str(e.status) != "verified" for e in entries):
        return done(ok, status, reason, detail, source, pin_required)
    if any(str(e.key_source) == "inline" for e in entries) and not trust_inline:
        # Never pin a key that only the receipt vouches for (§6.3).
        return done(ok, status, reason, detail, source, pin_required)
    from sm_signing import BindingConflict, SigAlg, multikey_decode, multikey_encode

    choice = max(entries, key=lambda e: int(str(e.alg).rsplit("-", 1)[-1]))
    alg, kid = SigAlg(str(choice.alg)), str(choice.kid)
    key = resolved.get((str(alg), kid))
    if key is None:
        pubs = [
            e.get("pub")
            for e in container.get("signatures", [])
            if isinstance(e, dict) and (e.get("alg"), e.get("kid")) == (str(alg), kid)
        ]
        key = multikey_decode(pubs[0])[1] if pubs and isinstance(pubs[0], str) else None
    if key is None:
        return done(ok, status, reason, detail, source, pin_required)
    try:
        written = binding_store.pin(subject, alg, kid, pub=multikey_encode(alg, key))
    except BindingConflict as exc:
        return done(False, "failed", "binding-mismatch", str(exc))
    if (written.alg, written.kid) != (alg, kid):
        return done(False, "failed", "binding-mismatch", f"{subject} is pinned to another key")
    return done(ok, status, reason, detail, source, pin_required)


def _with_pq(result: VerificationResult, pq: VerificationResult) -> VerificationResult:
    """``result`` carrying the signature report of ``pq``."""
    return replace(
        result,
        pq_present=pq.pq_present,
        pq_status=pq.pq_status,
        pq_reason=pq.pq_reason,
        pq_key_source=pq.pq_key_source,
        classical_ok=pq.classical_ok,
        pq_pin_required=pq.pq_pin_required,
    )


def _authenticate(
    receipt: dict[str, Any],
    *,
    policy: str,
    key_resolver: PQKeyResolver | None,
    binding_store: Any,
    trust_inline_pub: bool,
    pin_new: bool,
) -> VerificationResult:
    """Both signatures of ``receipt``: Ed25519, then the container under ``policy``."""
    sig = verify_signature(receipt)
    if not sig.ok:
        return replace(sig, pq_present=_pq_container(receipt)[0])
    return _verify_pq(
        receipt,
        policy=policy,
        key_resolver=key_resolver,
        binding_store=binding_store,
        trust_inline_pub=trust_inline_pub,
        pin_new=pin_new,
    )


#: The largest integer an IEEE-754 double holds exactly (RFC 7493 §2.2).
MAX_SAFE_INTEGER = 2**53 - 1


def _unsafe_number(receipt: object) -> str | None:
    """The path of a whole number beyond ±(2^53 - 1) anywhere in ``receipt``, or
    ``None`` (§6.1). JCS writes every number as a double, so two such integers can
    share canonical bytes and a signature. A whole ``float`` counts: JSON has one
    number type, and ``1e23`` is the integer 10^23 to a JavaScript verifier."""
    stack: list[tuple[object, str]] = [(receipt, "$")]
    while stack:
        value, path = stack.pop()
        if isinstance(value, dict):
            stack.extend((v, f"{path}.{k}") for k, v in value.items())
        elif isinstance(value, list):
            stack.extend((v, f"{path}[{i}]") for i, v in enumerate(value))
        elif isinstance(value, bool):
            continue
        elif (
            isinstance(value, int | float)
            and (isinstance(value, int) or value.is_integer())
            and abs(value) > MAX_SAFE_INTEGER
        ):
            return path
    return None


def validate_schema(receipt: dict[str, Any]) -> VerificationResult:
    """Run the receipt against the JSON Schema for its ``version``. Returns
    failure on first error. A version this harness does not implement is a
    failure: a verifier must not fall back to the rules of another version."""
    version = receipt.get("version") if isinstance(receipt, dict) else None
    validator = _VALIDATORS.get(version) if isinstance(version, str) else None
    if validator is None:
        if isinstance(receipt, dict) and "version" in receipt:
            return VerificationResult(
                False,
                "schema",
                f"unsupported version {str(version)[:40]!r}; expected one of {SUPPORTED_VERSIONS}",
            )
        # Not an object, or no version: let the schema say what is missing.
        validator = _VALIDATORS[SUPPORTED_VERSIONS[0]]
    unsafe = _unsafe_number(receipt)
    if unsafe is not None:
        return VerificationResult(
            False, "schema", f"{unsafe} is a whole number outside -(2^53 - 1) .. 2^53 - 1"
        )
    try:
        errors = list(validator.iter_errors(receipt))
    except _UNPROCESSABLE as e:
        # Nested beyond what the validator can walk: a verdict, not an error.
        return VerificationResult(
            False, "schema", f"receipt cannot be validated: {type(e).__name__}"
        )
    if errors:
        first = errors[0]
        detail = f"{first.message} at {list(first.absolute_path)}"
        return VerificationResult(False, "schema", detail)
    if not _names_an_instant(receipt["issued_at"]):
        # The pattern checks the shape only: month 13 and hour 99 match it.
        return VerificationResult(
            False, "schema", f"issued_at {receipt['issued_at']!r} names no instant"
        )
    return VerificationResult.accepted()


def _names_an_instant(issued_at: str) -> bool:
    """True iff a pattern-valid ``issued_at`` is a real date and time (§3.3)."""
    try:
        datetime.strptime(issued_at, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    # strptime takes ":60". A leap second cannot be compared as an instant.
    return issued_at[17:19] != "60"


def _check_window_args(now: datetime, max_skew_seconds: int) -> None:
    """A naive ``now`` or a negative/non-int window is a caller bug: raise rather
    than return a verdict that means nothing."""
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise ValueError("now must be a timezone-aware datetime")
    if (
        isinstance(max_skew_seconds, bool)
        or not isinstance(max_skew_seconds, int)
        or max_skew_seconds < 0
    ):
        raise ValueError(f"max_skew_seconds must be a non-negative int, got {max_skew_seconds!r}")


def verify_freshness(
    receipt: dict[str, Any],
    *,
    now: datetime,
    max_skew_seconds: int = DEFAULT_MAX_SKEW_SECONDS,
) -> VerificationResult:
    """Spec §3.3 / §6.3 step 6: ``issued_at`` within ``max_skew_seconds`` of the
    verifier's reference instant ``now`` (inclusive; rejects stale and
    forward-dated receipts). ``now`` is the current time for live acceptance, or
    an independently evidenced instant for after-the-fact checks."""
    _check_window_args(now, max_skew_seconds)
    raw = receipt.get("issued_at")
    try:
        issued = datetime.fromisoformat(raw) if isinstance(raw, str) and raw else None
    except ValueError:
        issued = None
    if issued is None or issued.utcoffset() is None:
        return VerificationResult(
            False, "freshness", "issued_at is not an RFC 3339 timestamp with a UTC offset"
        )
    skew = (issued - now).total_seconds()
    if abs(skew) > max_skew_seconds:
        direction = "forward-dated" if skew > 0 else "stale"
        return VerificationResult(
            False,
            "freshness",
            f"issued_at is {abs(skew):.0f}s from the reference instant "
            f"({direction}; window ±{max_skew_seconds}s)",
        )
    return VerificationResult.accepted()


def verify_reversal(
    receipt: dict[str, Any],
    originals: Mapping[str, dict[str, Any]],
    *,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: Any = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> VerificationResult:
    """Spec §4.2: a reversal's issuer must be the original receipt's issuer.

    ``originals`` holds the receipts the verifier has, keyed by ``receipt_id``. A
    receipt that is not a reversal passes, and so does a reversal whose original
    is not held (the rule cannot be evaluated). A held original must sit under
    its own ``receipt_id`` and be authenticated before its ``issuer_did`` is
    compared: its Ed25519 signature, and its post-quantum signatures under the
    same policy, resolver, binding store and switches as the reversal
    (pq-signatures.md §5.5). Under ``pq-required`` an original without a
    post-quantum signature verified under a key trusted for its issuer
    authenticates nothing. A receipt that names itself as the one it reverses
    fails. With ``pq_pin_new`` a key is pinned for the original's issuer only if
    this check accepts.
    """
    _check_pq_args(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new)
    stage = _PinStage(pq_binding_store) if pq_pin_new else None
    result = _reversal(
        receipt,
        originals,
        policy=pq_policy,
        key_resolver=pq_key_resolver,
        binding_store=stage if stage is not None else pq_binding_store,
        trust_inline_pub=pq_trust_inline_pub,
        pin_new=pq_pin_new,
    )
    return _finish(result, stage)


def _instant(value: object) -> datetime | None:
    """The instant an RFC 3339 timestamp names, or ``None``: not a string, not
    the syntax the schema allows, no such date, no UTC offset, or outside the
    supported UTC years 0001-9999."""
    if not isinstance(value, str) or not _RFC3339.search(value):
        return None
    if value[11:13] == "24":  # not RFC 3339; Python 3.14 reads it as the next midnight
        return None
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.utcoffset() is None:
            return None
        parsed.astimezone(UTC)
    except (OverflowError, ValueError):
        return None
    return parsed


def _revoked(
    grant_id: str, grant: dict[str, Any], issued: datetime, revocations: Sequence[Any]
) -> str | None:
    """Spec 0.1 §4.5 step 8: why the grant no longer stood at ``issued``, or ``None``.

    A held revocation counts when it names this grant, its ``principal_did`` and
    ``issuer_did`` are both the grant's principal, its Ed25519 signature
    verifies, and its ``issued_at`` is earlier than ``issued`` (one that does not
    parse is treated as earlier). Anything else in ``revocations`` is ignored.
    """
    principal = grant.get("principal_did")
    for revocation in revocations:
        if not isinstance(revocation, dict):
            continue
        action = revocation.get("action")
        if not isinstance(action, dict) or action.get("category") != "authority_revoked":
            continue
        payload = action.get("machine_payload")
        if not isinstance(payload, dict) or payload.get("revokes_receipt_id") != grant_id:
            continue
        if revocation.get("principal_did") != principal:
            continue
        if revocation.get("issuer_did") != principal:
            continue
        revoked_at = _instant(revocation.get("issued_at"))
        if revoked_at is not None and revoked_at >= issued:
            continue
        if not verify_signature(revocation).ok:
            continue
        return f"grant {grant_id} was revoked before this action"
    return None


def _check_revocations(revocations: Sequence[Any] | None) -> None:
    """Text and one-shot iterators are caller bugs that would hide a held
    revocation: raise rather than verify without it."""
    if revocations is None:
        return
    if (
        isinstance(revocations, (str, bytes, bytearray, Mapping))
        or iter(revocations) is revocations
    ):
        raise TypeError("revocations is a list or tuple of receipts")


def verify_authority(
    receipt: dict[str, Any],
    *,
    grants: Mapping[str, dict[str, Any]] | None = None,
    revocations: Sequence[Any] | None = None,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: Any = None,
    pq_trust_inline_pub: bool = False,
) -> VerificationResult:
    """The authority rules of ``arp/0.2`` (``spec/arp/0.2/spec.md`` §3, §4).

    Accepts every ``arp/0.1`` receipt without looking: an authority chain is
    optional in 0.1, and this harness does not run that optional check.

    For an ``arp/0.2`` receipt:

    * §3. An ``authority_granted`` or ``authority_revoked`` receipt must be
      issued by its principal (``issuer_did == principal_did``).
    * §4. An action in :data:`HIGH_STAKES_CATEGORIES` must name a grant in
      ``action.granted_by_receipt_id``, the verifier must hold that grant in
      ``grants`` (keyed by ``receipt_id``), and the grant must pass every step
      of spec 0.1 §4.5 with no delegate exception: it is the receipt the key
      names, it is a valid receipt of a version this harness implements, its
      signature verifies, it is a completed ``authority_granted`` receipt
      issued by this action's principal, it has not expired at this action's
      ``issued_at`` (compared as instants), its scope covers the category, and
      it names this action's issuer as the grantee. With ``revocations`` (the
      ``authority_revoked`` receipts the verifier holds), a grant its principal
      revoked before the action is rejected.
    * An action in another category may name a grant. It is checked the same
      way when ``grants`` is given, and not evaluated otherwise.

    The grant is authenticated under the post-quantum arguments, which mean what
    they mean on :func:`verify_receipt`. Nothing is pinned here.
    """
    _check_pq_args(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, False)
    _check_revocations(revocations)
    return _authority(
        receipt,
        grants,
        revocations,
        policy=pq_policy,
        key_resolver=pq_key_resolver,
        binding_store=pq_binding_store,
        trust_inline_pub=pq_trust_inline_pub,
        pin_new=False,
    )


def _refused(detail: str) -> VerificationResult:
    return VerificationResult(False, "authority", detail)


def _authority(
    receipt: dict[str, Any],
    grants: Mapping[str, dict[str, Any]] | None,
    revocations: Sequence[Any] | None,
    **pq: Any,
) -> VerificationResult:
    if not isinstance(receipt, dict) or receipt.get("version") != "arp/0.2":
        return VerificationResult.accepted()
    action = receipt.get("action")
    if not isinstance(action, dict):
        return _refused("receipt has no action object")
    category = action.get("category")
    principal = receipt.get("principal_did")
    high_stakes = isinstance(category, str) and category in HIGH_STAKES_CATEGORIES

    authority = isinstance(category, str) and category in AUTHORITY_CATEGORIES
    if authority and receipt.get("issuer_did") != principal:
        return _refused(f"an {category} receipt must be issued by its principal")

    grant_id = action.get("granted_by_receipt_id")
    if not grant_id:
        if high_stakes:
            return _refused(f"a {category!r} action must name its grant in granted_by_receipt_id")
        return VerificationResult.accepted()
    if not isinstance(grant_id, str):
        return _refused("granted_by_receipt_id is not a string")
    if grants is None:
        if high_stakes:
            return _refused(f"a {category!r} action needs its grant {grant_id}, and none is held")
        return VerificationResult.accepted()  # an optional reference, not evaluated

    grant = grants.get(grant_id)
    if grant is None:
        return _refused(f"grant {grant_id} not found")
    if not isinstance(grant, dict) or not isinstance(grant.get("action"), dict):
        return _refused(f"grant {grant_id} is not a receipt object")
    if grant.get("receipt_id") != grant_id:
        return _refused(f"grant index key {grant_id} does not match the grant's receipt_id")
    # The grant is a receipt and is judged as one, by its own version
    # (spec 0.2 §4 item 2): its schema first, which also rejects a version this
    # harness does not implement.
    well_formed = validate_schema(grant)
    if not well_formed.ok:
        return _refused(f"grant {grant_id} is not a valid receipt: {well_formed.detail}")
    authentic = _authenticate(grant, **pq)
    if not authentic.ok:
        return _refused(f"grant {grant_id} signature: {authentic.detail}")
    if not isinstance(principal, str) or grant.get("principal_did") != principal:
        return _refused("the grant names another principal")
    if grant.get("issuer_did") != principal:
        return _refused(f"grant {grant_id} was not issued by its principal")
    if grant["action"].get("category") != "authority_granted":
        return _refused(f"{grant_id} is not an authority_granted receipt")
    if grant["action"].get("outcome") != "completed":
        return _refused(f"grant {grant_id} did not complete")
    payload = grant["action"].get("machine_payload")
    if not isinstance(payload, dict):
        return _refused(f"grant {grant_id} has no machine_payload")
    expires = _instant(payload.get("grant_expires_at"))
    if expires is None:
        return _refused("grant_expires_at is missing or not an RFC 3339 timestamp")
    issued = _instant(receipt.get("issued_at"))
    if issued is None:
        return _refused("issued_at is not an RFC 3339 timestamp")
    if expires <= issued:
        return _refused(f"grant {grant_id} had expired at this action's issued_at")
    scope = payload.get("granted_scope")
    if not isinstance(scope, list) or not scope:
        return _refused("granted_scope is missing or empty")
    if category not in scope and "*" not in scope:
        return _refused(f"category {category!r} is outside the grant's scope")
    grantee = payload.get("granted_to_did")
    if not isinstance(grantee, str) or not grantee:
        return _refused("granted_to_did is missing")
    if grantee != receipt.get("issuer_did"):
        return _refused("this action's issuer is not the grantee")
    if revocations is not None:
        revoked = _revoked(grant_id, grant, issued, revocations)
        if revoked is not None:
            return _refused(revoked)
    return VerificationResult.accepted()


def _finish(result: VerificationResult, stage: _PinStage | None) -> VerificationResult:
    """Write the staged pins, only for an accepted result (pin last)."""
    if stage is None or not result.ok:
        return result
    conflict = stage.commit()
    if conflict is None:
        return result
    return replace(
        result,
        ok=False,
        stage="pq_signature",
        detail=conflict,
        pq_status="failed",
        pq_reason="binding-mismatch",
        pq_key_source=None,
    )


def _reversal(
    receipt: dict[str, Any],
    originals: Mapping[str, dict[str, Any]],
    **pq: Any,
) -> VerificationResult:
    action = receipt.get("action") if isinstance(receipt, dict) else None
    if not isinstance(action, dict) or "reversal_of_receipt_id" not in action:
        return VerificationResult.accepted()
    target = action["reversal_of_receipt_id"]
    if not isinstance(target, str) or not target:
        return VerificationResult(
            False, "reversal", "reversal_of_receipt_id is not a non-empty string"
        )
    if target == receipt.get("receipt_id"):
        return VerificationResult(
            False, "reversal", "receipt names itself as the receipt it reverses"
        )
    if target not in originals:
        return VerificationResult.accepted()
    original = originals[target]
    if not isinstance(original, dict):
        return VerificationResult(False, "reversal", f"original {target} is not a receipt object")
    if original.get("receipt_id") != target:
        return VerificationResult(
            False, "reversal", f"originals index key {target} does not match its receipt_id"
        )
    authentic = _authenticate(original, **pq)
    if not authentic.ok:
        return VerificationResult(
            False, "reversal", f"original {target} signature: {authentic.detail}"
        )
    if original.get("issuer_did") != receipt.get("issuer_did"):
        return VerificationResult(
            False, "reversal", f"reversal issuer is not the issuer of original {target}"
        )
    return VerificationResult.accepted()


def verify_receipt(
    receipt: dict[str, Any],
    *,
    mode: str = "strict",
    prior_receipts: dict[str, dict[str, Any]] | None = None,
    originals: Mapping[str, dict[str, Any]] | None = None,
    now: datetime | None = None,
    max_skew_seconds: int | None = None,
    grants: Mapping[str, dict[str, Any]] | None = None,
    revocations: Sequence[Any] | None = None,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: Any = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> VerificationResult:
    """Top-level verification pipeline.

    Order:
      1. Schema validation
      2. Signature verification (Ed25519)
      3. Post-quantum signatures (pq-signatures.md), under ``pq_policy``:
         ``"auto"`` (default) checks a container when it can and otherwise
         accepts on the Ed25519 signature; ``"pq-required"`` requires a
         post-quantum signature that verifies under a key the verifier trusts;
         ``"classical"`` ignores the container. A receipt without a container
         passes this step under ``"classical"``, and under ``"auto"`` unless its
         issuer is pinned. ``pq_key_resolver(issuer_did, alg, kid)`` is the
         verifier's source of trusted keys, per issuer; ``pq_binding_store``
         holds pinned keys per ``issuer_did`` and is written only with
         ``pq_pin_new``, and then only after every stage below has accepted the
         receipt; ``pq_trust_inline_pub`` lets the receipt's own ``pub`` satisfy
         ``"pq-required"``. See :func:`verify_pq_signatures`.
      4. Freshness (only when ``now`` is supplied): ``issued_at`` within
         ``max_skew_seconds`` (default 300) of ``now``. Vectors that carry a
         ``verifier_now`` are run with it. Without ``now`` the receipt is being
         verified after the fact and no window applies (spec §3.3).
      5. Reversal issuer (only when ``originals`` is supplied, keyed by
         ``receipt_id``): see :func:`verify_reversal`. The original is
         authenticated under the same post-quantum arguments.
      6. Authority (``arp/0.2`` receipts only, and always for them): a grant
         or revocation is issued by its principal, and an action in a
         high-stakes category has a valid grant among ``grants`` (keyed by
         ``receipt_id``) that no receipt in ``revocations`` withdrew first.
         Such an action is rejected when ``grants`` is not given. See
         :func:`verify_authority`.
      7. Hash chain verification (if previous_receipt_hash present AND
         a matching prior receipt is supplied via ``prior_receipts`` keyed
         by hash)

    ``prior_receipts`` is an optional mapping from previous_receipt_hash
    value to the prior canonicalized receipt. If the receipt declares a
    previous_receipt_hash but no matching prior is provided, this is
    treated as ``hash_chain`` failure in ``strict`` mode and as
    ``accepted`` in ``tolerant`` mode (the verifier acknowledges the
    chain claim cannot be evaluated without the prior).

    ``mode`` must be ``"strict"`` or ``"tolerant"``; anything else raises
    ``ValueError`` instead of silently behaving as tolerant. A naive ``now``, a
    negative or non-int ``max_skew_seconds``, ``max_skew_seconds`` without
    ``now``, an unknown ``pq_policy``, a non-``bool`` switch, ``pq_pin_new``
    without a store, or either switch under ``"classical"`` also raise. A bad
    receipt never raises: whatever its shape, size or depth, it gets a verdict.

    For an ``arp/0.1`` receipt this harness does not run the optional
    authority-chain check (spec §4.5). ``revocations`` given as text, a mapping
    or a one-shot iterator raises ``TypeError``.
    """
    if mode not in VERIFIER_MODES:
        raise ValueError(f"unknown verifier mode {mode!r}; expected one of {VERIFIER_MODES}")
    _check_pq_args(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new)
    _check_revocations(revocations)
    window = DEFAULT_MAX_SKEW_SECONDS if max_skew_seconds is None else max_skew_seconds
    if now is None:
        if max_skew_seconds is not None:
            raise ValueError("max_skew_seconds has no effect without now")
    else:
        _check_window_args(now, window)
    stage = _PinStage(pq_binding_store) if pq_pin_new else None
    pq: dict[str, Any] = {
        "policy": pq_policy,
        "key_resolver": pq_key_resolver,
        "binding_store": stage if stage is not None else pq_binding_store,
        "trust_inline_pub": pq_trust_inline_pub,
        "pin_new": pq_pin_new,
    }
    return _finish(
        _receipt(receipt, mode, prior_receipts, originals, now, window, grants, revocations, pq),
        stage,
    )


def _receipt(
    receipt: dict[str, Any],
    mode: str,
    prior_receipts: dict[str, dict[str, Any]] | None,
    originals: Mapping[str, dict[str, Any]] | None,
    now: datetime | None,
    window: int,
    grants: Mapping[str, dict[str, Any]] | None,
    revocations: Sequence[Any] | None,
    pq: dict[str, Any],
) -> VerificationResult:
    schema_res = validate_schema(receipt)
    if not schema_res.ok:
        return schema_res

    pq_res = _authenticate(receipt, **pq)
    if not pq_res.ok:
        return pq_res

    if now is not None:
        fresh_res = verify_freshness(receipt, now=now, max_skew_seconds=window)
        if not fresh_res.ok:
            return _with_pq(fresh_res, pq_res)

    if originals is not None:
        reversal_res = _reversal(receipt, originals, **pq)
        if not reversal_res.ok:
            return _with_pq(reversal_res, pq_res)

    authority_res = _authority(receipt, grants, revocations, **pq)
    if not authority_res.ok:
        return _with_pq(authority_res, pq_res)

    prev_hash = receipt.get("previous_receipt_hash")
    if prev_hash:
        if prior_receipts is None or prev_hash not in prior_receipts:
            if mode == "strict":
                return _with_pq(
                    VerificationResult(
                        False,
                        "hash_chain",
                        f"previous_receipt_hash {prev_hash} not satisfied by any provided prior",
                    ),
                    pq_res,
                )
            return _with_pq(
                VerificationResult(
                    True,
                    "accepted",
                    "chain claim recorded; prior not provided (tolerant mode)",
                ),
                pq_res,
            )
        prior = prior_receipts[prev_hash]
        try:
            recomputed = compute_chain_link(prior)
        except _UNPROCESSABLE as e:
            return _with_pq(
                VerificationResult(False, "hash_chain", f"prior cannot be canonicalized: {e}"),
                pq_res,
            )
        if recomputed != prev_hash:
            return _with_pq(
                VerificationResult(
                    False,
                    "hash_chain",
                    f"declared {prev_hash} does not match recomputed {recomputed}",
                ),
                pq_res,
            )

    return _with_pq(VerificationResult.accepted(), pq_res)


def compute_chain_link(prior_receipt: dict[str, Any]) -> str:
    """sha256: hash of the canonical receipt INCLUDING its signature and
    EXCLUDING the detached ``evidence.witness_signatures`` (spec §6.4).

    This is the value the next receipt's ``previous_receipt_hash`` MUST
    equal to form a valid chain. Because witnesses are detached, a co-signature
    appended to the prior after the successor was issued does not break the link.
    """
    canonical = jcs.canonicalize(_detach_witnesses(prior_receipt))
    digest = hashlib.sha256(canonical).hexdigest()
    return f"sha256:{digest}"


# ── module exports ─────────────────────────────────────────────────


__all__ = [
    "AUTHORITY_CATEGORIES",
    "DEFAULT_MAX_SKEW_SECONDS",
    "HIGH_STAKES_CATEGORIES",
    "MAX_DID_KEY_CHARS",
    "PQ_EXTENSION_KEY",
    "PQ_POLICIES",
    "SUPPORTED_VERSIONS",
    "VERIFIER_MODES",
    "PQKeyResolver",
    "VerificationResult",
    "compute_chain_link",
    "validate_schema",
    "verify_authority",
    "verify_freshness",
    "verify_pq_signatures",
    "verify_receipt",
    "verify_reversal",
    "verify_signature",
]
