"""Optional post-quantum signatures on receipts — ``spec/arp/0.1/pq-signatures.md``.

A receipt keeps its Ed25519 ``signature`` and MAY carry one or more ML-DSA
(FIPS 204) signatures next to it, in a container stored under one key of the
receipt's ``extensions`` object::

    "extensions": {
      "stellarminds.ai.hybrid_signatures": {
        "v": 1,
        "signatures": [
          {"alg": "ml-dsa-65", "kid": "sha256:<64 hex>", "sig": "<base64>", "pub": "<multibase>"}
        ]
      }
    }

``extensions`` is inside the signed body (spec §12.1), so the Ed25519 signature
covers the whole container. The receipt stays a valid ``arp/0.1`` receipt for a
verifier that has never heard of the container.

This module is the only place ``sm_arp`` touches the hybrid profile. The profile
itself (container layout, signing input, policies, key binding) is implemented by
the ``sm-signing`` package, installed by the ``pq`` extra
(``pip install 'sm-arp[pq]'``). It is imported lazily, inside the functions that
need it: importing ``sm_arp``, and issuing or verifying a receipt that has no
container, never imports it (unless a binding store is given, whose pins also
govern a receipt without a container). Without it a container cannot be checked,
which is reported as ``not-checked`` / ``backend-unavailable``, never as verified.

Where the ML-DSA key comes from decides what a verified signature is worth. The
verifier's key resolver is always asked and its answer wins; otherwise the key is
the entry's own ``pub``, or the key recorded in the issuer's pin. ``pq-required``
counts only a key the verifier trusts (resolver or pin): a signature that
verifies under nothing but the receipt's own ``pub`` is ``not-checked`` /
``key-untrusted`` there, because whoever can forge the Ed25519 signature can put
a key of their own in ``pub``.

A key is trusted **for one issuer**. The resolver is asked
``(issuer_did, alg, kid)``, with the ``issuer_did`` of the receipt being checked,
and a pin is looked up under that ``issuer_did``. A key the verifier holds for
another issuer is not a trusted key for this one.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast

from .identity import pubkey_from_did

if TYPE_CHECKING:
    from sm_signing import BindingStore, PinnedBinding, SigAlg, Signer

#: The ``extensions`` key that holds the hybrid container.
PQ_EXTENSION_KEY = "stellarminds.ai.hybrid_signatures"

#: Identifier of the hybrid profile the container follows. The post-quantum
#: signing input is this identifier, one zero byte, then the receipt's canonical
#: bytes (see :func:`sm_arp.pq_signing_input`).
PQ_PROFILE = "sm-signing/hybrid/v1"

#: Verification policies. ``auto`` is the default.
PQ_POLICIES = ("classical", "auto", "pq-required")

#: ``VerifyResult.pq_status`` values. ``not-checked`` is never ``verified``.
PQ_VERIFIED = "verified"
PQ_FAILED = "failed"
PQ_NOT_CHECKED = "not-checked"
PQ_STATUSES = (PQ_VERIFIED, PQ_FAILED, PQ_NOT_CHECKED)

#: ``VerifyResult.pq_reason`` when the post-quantum check did not run at all:
#: verification stopped before it, or the function does not evaluate it.
PQ_NOT_EVALUATED = "not-evaluated"

#: ``VerifyResult.pq_key_source`` values: where the ML-DSA key behind
#: ``pq_status`` came from. ``resolver``: the verifier's key resolver returned it.
#: ``pinned``: it is the key pinned for the issuer in the binding store.
#: ``inline``: only the receipt's own ``pub`` vouches for it.
PQ_KEY_RESOLVER = "resolver"
PQ_KEY_PINNED = "pinned"
PQ_KEY_INLINE = "inline"
PQ_KEY_SOURCES = (PQ_KEY_RESOLVER, PQ_KEY_PINNED, PQ_KEY_INLINE)

#: ``resolver(issuer_did, alg, kid) -> bytes | None``: the raw ML-DSA public key
#: the verifier trusts **for that issuer**, or ``None`` when it holds none.
#:
#: ``issuer_did`` is the Ed25519 ``did:key`` of the receipt being checked (the
#: receipt itself, or the grant or original it depends on, each with its own
#: issuer); ``alg`` and ``kid`` are those of the container entry, as plain
#: strings. A key is trusted only for the issuer it was registered for: a
#: resolver must never answer for one issuer with a key it holds for another, or
#: any participant whose key the verifier holds could sign as any other.
#:
#: It is asked for every container entry, with or without ``pub``, and a key it
#: returns is the key that is used: it is checked against ``kid``, and an entry
#: whose ``pub`` is a different key fails (``key-conflict``). When it returns
#: ``None``, the receipt's own ``pub`` is not trusted instead: a signature that
#: verifies only under ``pub`` is ``not-checked`` / ``key-untrusted`` (accepted
#: on the Ed25519 signature under ``auto``, rejected under ``pq-required``),
#: unless ``pq_trust_inline_pub`` is set. A resolver that holds a key for the
#: issuer and is asked about another ``kid`` may return the issuer's key all the
#: same: the entry then fails (``kid-mismatch``) under ``auto`` as well. The
#: simplest resolver, a map from ``issuer_did`` to that issuer's key, does exactly
#: that. A resolver that holds keys for the issuer may instead raise
#: :class:`PQKeyNotEnrolledError` for a ``kid`` that is none of them: the entry
#: then has no key, as with ``None``, and trust on first use
#: (``pq_trust_inline_pub``) is refused for that issuer. A resolver that returns
#: ``None`` for an issuer it holds keys for cannot be told apart from one that
#: has never heard of the issuer, so ``pq_trust_inline_pub`` is refused with
#: such a resolver: it is honoured only with a resolver marked issuer-aware
#: (:data:`PQ_ISSUER_AWARE_MARKER`), such as the one
#: :func:`pq_issuer_key_resolver` builds. If it raises anything else,
#: or returns anything but key bytes or ``None``, the receipt is rejected
#: (``resolver-error``).
PQKeyResolver = Callable[[str, str, str], bytes | None]

_INSTALL_HINT = "install the 'pq' extra: pip install 'sm-arp[pq]'"


class PQUnavailableError(RuntimeError):
    """A post-quantum operation was requested but the ``pq`` extra is not installed."""


class PQKeyNotEnrolledError(LookupError):
    """Raised by a key resolver: it holds ML-DSA keys for this issuer, and the
    key named by ``kid`` is not one of them.

    For that entry it means "no key", as ``None`` does, with one difference: the
    issuer is enrolled, so a key that only the receipt's own ``pub`` vouches for
    is never trusted for it, even with ``pq_trust_inline_pub=True``. Trust on
    first use applies only to an issuer the verifier has no record of. Under
    ``auto`` such an entry is ``not-checked`` / ``key-untrusted``, under
    ``pq-required`` the receipt is rejected, and with ``pq_pin_new`` the
    receipt's key is never pinned.
    """


#: The attribute that marks a key resolver as issuer-aware: one that, for an
#: issuer it holds keys for, raises :class:`PQKeyNotEnrolledError` for any other
#: ``kid`` instead of returning ``None``. ``pq_trust_inline_pub=True`` together
#: with a resolver is honoured only when the resolver carries this attribute set
#: to ``True``; otherwise verification raises ``ValueError``. A resolver that
#: returns ``None`` for an enrolled issuer's unknown ``kid`` cannot be told apart
#: from one that has never heard of the issuer, and trust on first use would then
#: let the receipt's own key stand in for the enrolled one.
#: :func:`pq_issuer_key_resolver` sets it; a caller-written resolver that keeps
#: the contract may set it itself (``resolver.__sm_pq_issuer_aware__ = True``).
PQ_ISSUER_AWARE_MARKER = "__sm_pq_issuer_aware__"
#: Former name of :data:`PQ_ISSUER_AWARE_MARKER`, kept as an alias.
PQ_ISSUER_AWARE_ATTR = PQ_ISSUER_AWARE_MARKER

#: Bounds on the map given to :func:`pq_issuer_key_resolver`.
MAX_TRUSTED_ISSUERS = 4096
MAX_KEYS_PER_ISSUER = 16
#: Bound on one multibase public key (an ML-DSA-87 key is 2,592 bytes).
MAX_PUB_CHARS = 4096
#: Bound on an issuer ``did:key`` before it is decoded.
MAX_ISSUER_CHARS = 256


def is_issuer_aware(resolver: object) -> bool:
    """Whether ``resolver`` is marked issuer-aware (:data:`PQ_ISSUER_AWARE_MARKER`)."""
    return getattr(resolver, PQ_ISSUER_AWARE_MARKER, False) is True


def require_issuer_aware(resolver: object, trust_inline_pub: bool) -> None:
    """Raise ``ValueError`` when ``trust_inline_pub`` is combined with a resolver
    that is not marked issuer-aware. Without a resolver, or without the switch,
    nothing is required."""
    if trust_inline_pub and resolver is not None and not is_issuer_aware(resolver):
        raise ValueError(
            "pq_trust_inline_pub=True with a key resolver needs an issuer-aware resolver: "
            "build it with sm_arp.pq_issuer_key_resolver(...), or set "
            f"{PQ_ISSUER_AWARE_MARKER} = True on a resolver that raises "
            "PQKeyNotEnrolledError (never returns None) for an unknown kid of an issuer "
            "it holds keys for"
        )


def pq_issuer_key_resolver(trusted: Mapping[str, Iterable[str]]) -> PQKeyResolver:
    """An issuer-aware :data:`PQKeyResolver` over ``trusted``: for each issuer (an
    Ed25519 ``did:key``), the ML-DSA public keys the verifier trusts **for that
    issuer**, each written as a container's ``pub`` member is: multibase
    (base58btc, leading ``z``) of ``multicodec || raw public key``.

    It returns a key only for the issuer it is listed under. Asked about a key it
    does not hold, for an issuer listed with at least one key, it raises
    :class:`PQKeyNotEnrolledError`, so ``pq_trust_inline_pub`` cannot put a key the
    receipt carries in place of the issuer's enrolled keys. Asked about an issuer
    it lists no key for, it returns ``None``. The resolver is marked issuer-aware
    (:data:`PQ_ISSUER_AWARE_MARKER`), so it may be combined with
    ``pq_trust_inline_pub=True``.

    Raises ``ValueError`` / ``TypeError`` for a map that is not of this shape (an
    issuer that is not an Ed25519 ``did:key``, a key that is not a multibase
    ML-DSA public key, more than :data:`MAX_TRUSTED_ISSUERS` issuers or
    :data:`MAX_KEYS_PER_ISSUER` keys for one), and :class:`PQUnavailableError`
    without the ``pq`` extra.
    """
    _require_implementation("a resolver over ML-DSA public keys")
    from sm_signing import SigningError, key_id, multikey_decode

    if not isinstance(trusted, Mapping):
        raise TypeError("trusted keys must be a mapping: issuer did:key -> list of public keys")
    if len(trusted) > MAX_TRUSTED_ISSUERS:
        raise ValueError(f"more than {MAX_TRUSTED_ISSUERS} issuers")
    by_issuer: dict[tuple[str, str, str], bytes] = {}
    enrolled: set[str] = set()
    for issuer, keys in trusted.items():
        if (
            not isinstance(issuer, str)
            or len(issuer) > MAX_ISSUER_CHARS
            or not _canonical_issuer(issuer)
        ):
            raise ValueError("an issuer is not an Ed25519 did:key")
        if isinstance(keys, str | bytes) or not isinstance(keys, Iterable):
            raise TypeError(f"the keys of {issuer} must be a list of multibase public keys")
        listed = list(keys)
        if len(listed) > MAX_KEYS_PER_ISSUER:
            raise ValueError(f"more than {MAX_KEYS_PER_ISSUER} keys for {issuer}")
        for encoded in listed:
            if not isinstance(encoded, str) or len(encoded) > MAX_PUB_CHARS:
                raise ValueError(f"a key of {issuer} is not a multibase ML-DSA public key")
            try:
                alg, raw = multikey_decode(encoded, max_len=MAX_PUB_CHARS)
            except (ValueError, SigningError) as exc:
                raise ValueError(
                    f"a key of {issuer} is not a multibase ML-DSA public key: {exc}"
                ) from exc
            if not alg.is_post_quantum:
                raise ValueError(f"a key of {issuer} is an {alg} key, not an ML-DSA public key")
            by_issuer[(issuer, str(alg), str(key_id(raw)))] = bytes(raw)
            enrolled.add(issuer)

    def resolve(issuer_did: str, alg: str, kid: str) -> bytes | None:
        found = by_issuer.get((issuer_did, str(alg), kid))
        if found is not None:
            return found
        if issuer_did in enrolled:
            raise PQKeyNotEnrolledError(
                f"key {kid} is not one of the keys trusted for {issuer_did}"
            )
        return None

    setattr(resolve, PQ_ISSUER_AWARE_MARKER, True)
    return resolve


@dataclass(frozen=True)
class PQCheck:
    """What the container establishes for a receipt whose Ed25519 signature verified."""

    #: The decision under the policy (the Ed25519 signature is already known good).
    accepted: bool
    #: The receipt carries the container.
    present: bool
    #: ``verified`` / ``failed`` / ``not-checked``.
    status: str
    #: Why ``status`` is what it is.
    reason: str
    #: One sentence for a human.
    detail: str
    #: ``resolver`` / ``pinned`` / ``inline``: where the key behind ``status`` came
    #: from. ``None`` when no key was used.
    key_source: str | None = None
    #: The binding store held a pin for the issuer, so a verified signature from
    #: the pinned key was required, under ``auto`` as well.
    pin_required: bool = False


def check_policy(policy: str) -> str:
    """Return ``policy`` if it names a policy; raise ``ValueError`` otherwise.

    A policy is the verifier's choice, never the receipt's, and an unknown name is
    a programming error: it must not silently select a weaker policy.
    """
    if not isinstance(policy, str) or policy not in PQ_POLICIES:
        raise ValueError(f"unknown pq_policy {policy!r}; expected one of {PQ_POLICIES}")
    return policy


def pq_available() -> bool:
    """Whether the hybrid profile implementation (the ``pq`` extra) can be imported.

    ``True`` does not promise that ML-DSA itself is usable: that also needs a
    build of the cryptography library with ML-DSA support, which the extra requires. A
    container whose signature cannot be computed for that reason is reported as
    ``not-checked`` / ``backend-unavailable``.

    An installed ``sm-signing`` older than the version the extra requires does not
    count: it does not apply the key-trust rules this module relies on.
    """
    return _load_verify_hybrid() is not None


def _load_verify_hybrid() -> Callable[..., Any] | None:
    """``sm_signing.verify_hybrid``, or ``None`` when the ``pq`` extra is missing.

    ``KeySource`` is imported with it on purpose. It exists only in the releases
    that apply the trusted-key rule of ``pq-required``, never pin implicitly and
    bound their input; an older install is treated as absent instead of being
    asked to enforce rules it does not have.
    """
    try:
        from sm_signing import KeySource, verify_hybrid  # noqa: F401
    except ImportError:
        return None
    return cast(Callable[..., Any], verify_hybrid)


def _require_implementation(what: str) -> None:
    """Raise :class:`PQUnavailableError` unless the profile implementation that
    verification uses is installed. Issuing is gated on the same probe as
    verifying, so an issuer cannot produce receipts it could not check itself."""
    if _load_verify_hybrid() is None:
        raise PQUnavailableError(f"{what} needs the hybrid profile implementation; {_INSTALL_HINT}")


def _canonical_issuer(subject: object) -> bool:
    """Whether ``subject`` is an Ed25519 ``did:key`` in its one canonical spelling.

    Used only when the ``pq`` extra is missing; with it, the profile
    implementation makes this check (and more) itself.
    """
    try:
        pubkey_from_did(cast(str, subject))
    except Exception:
        return False
    return True


class PinStage:
    """A binding store that holds new pins back until the verdict is in.

    Reads go through to the verifier's store. A pin requested during a
    verification (``pq_pin_new``) is recorded here instead of being written, and
    is visible to the rest of that verification: a second receipt of the same
    issuer (the original of a reversal) is then held to the staged key.
    :meth:`commit` writes the staged pins, and is called only after every check
    of the whole verification has accepted the receipt. A rejected receipt, at
    whatever stage it is rejected, leaves the verifier's store as it was.
    """

    def __init__(self, store: BindingStore) -> None:
        self._store = store
        self._staged: dict[str, PinnedBinding] = {}

    def get(self, subject: str) -> PinnedBinding | None:
        staged = self._staged.get(subject)
        return staged if staged is not None else self._store.get(subject)

    def pin(self, subject: str, alg: SigAlg, kid: str, *, pub: str | None = None) -> PinnedBinding:
        # Only the profile implementation calls this, so it is importable here.
        from sm_signing import BindingConflict, PinnedBinding

        existing = self.get(subject)
        if existing is not None:
            if (existing.alg, existing.kid) == (alg, kid):
                return existing
            raise BindingConflict(
                f"{subject} is already pinned to {existing.alg} {existing.kid}; "
                f"refusing {alg} {kid}"
            )
        binding = PinnedBinding(subject=subject, alg=alg, kid=kid, first_seen=time.time(), pub=pub)
        self._staged[subject] = binding
        return binding

    @property
    def pending(self) -> bool:
        """Whether any pin is waiting to be written."""
        return bool(self._staged)

    def commit(self) -> str | None:
        """Write the staged pins to the verifier's store.

        Returns ``None`` when every pin was written, otherwise the reason one was
        refused: another verification pinned a different key for that issuer in
        the meantime. The store is read for every staged issuer before anything
        is written, so a conflict that already exists writes nothing. Each write
        is the store's own atomic compare-and-set.

        The writes are not one transaction across issuers: a
        :class:`sm_signing.BindingStore` has no way to take a pin back. If another
        writer pins a different key for one staged issuer after that read and
        before its write, the result is a rejection, and the pins already written
        for the other issuers in this verification stay. Each of those is a pin
        this verification was entitled to write: every entry of that issuer's
        receipt verified under a key the verifier trusts for that issuer, and
        every other check of the verification passed. The losing issuer's pin is
        never written, and the store is never left holding two keys for one
        issuer.
        """
        staged, self._staged = self._staged, {}
        if not staged:
            # Nothing to write. Without the `pq` extra nothing is ever staged, and
            # the profile implementation is not imported.
            return None
        from sm_signing import BindingConflict

        for subject, binding in staged.items():
            current = self._store.get(subject)
            if current is not None and (current.alg, current.kid) != (binding.alg, binding.kid):
                return (
                    f"{subject} was pinned to {current.alg} {current.kid} while this "
                    f"receipt was being verified; refusing {binding.alg} {binding.kid}"
                )
        for subject, binding in staged.items():
            try:
                written = self._store.pin(subject, binding.alg, binding.kid, pub=binding.pub)
            except BindingConflict as exc:
                return str(exc)
            if (written.alg, written.kid) != (binding.alg, binding.kid):
                return (
                    f"{subject} is pinned to {written.alg} {written.kid}; "
                    f"refusing {binding.alg} {binding.kid}"
                )
        return None


def _resolver_for_issuer(
    resolver: PQKeyResolver | None, issuer_did: str, enrolled: set[tuple[str, str]]
) -> Callable[[Any, str], bytes | None] | None:
    """The verifier's resolver, narrowed to one issuer.

    The profile implementation asks ``(alg, kid)``. What it is given is a closure
    over the ``issuer_did`` of the receipt being checked, so the verifier's
    resolver always answers the question "is this the key of *this* issuer".
    A :class:`PQKeyNotEnrolledError` is answered with ``None`` and noted in
    ``enrolled``: no key for that entry, and no trust on first use for this
    issuer.
    """
    if resolver is None:
        return None

    def resolve(alg: Any, kid: str) -> bytes | None:
        try:
            return resolver(issuer_did, str(alg), kid)
        except PQKeyNotEnrolledError:
            enrolled.add((str(alg), kid))
            return None

    return resolve


def _check_without_implementation(
    present: bool, *, required: bool, binding_store: BindingStore | None, subject: str
) -> PQCheck:
    """The verdict of a verifier that has no profile implementation
    (``pq-signatures.md`` §5.3). Nothing in the container is examined.

    A binding store is still honoured as far as it can be: a pin is a commitment
    that a signature from the pinned key verifies, and that cannot be established
    here, so a receipt from a pinned issuer is rejected under ``auto`` too. The
    alternative, accepting it as "not checked", would let a missing dependency
    silently undo the pin.
    """
    status, reason = PQ_NOT_CHECKED, "backend-unavailable" if present else "no-container"
    detail = (
        f"the post-quantum container was not checked; {_INSTALL_HINT}"
        if present
        else "the receipt carries no post-quantum container"
    )
    if binding_store is None:
        return PQCheck(not required, present, status, reason, detail)
    if not _canonical_issuer(subject):
        return PQCheck(
            False,
            present,
            PQ_FAILED,
            "invalid-subject",
            "a binding store needs issuer_did to be a canonical Ed25519 did:key",
        )
    pinned = binding_store.get(subject) is not None
    if pinned:
        detail = (
            f"{subject} has a pinned post-quantum key, so a verified signature from "
            f"that key is required; {detail}"
        )
    return PQCheck(
        not required and not pinned, present, status, reason, detail, pin_required=pinned
    )


def find_container(receipt: object) -> tuple[bool, Any]:
    """``(present, value)`` for the hybrid container of ``receipt``.

    ``present`` is true when ``extensions`` is an object that has the
    :data:`PQ_EXTENSION_KEY` member, whatever its value. Never raises.
    """
    if not isinstance(receipt, dict):
        return False, None
    extensions = receipt.get("extensions")
    if not isinstance(extensions, dict) or PQ_EXTENSION_KEY not in extensions:
        return False, None
    return True, extensions[PQ_EXTENSION_KEY]


def sign_container(
    signers: Signer | Sequence[Signer],
    canonical_for: Callable[[dict[str, Any]], bytes],
    *,
    include_pub: bool,
) -> dict[str, Any]:
    """Build the signed container for a receipt.

    ``canonical_for(container)`` returns the receipt's canonical bytes with
    ``container`` embedded and without the Ed25519 ``signature``. It is called
    once, with the container whose entries have no ``sig`` yet.
    """
    _require_implementation("issuing a hybrid receipt")
    from sm_signing import complete_container, prepare_container

    prepared: dict[str, Any] = prepare_container(signers, include_pub=include_pub)
    completed: dict[str, Any] = complete_container(prepared, signers, canonical_for(prepared))
    return completed


def signing_input(container: Any, canonical_for: Callable[[dict[str, Any]], bytes]) -> bytes:
    """The exact bytes an ML-DSA key signs for a receipt that carries ``container``."""
    _require_implementation("computing the post-quantum signing input")
    from sm_signing import hybrid_signing_input, strip_signatures

    message: bytes = hybrid_signing_input(canonical_for(strip_signatures(container)))
    return message


def check(
    present: bool,
    container: Any,
    canonical_for: Callable[[dict[str, Any]], bytes],
    *,
    policy: str,
    resolver: PQKeyResolver | None,
    binding_store: BindingStore | None,
    subject: str,
    trust_inline_pub: bool = False,
    pin_new: bool = False,
) -> PQCheck:
    """Decide what the container adds, under ``policy``, for a receipt whose
    Ed25519 signature the caller has already verified.

    This function never sees the Ed25519 signature, so it cannot know that it
    verified. It therefore never pins: ``pin_new=True`` raises ``ValueError``.
    Pin through :func:`sm_arp.verify_signature`, :func:`sm_arp.verify_receipt`
    and the other ``verify_*`` functions, which check the Ed25519 signature first
    and pin only after every check has accepted the receipt.

    See :func:`_check` for the rest of the contract.
    """
    require_issuer_aware(resolver, trust_inline_pub)
    if pin_new:
        raise ValueError(
            "check() never pins: it cannot see the Ed25519 signature. Pass "
            "pq_pin_new to sm_arp.verify_signature or sm_arp.verify_receipt instead"
        )
    return _check(
        present,
        container,
        canonical_for,
        policy=policy,
        resolver=resolver,
        binding_store=binding_store,
        subject=subject,
        trust_inline_pub=trust_inline_pub,
    )


def _check(
    present: bool,
    container: Any,
    canonical_for: Callable[[dict[str, Any]], bytes],
    *,
    policy: str,
    resolver: PQKeyResolver | None,
    binding_store: BindingStore | None,
    subject: str,
    trust_inline_pub: bool = False,
    pin_new: bool = False,
) -> PQCheck:
    """Decide what the container adds, under ``policy``, for a receipt whose
    Ed25519 signature has already verified.

    Only the ``verify_*`` functions of :mod:`sm_arp.receipts` call this, each
    after the receipt's Ed25519 signature has verified. With ``pin_new``,
    ``binding_store`` must be a :class:`PinStage`: the pin is only staged here,
    and written by the caller once every check has accepted the receipt.

    ``subject`` is the receipt's ``issuer_did``: the Ed25519 identity whose key
    verified the signature. It is the issuer ``resolver`` is asked about, and
    what a pin in ``binding_store`` is looked up (and, with ``pin_new``, recorded)
    under, so with a store it must be the canonical spelling of that ``did:key``;
    any other spelling is rejected (``invalid-subject``) instead of being treated
    as a second, unpinned name.

    ``trust_inline_pub`` lets a key that only the receipt's own ``pub`` vouches
    for satisfy ``pq-required`` (trust on first use). It applies only to an
    issuer the verifier has no record of: when the resolver raised
    :class:`PQKeyNotEnrolledError` for this issuer, or the issuer is pinned, a
    receipt key that differs from the enrolled one is treated exactly as without
    the switch (never trusted, never pinned). When ``resolver`` is given and holds no key for
    this issuer, a signature that verifies only under ``pub`` is ``not-checked`` /
    ``key-untrusted`` under ``auto`` too (accepted on the Ed25519 signature,
    unless the issuer is pinned), not ``verified``: an unknown key is not an
    inline key. ``pin_new`` lets an accepted receipt whose every entry verified
    pin its key for an issuer that has no pin yet, and only a key the resolver
    returned for this issuer; a key from ``pub`` alone is pinned only with
    ``trust_inline_pub`` (trust on first use). Verification never writes to the
    store otherwise. A caller that still has checks to make
    after this one passes a :class:`PinStage` as ``binding_store`` and commits it
    when the last check has passed.

    Never raises for a bad receipt, nor for a resolver that raises. An exception
    raised by ``binding_store`` itself propagates: it says the store is
    unavailable, which is not a property of the receipt. With the ``pq`` extra
    missing, a container is not examined at all: ``auto`` accepts on the Ed25519
    signature and says so (``not-checked`` / ``backend-unavailable``) unless the
    issuer is pinned; ``pq-required`` rejects.
    """
    if policy == "classical":
        return PQCheck(
            True,
            present,
            PQ_NOT_CHECKED,
            "policy-classical",
            "policy 'classical' ignores the post-quantum container",
        )
    required = policy == "pq-required"
    if not present and binding_store is None:
        # Nothing to check and no pin to consult: the profile implementation is
        # not needed, and not imported.
        return PQCheck(
            not required,
            False,
            PQ_NOT_CHECKED,
            "no-container",
            "the receipt carries no post-quantum container",
        )
    if pin_new and not isinstance(binding_store, PinStage):
        # A pin is written only by the caller that saw every check pass.
        raise ValueError("pin_new needs a PinStage in front of the binding store")
    verify_hybrid = _load_verify_hybrid()
    if verify_hybrid is None:
        return _check_without_implementation(
            present, required=required, binding_store=binding_store, subject=subject
        )
    if present and container is None:
        return PQCheck(
            False, True, PQ_FAILED, "malformed-container", "container must be a JSON object"
        )
    enrolled: set[tuple[str, str]] = set()
    narrowed = _resolver_for_issuer(resolver, subject, enrolled)
    resolved: dict[tuple[str, str], bytes] = {}

    def remembering(alg: Any, kid: str) -> bytes | None:
        # The narrowed resolver, remembering the keys it returned so that a pin
        # records exactly the key the resolver vouched for.
        key = cast(Callable[[Any, str], Any], narrowed)(alg, kid)
        if isinstance(key, bytes | bytearray | memoryview):
            resolved[(str(alg), kid)] = bytes(key)
        return cast("bytes | None", key)

    try:
        # The profile never pins here: which key may be pinned is decided below.
        result = verify_hybrid(
            container if present else None,
            canonical_for,
            classical_ok=True,
            policy=policy,
            resolver=remembering if narrowed is not None else None,
            binding_store=binding_store,
            subject=subject if binding_store is not None else None,
            trust_inline_pub=trust_inline_pub,
            pin_new=False,
        )
    except RecursionError:
        return PQCheck(
            False,
            present,
            PQ_FAILED,
            "malformed-container",
            "container is nested too deeply to process",
        )
    checked = PQCheck(
        bool(result.accepted),
        present,
        str(result.pq_status),
        str(result.reason),
        str(result.detail),
        key_source=None if result.key_source is None else str(result.key_source),
        pin_required=bool(result.pin_required),
    )
    # Trust on first use is for an issuer the verifier has no record of. When the
    # resolver said it holds keys for this issuer, a receipt key is treated as
    # without the switch. (A pinned issuer needs nothing here: the profile
    # implementation already refuses any key but the pinned one.)
    trust_inline = trust_inline_pub and not enrolled
    if (
        resolver is not None
        and not trust_inline
        and checked.status == PQ_VERIFIED
        and checked.key_source == PQ_KEY_INLINE
    ):
        # The verifier has a resolver, and it holds no key for this issuer under
        # any ``kid`` that verified. An unknown key is not an inline key: the
        # signature is not counted as if there were no resolver at all.
        holds = (
            "holds other keys for this issuer, so pq_trust_inline_pub does not apply"
            if enrolled
            else "holds no such key for this issuer"
        )
        checked = PQCheck(
            policy == "auto" and not checked.pin_required,
            present,
            PQ_NOT_CHECKED,
            "key-untrusted",
            f"the ML-DSA signature verifies only under the receipt's own 'pub'; the key "
            f"resolver {holds} ({subject}); the post-quantum signature is not trusted",
            key_source=PQ_KEY_INLINE,
            pin_required=checked.pin_required,
        )
    if pin_new and binding_store is not None and checked.accepted and not checked.pin_required:
        return _pin(checked, result, container, binding_store, subject, resolved, trust_inline)
    return checked


def _pin(
    checked: PQCheck,
    result: Any,
    container: Any,
    binding_store: BindingStore,
    subject: str,
    resolved: dict[tuple[str, str], bytes],
    trust_inline_pub: bool,
) -> PQCheck:
    """With ``pin_new``: pin the issuer's key when that is allowed, else nothing.

    A key is pinned only when every entry verified, and only a key the verifier
    already trusts for the issuer: one its resolver returned. A key that nothing
    but the receipt's own ``pub`` vouches for is pinned only with
    ``trust_inline_pub`` (trust on first use); otherwise whoever can produce the
    Ed25519 signature could pin a key of their own and lock the real signer out.
    Of the entries, the strongest suite is pinned, whatever their order.
    """
    from sm_signing import BindingConflict, SigAlg, multikey_decode, multikey_encode

    entries = tuple(result.entries)
    if checked.status != PQ_VERIFIED or not entries:
        return checked
    if any(str(e.status) != PQ_VERIFIED for e in entries):
        return checked
    if any(str(e.key_source) == PQ_KEY_INLINE for e in entries) and not trust_inline_pub:
        return checked
    choice = max(entries, key=lambda e: _suite_strength(str(e.alg)))
    alg, kid = SigAlg(str(choice.alg)), str(choice.kid)
    key = resolved.get((str(alg), kid))
    if key is None:
        key = _inline_key(container, str(alg), kid, multikey_decode)
    if key is None:  # cannot happen for an entry that verified; never pin a guess
        return checked
    try:
        binding = binding_store.pin(subject, alg, kid, pub=multikey_encode(alg, key))
    except BindingConflict as exc:
        reason = str(exc)
    else:
        if (binding.alg, binding.kid) == (alg, kid):
            return checked
        reason = f"{subject} is pinned to {binding.alg} {binding.kid}; refusing {alg} {kid}"
    return PQCheck(False, checked.present, PQ_FAILED, "binding-mismatch", reason)


def _suite_strength(alg: str) -> int:
    """Orders ``ml-dsa-44`` < ``ml-dsa-65`` < ``ml-dsa-87``."""
    digits = alg.rsplit("-", 1)[-1]
    return int(digits) if digits.isdigit() else 0


def _inline_key(
    container: Any, alg: str, kid: str, decode: Callable[[str], tuple[Any, bytes]]
) -> bytes | None:
    """The raw key the container's own ``pub`` gives for ``(alg, kid)``."""
    for entry in container.get("signatures", ()) if isinstance(container, dict) else ():
        if isinstance(entry, dict) and entry.get("alg") == alg and entry.get("kid") == kid:
            pub = entry.get("pub")
            if isinstance(pub, str):
                try:
                    return decode(pub)[1]
                except Exception:
                    return None
    return None
