"""Vector generator for the optional post-quantum signatures profile of ARP v0.1.

Writes ``vectors/arp/0.1-pq-signatures/``. The profile is specified in
``spec/arp/0.1/pq-signatures.md``; how its vectors are run is in
``spec/arp/0.1/conformance.md`` §2.1.

These vectors are kept apart from ``vectors/arp/0.1/`` on purpose. That directory
is the plain ``arp/0.1`` corpus: every conformant runtime runs all of it, and a
conformance badge pins it by digest. The profile is optional, so its vectors must
not change that corpus or its digest.

**Not reproducible byte for byte.** Keys are derived from fixed seeds, so every
``issuer_did``, ``kid`` and ``pub`` is stable. ML-DSA signing (FIPS 204) is
randomized, so each run produces different ``sig`` values, and with them
different Ed25519 signatures and chain links. The committed files are the
reference; tests read them and never regenerate. For that reason this tool never
re-signs an existing vector unless it is told to (``--force`` for all of them,
``--resign <id>`` for the ones named): it keeps the ``receipt`` that is on disk,
byte for byte, and rewrites only what is stated about it (the description, the
expected verdicts, the keys a verifier is given).

Like ``_vector_gen.py``, this builds receipts directly (JCS + raw keys) and does
not call ``sm_arp.issue_receipt``: the library is then tested against receipts it
did not produce. Container handling and ML-DSA go through the public API of the
``sm-signing`` package (the ``pq`` extra).

Each output file extends the plain vector shape with::

    "profile":          "pq-signatures",
    "expected_outcome": <verdict of a verifier that does NOT implement the
                         profile: any arp/0.1 verifier, policy "classical">,
    "expected_pq": {    <verdict of a verifier that implements the profile and
                         has an ML-DSA backend, per policy, in the vector's base
                         configuration: a key resolver over "pq_trusted_keys" if
                         the vector has that member, otherwise no resolver; no
                         binding store; a receipt's own "pub" not trusted>
      "auto":        {"outcome": ..., "pq_status": ..., "pq_reason": ...,
                      "pq_key_source": ...},
      "pq-required": {"outcome": ..., "pq_status": ..., "pq_reason": ...,
                      "pq_key_source": ...}
    },
    "pq_trusted_keys":  {"<issuer did>": {"<kid>": "<multibase>"}}
                                                   # optional: the keys the
                                                   # verifier trusts (its key
                                                   # resolver), each for the
                                                   # issuer it is listed under
                                                   # and for nobody else
    "pq_variants": {    <optional: the same receipt judged by a verifier that is
                         configured differently. Each variant states its whole
                         configuration and the verdicts under it>
      "<name>": {
        "description":         "...",
        "pq_trusted_keys":     {"<issuer did>": {"<kid>": "<multibase>"}},  # optional
        "pq_pinned_keys":      {"<issuer did>": {"alg": ..., "kid": ...,
                                                 "pub": ...}},    # optional
        "pq_trust_inline_pub": true,                              # optional
        "expected_pq":         {"auto": {...}, "pq-required": {...}}
      }
    },
    "pq_signing_input_sha256": "<hex>"             # optional: SHA-256 of the
                                                   # ML-DSA signing input

``pq_key_source`` is ``resolver``, ``pinned`` or ``inline``; it is left out where
no key was used.

Usage (from the repo root, with the ``pq`` extra installed)::

    python -m conformance.arp._pq_vector_gen            # write missing vectors;
                                                        # refresh what is stated
                                                        # about existing ones
    python -m conformance.arp._pq_vector_gen --force    # re-sign and overwrite all
    python -m conformance.arp._pq_vector_gen --resign pq-01-hybrid-with-pub \\
        --resign pq-10-hybrid-chain-linked              # re-sign only these two
                                                        # (pq-10 links to pq-01,
                                                        # so they go together)
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from sm_signing import (
    SigAlg,
    Signer,
    complete_container,
    hybrid_signing_input,
    key_id,
    load_signer,
    multikey_encode,
    prepare_container,
    strip_signatures,
)

from conformance.arp._vector_gen import (
    COUNTERPARTY_DID,
    ISSUER_DID,
    ISSUER_SK,
    OTHER_ISSUER_DID,
    base_receipt,
    keys_b64,
    receipt_hash_chain_link,
    sign_receipt,
    signing_bytes,
)

PROFILE = "pq-signatures"
EXTENSION_KEY = "stellarminds.ai.hybrid_signatures"
SPEC = "pq-signatures.md"

# ML-DSA-65 keys from fixed 32-byte seeds (FIPS 204 key generation from a seed is
# deterministic). The second key never signs: it only supplies a `kid` that does
# not belong to the first.
PQ_ISSUER_SEED = b"arp-vector-pq-issuer-seed-32by!!"
PQ_OTHER_SEED = b"arp-vector-pq-other-seed-32byt!!"
assert len(PQ_ISSUER_SEED) == 32
assert len(PQ_OTHER_SEED) == 32

PQ_ALG = SigAlg.ML_DSA_65
PQ_ISSUER: Signer = load_signer(PQ_ALG, PQ_ISSUER_SEED)
PQ_OTHER: Signer = load_signer(PQ_ALG, PQ_OTHER_SEED)

OUTPUT_DIR = Path(__file__).resolve().parent.parent.parent / "vectors" / "arp" / "0.1-pq-signatures"

ISSUER_KID = key_id(PQ_ISSUER.public_key_bytes())
ISSUER_PUB = multikey_encode(PQ_ALG, PQ_ISSUER.public_key_bytes())
OTHER_KID = key_id(PQ_OTHER.public_key_bytes())
OTHER_PUB = multikey_encode(PQ_ALG, PQ_OTHER.public_key_bytes())

# What a verifier may hold before it sees a receipt. A resolver's keys are held
# per issuer: `{issuer_did: {kid: pub}}`. OTHER_ISSUER_DID is another identity the
# verifier also knows; it issues none of these receipts.
ISSUER_KEY_RESOLVED = {ISSUER_DID: {ISSUER_KID: ISSUER_PUB}}
OTHER_KEY_RESOLVED = {ISSUER_DID: {OTHER_KID: OTHER_PUB}}
# The issuer's real key, registered for somebody else only.
ISSUER_KEY_FOR_ANOTHER_ISSUER = {OTHER_ISSUER_DID: {ISSUER_KID: ISSUER_PUB}}
# Both identities are known, and the key that signed belongs to the other one.
KEYS_SWAPPED = {
    ISSUER_DID: {OTHER_KID: OTHER_PUB},
    OTHER_ISSUER_DID: {ISSUER_KID: ISSUER_PUB},
}
ISSUER_KEY_PINNED = {ISSUER_DID: {"alg": str(PQ_ALG), "kid": ISSUER_KID, "pub": ISSUER_PUB}}
OTHER_KEY_PINNED = {ISSUER_DID: {"alg": str(PQ_ALG), "kid": OTHER_KID, "pub": OTHER_PUB}}


def _expect(outcome: str, status: str, reason: str, key_source: str | None = None) -> dict:
    expected = {"outcome": outcome, "pq_status": status, "pq_reason": reason}
    if key_source is not None:
        expected["pq_key_source"] = key_source
    return expected


def _verified(key_source: str) -> dict:
    return _expect("verify_pass", "verified", "verified", key_source)


def _pq_fail(reason: str, status: str = "failed", key_source: str | None = None) -> dict:
    return _expect("pq_signature_fail", status, reason, key_source)


def _both(expected: dict) -> dict:
    return {"auto": dict(expected), "pq-required": dict(expected)}


def _inline_only() -> dict:
    """A signature that verifies, but only under the receipt's own ``pub``:
    enough for ``auto``, not for ``pq-required``."""
    return {
        "auto": _verified("inline"),
        "pq-required": _pq_fail("key-untrusted", status="not-checked", key_source="inline"),
    }


def _both_untrusted() -> dict:
    """A signature that verifies only under the receipt's own ``pub``, judged by
    a verifier whose resolver holds no key for the issuer: ``auto`` accepts on
    the Ed25519 signature without counting it, ``pq-required`` rejects."""
    return {
        "auto": _expect("verify_pass", "not-checked", "key-untrusted", "inline"),
        "pq-required": _pq_fail("key-untrusted", status="not-checked", key_source="inline"),
    }


def _variant(
    description: str,
    expected_pq: dict,
    *,
    pq_trusted_keys: dict | None = None,
    pq_pinned_keys: dict | None = None,
    pq_trust_inline_pub: bool = False,
) -> dict:
    """One alternative verifier configuration for a vector, and its verdicts."""
    variant: dict[str, Any] = {"description": description}
    if pq_trusted_keys is not None:
        variant["pq_trusted_keys"] = pq_trusted_keys
    if pq_pinned_keys is not None:
        variant["pq_pinned_keys"] = pq_pinned_keys
    if pq_trust_inline_pub:
        variant["pq_trust_inline_pub"] = True
    variant["expected_pq"] = expected_pq
    return variant


# ── building hybrid receipts ───────────────────────────────────────


def _message(receipt_id: str, issued_at: str, human_summary: str) -> dict:
    r = base_receipt(
        receipt_id=receipt_id,
        issued_at=issued_at,
        category="message_sent",
        human_summary=human_summary,
    )
    r["action"]["counterparty_did"] = COUNTERPARTY_DID
    return r


def hybrid_sign(receipt: dict, *, include_pub: bool = True) -> dict:
    """Nested signing (pq-signatures.md §4): ML-DSA over the body without
    ``signature`` and without ``sig``, then Ed25519 over the finished body."""
    receipt.setdefault("extensions", {})
    receipt["extensions"][EXTENSION_KEY] = prepare_container(PQ_ISSUER, include_pub=include_pub)
    receipt["extensions"][EXTENSION_KEY] = complete_container(
        receipt["extensions"][EXTENSION_KEY], PQ_ISSUER, signing_bytes(receipt)
    )
    return sign_receipt(ISSUER_SK, receipt)


def hybrid_sign_entry(receipt: dict, entry: dict) -> dict:
    """Like :func:`hybrid_sign`, for an entry :func:`complete_container` would
    refuse to sign (a wrong ``kid``, an unknown ``alg``). The ML-DSA signature is
    valid over the body exactly as it stands, so the entry's stated defect is the
    only thing wrong with the receipt."""
    receipt.setdefault("extensions", {})
    receipt["extensions"][EXTENSION_KEY] = {"v": 1, "signatures": [dict(entry)]}
    sig = PQ_ISSUER.sign(hybrid_signing_input(signing_bytes(receipt)))
    signed = {"alg": entry["alg"], "kid": entry["kid"], "sig": base64.b64encode(sig).decode()}
    signed.update({k: v for k, v in entry.items() if k not in signed})
    receipt["extensions"][EXTENSION_KEY]["signatures"] = [signed]
    return sign_receipt(ISSUER_SK, receipt)


def pq_signing_input_sha256(receipt: dict) -> str:
    """SHA-256 (hex) of the bytes the ML-DSA key signs for ``receipt``."""
    body = copy.deepcopy(receipt)
    body["extensions"][EXTENSION_KEY] = strip_signatures(body["extensions"][EXTENSION_KEY])
    return hashlib.sha256(hybrid_signing_input(signing_bytes(body))).hexdigest()


def pq_keys_b64() -> dict:
    """The issuer's ML-DSA-65 seed, so a verifier can rebuild or vary the vectors."""
    return {"pq_issuer": base64.b64encode(PQ_ISSUER_SEED).decode("ascii")}


def emit(
    name: str,
    description: str,
    spec_ref: str,
    expected_outcome: str,
    expected_pq: dict,
    build: Callable[[], dict],
    *,
    resign: Resign,
    pq_trusted_keys: dict | None = None,
    pq_variants: dict | None = None,
    with_signing_input: bool = True,
) -> dict:
    """Write one vector and return the receipt that is on disk afterwards.

    ``build`` makes (and signs) the receipt. It is called only when the vector
    does not exist yet, with ``--force``, or when the vector is named by
    ``--resign``. Otherwise the receipt already on disk is kept exactly as it is,
    and only what is stated about it is rewritten, so a vector that links to it
    links to the committed bytes.
    """
    path = OUTPUT_DIR / f"{name}.json"
    before = path.read_text() if path.exists() else None
    force = resign.applies_to(name)
    receipt: dict = build() if before is None or force else json.loads(before)["receipt"]
    body: dict = {
        "id": name,
        "description": description,
        "spec_ref": spec_ref,
        "profile": PROFILE,
        "expected_outcome": expected_outcome,
        "expected_pq": expected_pq,
        "verifier_mode": "strict",
    }
    if pq_trusted_keys is not None:
        body["pq_trusted_keys"] = pq_trusted_keys
    if pq_variants is not None:
        body["pq_variants"] = pq_variants
    if with_signing_input:
        body["pq_signing_input_sha256"] = pq_signing_input_sha256(receipt)
    body["private_keys"] = {**keys_b64(), **pq_keys_b64()}
    body["receipt"] = receipt
    after = json.dumps(body, indent=2, ensure_ascii=False) + "\n"
    if after == before:
        print(f"  kept       {path.name}")
    else:
        path.write_text(after)
        if before is None or force:
            print(f"  wrote      {path.name}")
        else:
            print(f"  refreshed  {path.name} (receipt kept; what is stated about it rewritten)")
    return receipt


class Resign:
    """Which vectors to sign again: all of them, or the ones named."""

    def __init__(self, everything: bool = False, names: tuple[str, ...] = ()) -> None:
        self.everything = everything
        self.names = set(names)

    def applies_to(self, name: str) -> bool:
        return self.everything or name in self.names


# ── individual vectors ─────────────────────────────────────────────

TRUSTED_KEY = (
    "The verifier's key resolver holds the issuer's ML-DSA key, registered for this "
    "issuer, so the key is one the verifier trusts and the resolver is where it comes "
    "from, although the receipt also carries it in 'pub'."
)
KEY_FOR_ANOTHER_ISSUER = (
    "The verifier's key resolver holds this very ML-DSA key, registered for a different "
    "issuer. A key is trusted for the issuer it is registered for and for nobody else, so "
    "for this receipt the verifier has no trusted key at all."
)


def vector_pq_01_hybrid_with_pub(resign: Resign) -> dict:
    def build() -> dict:
        return hybrid_sign(
            _message(
                "a1a1a1a1-a1a1-4a1a-8a1a-a1a1a1a1a1a1",
                "2026-12-04T10:00:00Z",
                "Sent the signed supplier agreement to Example Stationery Ltd.",
            )
        )

    return emit(
        "pq-01-hybrid-with-pub",
        "Hybrid receipt: Ed25519 signature plus one ML-DSA-65 signature, public key carried "
        "in 'pub'. Every arp/0.1 verifier accepts it. A verifier that implements the profile "
        "and has no key of its own for the issuer verifies the ML-DSA signature under the "
        "key in 'pub': 'auto' accepts and reports the key as 'inline'; 'pq-required' MUST "
        "reject, because nothing but the receipt vouches for that key. The variants give "
        "the verdicts of a verifier that trusts the key for this issuer, trusts it for a "
        "different issuer only, holds another key for this issuer, pinned it, pinned "
        "another key, or opted in to trusting 'pub'.",
        f"{SPEC} §3, §4, §5, §6.3; spec.md §12.1",
        "verify_pass",
        _inline_only(),
        build,
        resign=resign,
        pq_variants={
            "trusted-key": _variant(
                TRUSTED_KEY,
                _both(_verified("resolver")),
                pq_trusted_keys=ISSUER_KEY_RESOLVED,
            ),
            "key-trusted-for-another-issuer": _variant(
                KEY_FOR_ANOTHER_ISSUER + " 'pq-required' MUST reject. A verifier that has a "
                "resolver and finds no key for this issuer does not fall back to 'pub' as if "
                "it had none: the key is unknown, not inline, so 'auto' accepts on the "
                "Ed25519 signature and reports the post-quantum signature as not checked "
                "('key-untrusted').",
                _both_untrusted(),
                pq_trusted_keys=ISSUER_KEY_FOR_ANOTHER_ISSUER,
            ),
            "issuer-registered-with-another-key": _variant(
                "The verifier's key resolver holds a key for the receipt's issuer, and it "
                "is not the key that signed; the key that signed is registered for a "
                "different issuer. This is what one registered participant signing in "
                "another's name looks like. The resolver answers with the key it holds for "
                "the receipt's issuer, which is not the key 'kid' names: rejected under "
                "'auto' as well as 'pq-required'.",
                _both(_pq_fail("kid-mismatch", key_source="resolver")),
                pq_trusted_keys=KEYS_SWAPPED,
            ),
            "pinned-key": _variant(
                "The verifier's binding store holds this ML-DSA key as the pin for the "
                "receipt's issuer_did. The pinned key is a trusted key.",
                _both(_verified("pinned")),
                pq_pinned_keys=ISSUER_KEY_PINNED,
            ),
            "pinned-other-key": _variant(
                "The verifier's binding store holds a different ML-DSA key as the pin for "
                "the receipt's issuer_did. The signature verifies, but not from the pinned "
                "key: rejected under 'auto' as well as 'pq-required'.",
                _both(_pq_fail("binding-mismatch")),
                pq_pinned_keys=OTHER_KEY_PINNED,
            ),
            "trust-inline-pub": _variant(
                "The verifier opted in to counting a key that only 'pub' vouches for. "
                "'pq-required' then accepts, and the key is still reported as 'inline'.",
                _both(_verified("inline")),
                pq_trust_inline_pub=True,
            ),
        },
    )


def vector_pq_02_without_pub_key_resolved(resign: Resign) -> None:
    def build() -> dict:
        return hybrid_sign(
            _message(
                "a2a2a2a2-a2a2-4a2a-8a2a-a2a2a2a2a2a2",
                "2026-12-04T10:05:00Z",
                "Confirmed the delivery window with the courier.",
            ),
            include_pub=False,
        )

    emit(
        "pq-02-hybrid-without-pub-key-resolved",
        "Hybrid receipt without 'pub' (the small form). The verifier is given the key in "
        "pq_trusted_keys, as its key resolver would supply it by (issuer, alg, kid), and "
        "verifies the ML-DSA signature. The variant registers the same key for a different "
        "issuer only: the signature can then not be checked for this receipt.",
        f"{SPEC} §3, §5, §8",
        "verify_pass",
        _both(_verified("resolver")),
        build,
        resign=resign,
        pq_trusted_keys=ISSUER_KEY_RESOLVED,
        pq_variants={
            "key-trusted-for-another-issuer": _variant(
                KEY_FOR_ANOTHER_ISSUER + " The receipt carries no 'pub', so there is no "
                "key to check the signature with: 'auto' accepts on the Ed25519 signature "
                "and reports the post-quantum signature as not checked; 'pq-required' "
                "MUST reject. Reporting 'verified' here is the defect this variant is for.",
                {
                    "auto": _expect("verify_pass", "not-checked", "key-unavailable"),
                    "pq-required": _pq_fail("key-unavailable", status="not-checked"),
                },
                pq_trusted_keys=ISSUER_KEY_FOR_ANOTHER_ISSUER,
            ),
        },
    )


def vector_pq_03_without_pub_key_unavailable(resign: Resign) -> None:
    def build() -> dict:
        return hybrid_sign(
            _message(
                "a3a3a3a3-a3a3-4a3a-8a3a-a3a3a3a3a3a3",
                "2026-12-04T10:10:00Z",
                "Asked the landlord to renew the parking permit.",
            ),
            include_pub=False,
        )

    emit(
        "pq-03-hybrid-without-pub-key-unavailable",
        "Hybrid receipt without 'pub', and the verifier has no key for its 'kid'. The ML-DSA "
        "signature cannot be checked: 'auto' accepts on the Ed25519 signature and MUST report "
        "the post-quantum signature as not checked; 'pq-required' MUST reject.",
        f"{SPEC} §5, §6.3",
        "verify_pass",
        {
            "auto": _expect("verify_pass", "not-checked", "key-unavailable"),
            "pq-required": _pq_fail("key-unavailable", status="not-checked"),
        },
        build,
        resign=resign,
        pq_variants={
            "pinned-key": _variant(
                "The verifier's binding store holds the issuer's ML-DSA key as the pin for "
                "the receipt's issuer_did, with the key itself recorded. The pin is then "
                "the source of the key the receipt does not carry.",
                _both(_verified("pinned")),
                pq_pinned_keys=ISSUER_KEY_PINNED,
            ),
        },
    )


def vector_pq_04_pq_signature_tampered(resign: Resign) -> None:
    def build() -> dict:
        r = hybrid_sign(
            _message(
                "a4a4a4a4-a4a4-4a4a-8a4a-a4a4a4a4a4a4",
                "2026-12-04T10:15:00Z",
                "Told the bank to release the escrow payment.",
            )
        )
        entry = r["extensions"][EXTENSION_KEY]["signatures"][0]
        sig = bytearray(base64.b64decode(entry["sig"]))
        sig[0] ^= 0xFF
        entry["sig"] = base64.b64encode(bytes(sig)).decode("ascii")
        # Re-signed by the issuer's Ed25519 key: the classical signature is valid over
        # the body that holds the broken ML-DSA signature. This is what a forger who
        # holds (or can break) only the Ed25519 key can produce.
        return sign_receipt(ISSUER_SK, r)

    emit(
        "pq-04-pq-signature-tampered",
        "The ML-DSA signature was altered and the receipt re-signed with the issuer's Ed25519 "
        "key, so the Ed25519 signature is valid. A verifier that does not implement the "
        "profile accepts it; one that does MUST reject it under 'auto' and 'pq-required', "
        "whether the key comes from 'pub' or from its own resolver.",
        f"{SPEC} §5, §9",
        "verify_pass",
        _both(_pq_fail("bad-signature", key_source="inline")),
        build,
        resign=resign,
        pq_variants={
            "trusted-key": _variant(
                TRUSTED_KEY,
                _both(_pq_fail("bad-signature", key_source="resolver")),
                pq_trusted_keys=ISSUER_KEY_RESOLVED,
            ),
        },
    )


def vector_pq_05_kid_mismatch(resign: Resign) -> None:
    def build() -> dict:
        r = _message(
            "a5a5a5a5-a5a5-4a5a-8a5a-a5a5a5a5a5a5",
            "2026-12-04T10:20:00Z",
            "Filed the quarterly sales tax return.",
        )
        entry = {
            "alg": str(PQ_ALG),
            "kid": OTHER_KID,  # not the key in 'pub'
            "pub": ISSUER_PUB,
        }
        return hybrid_sign_entry(r, entry)

    emit(
        "pq-05-kid-mismatch",
        "'kid' is the SHA-256 of a different public key than the one in 'pub'. Both "
        "signatures are otherwise valid over the receipt as it stands. A verifier that "
        "implements the profile MUST reject it: the key that is named is not the key that is "
        "carried.",
        f"{SPEC} §3, §5",
        "verify_pass",
        _both(_pq_fail("kid-mismatch", key_source="inline")),
        build,
        resign=resign,
        pq_variants={
            "resolver-has-named-key": _variant(
                "The verifier's key resolver holds, for this issuer, the key that 'kid' "
                "names. The receipt "
                "carries another key in 'pub'. The resolver's key is the one that counts, "
                "and a 'pub' that differs from it rejects the receipt.",
                _both(_pq_fail("key-conflict", key_source="resolver")),
                pq_trusted_keys=OTHER_KEY_RESOLVED,
            ),
        },
    )


def vector_pq_06_unknown_alg(resign: Resign) -> None:
    def build() -> dict:
        r = _message(
            "a6a6a6a6-a6a6-4a6a-8a6a-a6a6a6a6a6a6",
            "2026-12-04T10:25:00Z",
            "Cancelled the unused software subscription.",
        )
        entry = {"alg": "ml-dsa-99", "kid": ISSUER_KID, "pub": ISSUER_PUB}
        return hybrid_sign_entry(r, entry)

    emit(
        "pq-06-unknown-alg",
        "The entry names an algorithm outside the profile ('ml-dsa-99'). A verifier that "
        "implements the profile MUST reject it rather than skip the entry: an algorithm it "
        "cannot evaluate is not a verified signature.",
        f"{SPEC} §3, §5",
        "verify_pass",
        _both(_pq_fail("unknown-alg")),
        build,
        resign=resign,
    )


def vector_pq_07_malformed_container(resign: Resign) -> None:
    def build() -> dict:
        r = _message(
            "a7a7a7a7-a7a7-4a7a-8a7a-a7a7a7a7a7a7",
            "2026-12-04T10:30:00Z",
            "Rescheduled the dentist appointment to Tuesday.",
        )
        r["extensions"] = {EXTENSION_KEY: {"v": 1, "signatures": []}}
        return sign_receipt(ISSUER_SK, r)

    emit(
        "pq-07-malformed-container",
        "The container has an empty 'signatures' array. To a verifier that does not "
        "implement the profile this is an unrecognised extension, which it MUST NOT fail on; "
        "one that does MUST reject it as malformed under 'auto' and 'pq-required'.",
        f"{SPEC} §3, §5; spec.md §12.1",
        "verify_pass",
        _both(_pq_fail("malformed-container")),
        build,
        resign=resign,
        with_signing_input=False,
    )


def vector_pq_08_no_container(resign: Resign) -> None:
    def build() -> dict:
        r = _message(
            "a8a8a8a8-a8a8-4a8a-8a8a-a8a8a8a8a8a8",
            "2026-12-04T10:35:00Z",
            "Replied to the school about the field trip form.",
        )
        return sign_receipt(ISSUER_SK, r)

    emit(
        "pq-08-no-container",
        "An ordinary receipt with no post-quantum container. 'auto' accepts it and reports "
        "that nothing post-quantum was verified; 'pq-required' MUST reject it.",
        f"{SPEC} §5, §6.3",
        "verify_pass",
        {
            "auto": _expect("verify_pass", "not-checked", "no-container"),
            "pq-required": _pq_fail("no-container", status="not-checked"),
        },
        build,
        resign=resign,
        pq_variants={
            "pinned-key": _variant(
                "The verifier's binding store holds a pin for the receipt's issuer_did. A "
                "pin is a commitment: a receipt from that issuer without a container, which "
                "is also what a hybrid receipt looks like after its container was removed "
                "and the Ed25519 signature re-made, is rejected under 'auto' as well.",
                _both(_pq_fail("no-container", status="not-checked")),
                pq_pinned_keys=ISSUER_KEY_PINNED,
            ),
        },
        with_signing_input=False,
    )


def vector_pq_09_container_stripped(resign: Resign) -> None:
    def build() -> dict:
        r = hybrid_sign(
            _message(
                "a9a9a9a9-a9a9-4a9a-8a9a-a9a9a9a9a9a9",
                "2026-12-04T10:40:00Z",
                "Approved the invoice from the print shop.",
            )
        )
        del r["extensions"]  # after signing, and not re-signed
        return r

    emit(
        "pq-09-container-stripped",
        "The container was removed from a hybrid receipt after it was signed. The Ed25519 "
        "signature covers the container, so every verifier, with or without the profile, "
        "MUST reject the receipt at the signature stage.",
        f"{SPEC} §4, §9; spec.md §6.1, §12.1",
        "signature_fail",
        _both({"outcome": "signature_fail"}),
        build,
        resign=resign,
        with_signing_input=False,
    )


def vector_pq_10_hybrid_chain_linked(prior: dict, resign: Resign) -> None:
    def build() -> dict:
        r = _message(
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "2026-12-04T10:45:00Z",
            "Sent Example Stationery Ltd the countersigned agreement.",
        )
        r["previous_receipt_hash"] = receipt_hash_chain_link(prior)
        return hybrid_sign(r)

    emit(
        "pq-10-hybrid-chain-linked",
        "A hybrid receipt chained to pq-01. The hash-chain link is unchanged by the profile: "
        "it is the SHA-256 of the predecessor's canonical bytes including its 'signature' and "
        "its whole 'extensions' object. Like pq-01 it carries its key in 'pub', so "
        "'pq-required' accepts it only from a verifier that trusts that key.",
        f"{SPEC} §5, §7; spec.md §6.4",
        "verify_pass",
        _inline_only(),
        build,
        resign=resign,
        pq_variants={
            "trusted-key": _variant(
                TRUSTED_KEY,
                _both(_verified("resolver")),
                pq_trusted_keys=ISSUER_KEY_RESOLVED,
            ),
        },
    )


VECTOR_IDS = frozenset(
    {
        "pq-01-hybrid-with-pub",
        "pq-02-hybrid-without-pub-key-resolved",
        "pq-03-hybrid-without-pub-key-unavailable",
        "pq-04-pq-signature-tampered",
        "pq-05-kid-mismatch",
        "pq-06-unknown-alg",
        "pq-07-malformed-container",
        "pq-08-no-container",
        "pq-09-container-stripped",
        "pq-10-hybrid-chain-linked",
    }
)


def _parse_args(args: list[str]) -> Resign | None:
    everything, names, rest = False, [], list(args)
    while rest:
        arg = rest.pop(0)
        if arg == "--force":
            everything = True
        elif arg == "--resign" and rest:
            names.append(rest.pop(0))
        else:
            return None
    return Resign(everything, tuple(names))


def main(argv: list[str] | None = None) -> int:
    resign = _parse_args(sys.argv[1:] if argv is None else argv)
    if resign is None:
        print(__doc__)
        return 2
    unknown = resign.names - VECTOR_IDS
    if unknown:
        print(f"unknown vector id(s) for --resign: {sorted(unknown)}")
        return 2
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    print(f"Post-quantum signatures profile vectors in {OUTPUT_DIR}\n")

    first = vector_pq_01_hybrid_with_pub(resign)
    vector_pq_02_without_pub_key_resolved(resign)
    vector_pq_03_without_pub_key_unavailable(resign)
    vector_pq_04_pq_signature_tampered(resign)
    vector_pq_05_kid_mismatch(resign)
    vector_pq_06_unknown_alg(resign)
    vector_pq_07_malformed_container(resign)
    vector_pq_08_no_container(resign)
    vector_pq_09_container_stripped(resign)
    vector_pq_10_hybrid_chain_linked(first, resign)

    print("\nDone. 10 vectors.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
