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
reference; tests read them and never regenerate. For that reason this tool
leaves an existing vector alone unless ``--force`` is given.

Like ``_vector_gen.py``, this builds receipts directly (JCS + raw keys) and does
not call ``sm_arp.issue_receipt``: the library is then tested against receipts it
did not produce. Container handling and ML-DSA go through the public API of the
``sm-signing`` package (the ``pq`` extra).

Each output file extends the plain vector shape with::

    "profile":          "pq-signatures",
    "expected_outcome": <verdict of a verifier that does NOT implement the
                         profile: any arp/0.1 verifier, policy "classical">,
    "expected_pq": {    <verdict of a verifier that implements the profile and
                         has an ML-DSA backend, per policy>
      "auto":        {"outcome": ..., "pq_status": ..., "pq_reason": ...},
      "pq-required": {"outcome": ..., "pq_status": ..., "pq_reason": ...}
    },
    "pq_public_keys":   {"<kid>": "<multibase>"}   # optional: keys the verifier
                                                   # is given out of band (its
                                                   # key resolver)
    "pq_signing_input_sha256": "<hex>"             # optional: SHA-256 of the
                                                   # ML-DSA signing input

Usage (from the repo root, with the ``pq`` extra installed)::

    python -m conformance.arp._pq_vector_gen            # write missing vectors
    python -m conformance.arp._pq_vector_gen --force    # re-sign and overwrite all
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
from pathlib import Path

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
    ISSUER_SK,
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

PASS_VERIFIED = {"outcome": "verify_pass", "pq_status": "verified", "pq_reason": "verified"}


def _pq_fail(reason: str, status: str = "failed") -> dict:
    return {"outcome": "pq_signature_fail", "pq_status": status, "pq_reason": reason}


def _both(expected: dict) -> dict:
    return {"auto": dict(expected), "pq-required": dict(expected)}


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
    receipt: dict,
    *,
    force: bool,
    pq_public_keys: dict | None = None,
    with_signing_input: bool = True,
) -> dict:
    """Write one vector and return the receipt that is on disk afterwards: the
    one just written, or, when the file is kept, the one it already holds (so a
    vector that links to it links to the committed bytes)."""
    path = OUTPUT_DIR / f"{name}.json"
    if path.exists() and not force:
        print(f"  kept  {path.name}")
        kept: dict = json.loads(path.read_text())["receipt"]
        return kept
    body: dict = {
        "id": name,
        "description": description,
        "spec_ref": spec_ref,
        "profile": PROFILE,
        "expected_outcome": expected_outcome,
        "expected_pq": expected_pq,
        "verifier_mode": "strict",
    }
    if pq_public_keys is not None:
        body["pq_public_keys"] = pq_public_keys
    if with_signing_input:
        body["pq_signing_input_sha256"] = pq_signing_input_sha256(receipt)
    body["private_keys"] = {**keys_b64(), **pq_keys_b64()}
    body["receipt"] = receipt
    path.write_text(json.dumps(body, indent=2, ensure_ascii=False) + "\n")
    print(f"  wrote {path.name}")
    return receipt


# ── individual vectors ─────────────────────────────────────────────


def vector_pq_01_hybrid_with_pub(force: bool) -> dict:
    r = _message(
        "a1a1a1a1-a1a1-4a1a-8a1a-a1a1a1a1a1a1",
        "2026-12-04T10:00:00Z",
        "Sent the signed supplier agreement to Northwind Paper.",
    )
    return emit(
        "pq-01-hybrid-with-pub",
        "Hybrid receipt: Ed25519 signature plus one ML-DSA-65 signature, public key carried "
        "in 'pub'. Every arp/0.1 verifier accepts it; a verifier that implements the profile "
        "also verifies the ML-DSA signature.",
        f"{SPEC} §3, §4, §5; spec.md §12.1",
        "verify_pass",
        _both(PASS_VERIFIED),
        hybrid_sign(r),
        force=force,
    )


def vector_pq_02_without_pub_key_resolved(force: bool) -> None:
    r = _message(
        "a2a2a2a2-a2a2-4a2a-8a2a-a2a2a2a2a2a2",
        "2026-12-04T10:05:00Z",
        "Confirmed the delivery window with the courier.",
    )
    emit(
        "pq-02-hybrid-without-pub-key-resolved",
        "Hybrid receipt without 'pub' (the small form). The verifier is given the key in "
        "pq_public_keys, as its key resolver would supply it by (alg, kid), and verifies the "
        "ML-DSA signature.",
        f"{SPEC} §3, §5, §8",
        "verify_pass",
        _both(PASS_VERIFIED),
        hybrid_sign(r, include_pub=False),
        force=force,
        pq_public_keys={
            key_id(PQ_ISSUER.public_key_bytes()): multikey_encode(
                PQ_ALG, PQ_ISSUER.public_key_bytes()
            )
        },
    )


def vector_pq_03_without_pub_key_unavailable(force: bool) -> None:
    r = _message(
        "a3a3a3a3-a3a3-4a3a-8a3a-a3a3a3a3a3a3",
        "2026-12-04T10:10:00Z",
        "Asked the landlord to renew the parking permit.",
    )
    emit(
        "pq-03-hybrid-without-pub-key-unavailable",
        "Hybrid receipt without 'pub', and the verifier has no key for its 'kid'. The ML-DSA "
        "signature cannot be checked: 'auto' accepts on the Ed25519 signature and MUST report "
        "the post-quantum signature as not checked; 'pq-required' MUST reject.",
        f"{SPEC} §5",
        "verify_pass",
        {
            "auto": {
                "outcome": "verify_pass",
                "pq_status": "not-checked",
                "pq_reason": "key-unavailable",
            },
            "pq-required": _pq_fail("key-unavailable", status="not-checked"),
        },
        hybrid_sign(r, include_pub=False),
        force=force,
    )


def vector_pq_04_pq_signature_tampered(force: bool) -> None:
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
    sign_receipt(ISSUER_SK, r)
    emit(
        "pq-04-pq-signature-tampered",
        "The ML-DSA signature was altered and the receipt re-signed with the issuer's Ed25519 "
        "key, so the Ed25519 signature is valid. A verifier that does not implement the "
        "profile accepts it; one that does MUST reject it under 'auto' and 'pq-required'.",
        f"{SPEC} §5, §9",
        "verify_pass",
        _both(_pq_fail("bad-signature")),
        r,
        force=force,
    )


def vector_pq_05_kid_mismatch(force: bool) -> None:
    r = _message(
        "a5a5a5a5-a5a5-4a5a-8a5a-a5a5a5a5a5a5",
        "2026-12-04T10:20:00Z",
        "Filed the quarterly sales tax return.",
    )
    entry = {
        "alg": str(PQ_ALG),
        "kid": key_id(PQ_OTHER.public_key_bytes()),  # not the key in 'pub'
        "pub": multikey_encode(PQ_ALG, PQ_ISSUER.public_key_bytes()),
    }
    emit(
        "pq-05-kid-mismatch",
        "'kid' is the SHA-256 of a different public key than the one in 'pub'. Both "
        "signatures are otherwise valid over the receipt as it stands. A verifier that "
        "implements the profile MUST reject it: the key that is named is not the key that is "
        "carried.",
        f"{SPEC} §3, §5",
        "verify_pass",
        _both(_pq_fail("kid-mismatch")),
        hybrid_sign_entry(r, entry),
        force=force,
    )


def vector_pq_06_unknown_alg(force: bool) -> None:
    r = _message(
        "a6a6a6a6-a6a6-4a6a-8a6a-a6a6a6a6a6a6",
        "2026-12-04T10:25:00Z",
        "Cancelled the unused software subscription.",
    )
    entry = {
        "alg": "ml-dsa-99",
        "kid": key_id(PQ_ISSUER.public_key_bytes()),
        "pub": multikey_encode(PQ_ALG, PQ_ISSUER.public_key_bytes()),
    }
    emit(
        "pq-06-unknown-alg",
        "The entry names an algorithm outside the profile ('ml-dsa-99'). A verifier that "
        "implements the profile MUST reject it rather than skip the entry: an algorithm it "
        "cannot evaluate is not a verified signature.",
        f"{SPEC} §3, §5",
        "verify_pass",
        _both(_pq_fail("unknown-alg")),
        hybrid_sign_entry(r, entry),
        force=force,
    )


def vector_pq_07_malformed_container(force: bool) -> None:
    r = _message(
        "a7a7a7a7-a7a7-4a7a-8a7a-a7a7a7a7a7a7",
        "2026-12-04T10:30:00Z",
        "Rescheduled the dentist appointment to Tuesday.",
    )
    r["extensions"] = {EXTENSION_KEY: {"v": 1, "signatures": []}}
    emit(
        "pq-07-malformed-container",
        "The container has an empty 'signatures' array. To a verifier that does not "
        "implement the profile this is an unrecognised extension, which it MUST NOT fail on; "
        "one that does MUST reject it as malformed under 'auto' and 'pq-required'.",
        f"{SPEC} §3, §5; spec.md §12.1",
        "verify_pass",
        _both(_pq_fail("malformed-container")),
        sign_receipt(ISSUER_SK, r),
        force=force,
        with_signing_input=False,
    )


def vector_pq_08_no_container(force: bool) -> None:
    r = _message(
        "a8a8a8a8-a8a8-4a8a-8a8a-a8a8a8a8a8a8",
        "2026-12-04T10:35:00Z",
        "Replied to the school about the field trip form.",
    )
    emit(
        "pq-08-no-container",
        "An ordinary receipt with no post-quantum container. 'auto' accepts it and reports "
        "that nothing post-quantum was verified; 'pq-required' MUST reject it.",
        f"{SPEC} §5",
        "verify_pass",
        {
            "auto": {
                "outcome": "verify_pass",
                "pq_status": "not-checked",
                "pq_reason": "no-container",
            },
            "pq-required": _pq_fail("no-container", status="not-checked"),
        },
        sign_receipt(ISSUER_SK, r),
        force=force,
        with_signing_input=False,
    )


def vector_pq_09_container_stripped(force: bool) -> None:
    r = hybrid_sign(
        _message(
            "a9a9a9a9-a9a9-4a9a-8a9a-a9a9a9a9a9a9",
            "2026-12-04T10:40:00Z",
            "Approved the invoice from the print shop.",
        )
    )
    del r["extensions"]  # after signing, and not re-signed
    emit(
        "pq-09-container-stripped",
        "The container was removed from a hybrid receipt after it was signed. The Ed25519 "
        "signature covers the container, so every verifier, with or without the profile, "
        "MUST reject the receipt at the signature stage.",
        f"{SPEC} §4, §9; spec.md §6.1, §12.1",
        "signature_fail",
        _both({"outcome": "signature_fail"}),
        r,
        force=force,
        with_signing_input=False,
    )


def vector_pq_10_hybrid_chain_linked(prior: dict, force: bool) -> None:
    r = _message(
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "2026-12-04T10:45:00Z",
        "Sent Northwind Paper the countersigned agreement.",
    )
    r["previous_receipt_hash"] = receipt_hash_chain_link(prior)
    emit(
        "pq-10-hybrid-chain-linked",
        "A hybrid receipt chained to pq-01. The hash-chain link is unchanged by the profile: "
        "it is the SHA-256 of the predecessor's canonical bytes including its 'signature' and "
        "its whole 'extensions' object.",
        f"{SPEC} §7; spec.md §6.4",
        "verify_pass",
        _both(PASS_VERIFIED),
        hybrid_sign(r),
        force=force,
    )


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if any(a not in ("--force",) for a in args):
        print(__doc__)
        return 2
    force = "--force" in args
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    print(f"Post-quantum signatures profile vectors in {OUTPUT_DIR}\n")

    first = vector_pq_01_hybrid_with_pub(force)
    vector_pq_02_without_pub_key_resolved(force)
    vector_pq_03_without_pub_key_unavailable(force)
    vector_pq_04_pq_signature_tampered(force)
    vector_pq_05_kid_mismatch(force)
    vector_pq_06_unknown_alg(force)
    vector_pq_07_malformed_container(force)
    vector_pq_08_no_container(force)
    vector_pq_09_container_stripped(force)
    vector_pq_10_hybrid_chain_linked(first, force)

    print("\nDone. 10 vectors.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
