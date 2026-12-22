"""ARP v0.1 conformance vector generator.

One-shot tool. Run from repo root to regenerate every vector in
``vectors/arp/0.1/``. Vectors are deterministic: keypairs are seeded
from fixed bytes so re-running this script produces byte-identical
vector files (modulo file ordering on disk).

The vectors exercise:
  - Every core action category
  - Optional sub-objects (evidence, jurisdiction, accessibility)
  - Hash-chain semantics (genesis + linked)
  - Reversal flow, and a reversal by an issuer other than the original's
  - Forward-compatibility (extensions, unknown category in tolerant mode)
  - Freshness of ``issued_at`` against a ``verifier_now`` reference instant
  - Negative cases (tampered signature, broken chain, oversized summary,
    invalid version, invalid DID, stale / forward-dated issued_at)

Each output file is a JSON document with this shape::

    {
      "id":               "<vector-id>",
      "description":      "<one-line>",
      "spec_ref":         "<section refs>",
      "expected_outcome": "verify_pass" | "schema_fail" | "signature_fail"
                          | "freshness_fail" | "reversal_fail"
                          | "hash_chain_fail" | "version_unsupported"
                          | "tolerant_pass_strict_fail",
      "verifier_mode":    "strict" | "tolerant",
      "verifier_now":     "<RFC 3339>"         # optional: the reference instant
                                               # for the §3.3 freshness window
                                               # (default ±300 s). Absent = the
                                               # vector is verified after the
                                               # fact and no window applies.
      "private_keys":     { issuer, principal }   # Ed25519 seed bytes b64,
                                                  # included so verifiers can
                                                  # reproduce or build variants
      "receipt":          { ... }                  # the receipt under test
    }

Usage::

    python conformance/arp/_vector_gen.py

Outputs to ``vectors/arp/0.1/``.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
from collections.abc import Callable
from pathlib import Path

import jcs
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

# Reproducible seeds — both 32 bytes
ISSUER_SEED = b"arp-vector-issuer-seed-32bytes!!"
PRINCIPAL_SEED = b"arp-vector-principal-seed-32by!!"
WITNESS_SEED = b"arp-vector-witness-seed-32bytes!"
COUNTERPARTY_SEED = b"arp-vector-counterparty-seed32b!"
OTHER_ISSUER_SEED = b"arp-vector-other-issuer-seed32b!"

assert len(ISSUER_SEED) == 32
assert len(PRINCIPAL_SEED) == 32
assert len(WITNESS_SEED) == 32
assert len(COUNTERPARTY_SEED) == 32
assert len(OTHER_ISSUER_SEED) == 32


# ── crypto helpers ─────────────────────────────────────────────────


def keypair(seed: bytes) -> tuple[Ed25519PrivateKey, bytes]:
    sk = Ed25519PrivateKey.from_private_bytes(seed)
    pk_bytes = sk.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return sk, pk_bytes


def did_key_from_pubkey(pk_bytes: bytes) -> str:
    """W3C did:key — multibase z-base58btc over multicodec 0xed01 ‖ pubkey32."""
    import base58

    prefixed = b"\xed\x01" + pk_bytes
    return "did:key:z" + base58.b58encode(prefixed).decode("ascii")


def detach_witnesses(receipt: dict) -> dict:
    """The receipt without ``evidence.witness_signatures`` (spec §5, §6.1) — witness
    co-signatures are detached evidence, outside the issuer signature and the hash
    chain. An ``evidence`` object left empty is dropped. Never mutates its input."""
    body = dict(receipt)
    evidence = body.get("evidence")
    if isinstance(evidence, dict) and "witness_signatures" in evidence:
        evidence = {k: v for k, v in evidence.items() if k != "witness_signatures"}
        if evidence:
            body["evidence"] = evidence
        else:
            del body["evidence"]
    return body


def signing_bytes(receipt: dict) -> bytes:
    """The JCS bytes the issuer signs (spec §6.1): sans ``signature``, witnesses
    detached. Also the bytes a witness co-signs (VRP §A), so one rule governs."""
    body = detach_witnesses(receipt)
    body.pop("signature", None)
    return jcs.canonicalize(body)


def sign_receipt(sk: Ed25519PrivateKey, receipt: dict) -> dict:
    """JCS-canonicalize the receipt per §6.1, Ed25519-sign, attach b64 sig."""
    sig_bytes = sk.sign(signing_bytes(receipt))
    assert len(sig_bytes) == 64
    receipt["signature"] = base64.b64encode(sig_bytes).decode("ascii")
    return receipt


def witness_entry(sk: Ed25519PrivateKey, witness_did: str, receipt: dict) -> dict:
    """A detached ``evidence.witness_signatures`` entry over the §6.1 bytes."""
    sig_bytes = sk.sign(signing_bytes(receipt))
    return {"witness_did": witness_did, "signature": base64.b64encode(sig_bytes).decode("ascii")}


def receipt_hash_chain_link(receipt: dict) -> str:
    """sha256: hash of the canonical receipt including its signature, witnesses
    detached (spec §6.4) — input to the next receipt's previous_receipt_hash."""
    canonical = jcs.canonicalize(detach_witnesses(receipt))
    digest = hashlib.sha256(canonical).hexdigest()
    return f"sha256:{digest}"


# ── identities ─────────────────────────────────────────────────────

ISSUER_SK, ISSUER_PK = keypair(ISSUER_SEED)
PRINCIPAL_SK, PRINCIPAL_PK = keypair(PRINCIPAL_SEED)
WITNESS_SK, WITNESS_PK = keypair(WITNESS_SEED)
COUNTERPARTY_SK, COUNTERPARTY_PK = keypair(COUNTERPARTY_SEED)
OTHER_ISSUER_SK, OTHER_ISSUER_PK = keypair(OTHER_ISSUER_SEED)

ISSUER_DID = did_key_from_pubkey(ISSUER_PK)
PRINCIPAL_DID = did_key_from_pubkey(PRINCIPAL_PK)
COUNTERPARTY_DID = did_key_from_pubkey(COUNTERPARTY_PK)
WITNESS_DID = did_key_from_pubkey(WITNESS_PK)
OTHER_ISSUER_DID = did_key_from_pubkey(OTHER_ISSUER_PK)


def keys_b64() -> dict:
    return {
        "issuer": base64.b64encode(ISSUER_SEED).decode("ascii"),
        "principal": base64.b64encode(PRINCIPAL_SEED).decode("ascii"),
    }


def witness_keys_b64() -> dict:
    """Seeds of the two co-signers in the witnessed vectors (23, 24), so a verifier
    can rebuild or vary their detached co-signatures."""
    return {
        "counterparty": base64.b64encode(COUNTERPARTY_SEED).decode("ascii"),
        "witness": base64.b64encode(WITNESS_SEED).decode("ascii"),
    }


# ── vector builders ────────────────────────────────────────────────

OUTPUT_DIR = Path(__file__).resolve().parent.parent.parent / "vectors" / "arp" / "0.1"


def emit(
    name: str,
    description: str,
    spec_ref: str,
    expected_outcome: str,
    receipt: dict,
    verifier_mode: str = "strict",
    extra_keys: dict | None = None,
    verifier_now: str | None = None,
) -> None:
    path = OUTPUT_DIR / f"{name}.json"
    body = {
        "id": name,
        "description": description,
        "spec_ref": spec_ref,
        "expected_outcome": expected_outcome,
        "verifier_mode": verifier_mode,
    }
    # Only the freshness vectors carry a reference instant; every other vector is
    # emitted byte-identically to before (no new member).
    if verifier_now is not None:
        body["verifier_now"] = verifier_now
    body["private_keys"] = {**keys_b64(), **(extra_keys or {})}
    body["receipt"] = receipt
    path.write_text(json.dumps(body, indent=2, ensure_ascii=False) + "\n")
    print(f"  wrote {path.relative_to(OUTPUT_DIR.parent.parent.parent)}")


def base_receipt(
    *,
    receipt_id: str,
    issued_at: str,
    category: str,
    human_summary: str,
    outcome: str = "completed",
    **extras: object,
) -> dict:
    r: dict = {
        "version": "arp/0.1",
        "receipt_id": receipt_id,
        "issuer_did": ISSUER_DID,
        "principal_did": PRINCIPAL_DID,
        "issued_at": issued_at,
        "action": {
            "category": category,
            "human_summary": human_summary,
            "outcome": outcome,
        },
    }
    r.update(extras)
    return r


# ── individual vectors ─────────────────────────────────────────────


def vector_01_basic_purchase() -> None:
    r = base_receipt(
        receipt_id="11111111-1111-4111-8111-111111111111",
        issued_at="2026-05-21T14:23:01Z",
        category="purchase",
        human_summary="Bought 2 tickets to The Substance at AMC Boston Common 19, $34.50.",
    )
    r["action"]["counterparty_did"] = COUNTERPARTY_DID
    r["action"]["counterparty_label"] = "AMC Boston Common 19"
    r["action"]["amount"] = {"currency": "USD", "cents": -3450}
    sign_receipt(ISSUER_SK, r)
    emit(
        "01-basic-purchase",
        "Simple purchase, required fields plus counterparty + amount. Strict pass.",
        "spec.md §3, §4.3",
        "verify_pass",
        r,
    )


def vector_02_purchase_full() -> None:
    """Purchase with every optional sub-object populated."""
    r = base_receipt(
        receipt_id="22222222-2222-4222-8222-222222222222",
        issued_at="2026-05-21T14:30:00Z",
        category="purchase",
        human_summary="Booked a haircut at Supercuts Brookline for May 28 at 3pm, $35.",
    )
    r["action"].update(
        {
            "counterparty_did": COUNTERPARTY_DID,
            "counterparty_label": "Supercuts Brookline",
            "amount": {"currency": "USD", "cents": -3500},
            "machine_payload": {
                "booking_ref": "SC-998877",
                "scheduled_for": "2026-05-28T15:00:00-04:00",
            },
        }
    )
    r["authority_chain"] = [f"dat:{PRINCIPAL_DID}:personal-services-budget-q2"]
    r["evidence"] = {
        "external_refs": ["SC-998877"],
        "prompt_lineage_hash": "sha256:" + "a" * 64,
    }
    r["jurisdiction"] = {
        "principal_residence": "US-MA",
        "action_locus": "US-MA",
        "applicable_regimes": ["ccpa"],
    }
    r["accessibility"] = {
        "summary_language": "en-US",
        "complexity_level": "simple",
        "requires_review": False,
    }
    sign_receipt(ISSUER_SK, r)
    emit(
        "02-purchase-full",
        "Purchase with every optional sub-object populated. Strict pass.",
        "spec.md §3, §4, §5, §7, §8, §9",
        "verify_pass",
        r,
    )


def vector_03_message_sent() -> None:
    r = base_receipt(
        receipt_id="33333333-3333-4333-8333-333333333333",
        issued_at="2026-05-21T15:00:00Z",
        category="message_sent",
        human_summary="Sent a reply to Maria Hopper confirming the Friday meeting at 4pm.",
    )
    r["action"]["counterparty_did"] = COUNTERPARTY_DID
    r["action"]["counterparty_label"] = "Maria Hopper"
    sign_receipt(ISSUER_SK, r)
    emit(
        "03-message-sent",
        "message_sent category, no amount, with counterparty.",
        "spec.md §4.3",
        "verify_pass",
        r,
    )


def vector_04_data_shared_gdpr() -> None:
    r = base_receipt(
        receipt_id="44444444-4444-4444-8444-444444444444",
        issued_at="2026-05-21T15:15:00Z",
        category="data_shared",
        human_summary=(
            "Shared your address and dietary preferences with The Bakery Co for catering."
        ),
    )
    r["action"]["counterparty_label"] = "The Bakery Co"
    r["action"]["machine_payload"] = {
        "fields_shared": ["postal_address", "dietary_preferences"],
        "purpose": "catering_order_fulfillment",
    }
    r["jurisdiction"] = {
        "principal_residence": "DE-BY",
        "action_locus": "DE-BY",
        "data_residency": ["DE", "IE"],
        "applicable_regimes": ["gdpr"],
        "consent_evidence_hash": "sha256:" + "b" * 64,
    }
    r["accessibility"] = {
        "summary_language": "en-US",
        "alt_summaries": [
            {
                "lang": "de-DE",
                "summary": (
                    "Ihre Adresse und Ernährungspräferenzen wurden für das "
                    "Catering an The Bakery Co weitergegeben."
                ),
            }
        ],
        "complexity_level": "moderate",
        "requires_review": True,
    }
    sign_receipt(ISSUER_SK, r)
    emit(
        "04-data-shared-gdpr",
        "data_shared with GDPR applicable_regimes, data_residency, multilingual.",
        "spec.md §4.3, §8, §9",
        "verify_pass",
        r,
    )


def vector_05_attestation_issued() -> None:
    r = base_receipt(
        receipt_id="55555555-5555-4555-8555-555555555555",
        issued_at="2026-05-21T15:30:00Z",
        category="attestation_issued",
        human_summary=(
            "Issued an attestation that Tess Devereux is an active member of the Example Society."
        ),
    )
    r["action"]["counterparty_did"] = COUNTERPARTY_DID
    r["action"]["counterparty_label"] = "Tess Devereux"
    r["action"]["machine_payload"] = {
        "attestation_type": "organization_membership",
        "attested_org": "example-society",
        "validity_window_days": 365,
    }
    sign_receipt(ISSUER_SK, r)
    emit(
        "05-attestation-issued",
        "attestation_issued category — trust-graph operation.",
        "spec.md §4.3",
        "verify_pass",
        r,
    )


def vector_06_vote_cast() -> None:
    r = base_receipt(
        receipt_id="66666666-6666-4666-8666-666666666666",
        issued_at="2026-05-21T15:45:00Z",
        category="vote_cast",
        human_summary=(
            "Voted YES on the proposal to extend the membership renewal window to 30 days."
        ),
    )
    r["action"]["machine_payload"] = {
        "proposal_id": "PROP-2026-014",
        "choice": "yes",
        "tally_org": "example-assembly",
    }
    r["jurisdiction"] = {
        "principal_residence": "US-CA",
        "action_locus": "US-CA",
    }
    sign_receipt(ISSUER_SK, r)
    emit(
        "06-vote-cast",
        "vote_cast in an organization governance poll.",
        "spec.md §4.3",
        "verify_pass",
        r,
    )


def vector_07_decision_made() -> None:
    r = base_receipt(
        receipt_id="77777777-7777-4777-8777-777777777777",
        issued_at="2026-05-21T16:00:00Z",
        category="decision_made",
        human_summary=(
            "Declined the Boston conference invitation in favor of the family commitment."
        ),
    )
    r["action"]["machine_payload"] = {
        "options": ["accept_boston_conf", "decline_boston_conf"],
        "choice": "decline_boston_conf",
        "rationale": "calendar_conflict",
    }
    sign_receipt(ISSUER_SK, r)
    emit(
        "07-decision-made",
        "decision_made with explicit choice + rationale in machine_payload.",
        "spec.md §4.3",
        "verify_pass",
        r,
    )


def vector_08_record_filed() -> None:
    r = base_receipt(
        receipt_id="88888888-8888-4888-8888-888888888888",
        issued_at="2026-05-21T16:15:00Z",
        category="record_filed",
        human_summary="Filed Form W-9 with Acme Robotics for the consulting engagement.",
    )
    r["action"]["counterparty_label"] = "Acme Robotics, Inc."
    r["action"]["machine_payload"] = {
        "form_id": "IRS-W9",
        "tax_year": 2026,
    }
    r["jurisdiction"] = {
        "principal_residence": "US-MA",
        "action_locus": "US",
        "applicable_regimes": ["irs"],
    }
    r["accessibility"] = {
        "summary_language": "en-US",
        "complexity_level": "complex",
        "requires_review": True,
    }
    sign_receipt(ISSUER_SK, r)
    emit(
        "08-record-filed",
        "record_filed (tax form) with jurisdiction and requires_review.",
        "spec.md §4.3, §8, §9",
        "verify_pass",
        r,
    )


def vector_09_appointment_booked() -> None:
    r = base_receipt(
        receipt_id="99999999-9999-4999-8999-999999999999",
        issued_at="2026-05-21T16:30:00Z",
        category="appointment_booked",
        human_summary="Booked a dental cleaning at Brookline Dental for June 4 at 10am.",
    )
    r["action"]["counterparty_label"] = "Brookline Dental"
    r["action"]["machine_payload"] = {
        "scheduled_for": "2026-06-04T10:00:00-04:00",
        "duration_minutes": 60,
    }
    sign_receipt(ISSUER_SK, r)
    emit(
        "09-appointment-booked",
        "appointment_booked with scheduled_for in machine_payload.",
        "spec.md §4.3",
        "verify_pass",
        r,
    )


def vector_10_reversal() -> None:
    """A purchase reversal that references vector 01."""
    r = base_receipt(
        receipt_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        issued_at="2026-05-21T17:00:00Z",
        category="purchase",
        human_summary="Refunded the AMC Boston Common 19 ticket purchase ($34.50).",
        outcome="reversed",
    )
    r["action"]["counterparty_did"] = COUNTERPARTY_DID
    r["action"]["counterparty_label"] = "AMC Boston Common 19"
    r["action"]["amount"] = {"currency": "USD", "cents": 3450}
    r["action"]["reversal_of_receipt_id"] = "11111111-1111-4111-8111-111111111111"
    sign_receipt(ISSUER_SK, r)
    emit(
        "10-reversal",
        "Reversal receipt — outcome=reversed, points to vector 01 via reversal_of_receipt_id.",
        "spec.md §4.2",
        "verify_pass",
        r,
    )


def vector_11_chain_genesis() -> dict:
    """First receipt in a hash chain — no previous_receipt_hash."""
    r = base_receipt(
        receipt_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1",
        issued_at="2026-05-21T17:30:00Z",
        category="message_sent",
        human_summary="Sent reminder to your team about the Friday review.",
    )
    sign_receipt(ISSUER_SK, r)
    emit(
        "11-chain-genesis",
        "First receipt in a hash chain — previous_receipt_hash absent.",
        "spec.md §6.4",
        "verify_pass",
        r,
    )
    return r


def vector_12_chain_linked(prior: dict) -> None:
    """Second receipt in a hash chain — previous_receipt_hash points to prior."""
    chain_link = receipt_hash_chain_link(prior)
    r = base_receipt(
        receipt_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2",
        issued_at="2026-05-21T17:31:00Z",
        category="message_sent",
        human_summary="Sent follow-up to your team about Friday agenda items.",
    )
    r["previous_receipt_hash"] = chain_link
    sign_receipt(ISSUER_SK, r)
    emit(
        "12-chain-linked",
        "Linked receipt — previous_receipt_hash matches vector 11's canonical hash.",
        "spec.md §6.4",
        "verify_pass",
        r,
    )


def vector_13_multilang_summary() -> None:
    r = base_receipt(
        receipt_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        issued_at="2026-05-21T18:00:00Z",
        category="message_sent",
        human_summary="Replied to Akira Tanaka thanking them for the robotics demo invitation.",
    )
    r["accessibility"] = {
        "summary_language": "en-US",
        "alt_summaries": [
            {
                "lang": "ja-JP",
                "summary": "田中明さんにロボティクスデモへのご招待のお礼を返信しました。",
            },
            {
                "lang": "es-MX",
                "summary": (
                    "Respondiste a Akira Tanaka agradeciéndole la invitación "
                    "a la demostración de robótica."
                ),
            },
        ],
        "complexity_level": "simple",
    }
    sign_receipt(ISSUER_SK, r)
    emit(
        "13-multilang-summary",
        "Accessibility with alt_summaries in two non-English locales.",
        "spec.md §9.2",
        "verify_pass",
        r,
    )


def vector_14_requires_review() -> None:
    r = base_receipt(
        receipt_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        issued_at="2026-05-21T18:15:00Z",
        category="purchase",
        human_summary="Purchased a $1,250 plane ticket: Boston → Tokyo, June 12 outbound.",
    )
    r["action"]["amount"] = {"currency": "USD", "cents": -125000}
    r["action"]["counterparty_label"] = "JAL Airlines"
    r["action"]["counterparty_did"] = COUNTERPARTY_DID
    r["accessibility"] = {
        "summary_language": "en-US",
        "complexity_level": "complex",
        "requires_review": True,
        "screen_reader_hints": {"priority": "notable"},
    }
    sign_receipt(ISSUER_SK, r)
    emit(
        "14-requires-review",
        "High-value purchase flagged requires_review=true with screen-reader priority.",
        "spec.md §9",
        "verify_pass",
        r,
    )


def vector_15_with_tool_invocations() -> None:
    r = base_receipt(
        receipt_id="eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
        issued_at="2026-05-21T18:30:00Z",
        category="purchase",
        human_summary="Bought 1 dozen organic eggs from FreshGrocer for $7.99.",
    )
    r["action"]["amount"] = {"currency": "USD", "cents": -799}
    r["action"]["counterparty_label"] = "FreshGrocer"
    r["evidence"] = {
        "tool_invocations": [
            {
                "tool_did": COUNTERPARTY_DID,
                "mcp_server_uri": "https://mcp.freshgrocer.example/v1",
                "request_hash": "sha256:" + "c" * 64,
                "response_hash": "sha256:" + "d" * 64,
                "timestamp": "2026-05-21T18:29:55Z",
            }
        ]
    }
    sign_receipt(ISSUER_SK, r)
    emit(
        "15-with-tool-invocations",
        "Purchase with MCP tool_invocations recorded in evidence.",
        "spec.md §5",
        "verify_pass",
        r,
    )


def vector_16_invalid_signature() -> None:
    """Tamper the body after signing — signature verification MUST fail."""
    r = base_receipt(
        receipt_id="ffffffff-ffff-4fff-8fff-ffffffffffff",
        issued_at="2026-05-21T19:00:00Z",
        category="purchase",
        human_summary="Bought a coffee at Pavement Coffeehouse for $4.25.",
    )
    r["action"]["amount"] = {"currency": "USD", "cents": -425}
    sign_receipt(ISSUER_SK, r)
    # Now tamper: change the amount AFTER signing
    r["action"]["amount"]["cents"] = -42500
    emit(
        "16-invalid-signature",
        "Body tampered after signing (amount changed from -$4.25 to -$425).",
        "spec.md §6.3 step 5",
        "signature_fail",
        r,
    )


def vector_17_wrong_version() -> None:
    r = base_receipt(
        receipt_id="01010101-0101-4101-8101-010101010101",
        issued_at="2026-05-21T19:15:00Z",
        category="message_sent",
        human_summary="Sent a message.",
    )
    r["version"] = "arp/0.0"  # invalid for v0.1
    sign_receipt(ISSUER_SK, r)
    emit(
        "17-wrong-version",
        "version='arp/0.0' is not accepted by v0.1 verifiers — schema fails.",
        "spec.md §3.1, §12.3",
        "schema_fail",
        r,
    )


def vector_18_oversized_summary() -> None:
    r = base_receipt(
        receipt_id="02020202-0202-4202-8202-020202020202",
        issued_at="2026-05-21T19:30:00Z",
        category="message_sent",
        human_summary="x" * 281,  # 281 > 280 maxLength
    )
    sign_receipt(ISSUER_SK, r)
    emit(
        "18-oversized-summary",
        "human_summary exceeds 280-character limit — schema fails.",
        "spec.md §4.1",
        "schema_fail",
        r,
    )


def vector_19_broken_hash_chain() -> None:
    """previous_receipt_hash declared but doesn't match vector-11."""
    r = base_receipt(
        receipt_id="03030303-0303-4303-8303-030303030303",
        issued_at="2026-05-21T19:45:00Z",
        category="message_sent",
        human_summary="A message that claims to be in vector 11's chain but isn't.",
    )
    # Use a hash that does NOT correspond to any prior real receipt
    r["previous_receipt_hash"] = "sha256:" + "0" * 64
    sign_receipt(ISSUER_SK, r)
    emit(
        "19-broken-hash-chain",
        "previous_receipt_hash present but doesn't match any real prior receipt.",
        "spec.md §6.4, §11.3",
        "hash_chain_fail",
        r,
        verifier_mode="strict",
    )


def vector_20_invalid_did() -> None:
    r = base_receipt(
        receipt_id="04040404-0404-4404-8404-040404040404",
        issued_at="2026-05-21T20:00:00Z",
        category="message_sent",
        human_summary="A message with a malformed issuer_did.",
    )
    sign_receipt(ISSUER_SK, r)
    # Corrupt the DID AFTER signing (so this would fail twice — DID format + sig
    # against a valid pubkey that doesn't match the corrupt DID). The schema
    # check catches it before signature.
    r["issuer_did"] = "did:web:not-a-key:invalid"
    emit(
        "20-invalid-did",
        "issuer_did is not a valid did:key — schema fails before signature check.",
        "spec.md §3.3",
        "schema_fail",
        r,
    )


def vector_21_unknown_extension_tolerant() -> None:
    r = base_receipt(
        receipt_id="05050505-0505-4505-8505-050505050505",
        issued_at="2026-05-21T20:15:00Z",
        category="message_sent",
        human_summary="A message with a namespace-prefixed extension key.",
    )
    r["extensions"] = {
        "arp.example.org.experiment-arm": "treatment-b",
        "acme.example.workflow-id": "WF-12345",
    }
    sign_receipt(ISSUER_SK, r)
    emit(
        "21-unknown-extension",
        "Namespace-prefixed extensions present. Tolerant + strict verifiers both pass.",
        "spec.md §12.1",
        "verify_pass",
        r,
    )


def vector_22_unknown_category_tolerant() -> None:
    """Use category='other' with action_type_label — both modes pass."""
    r = base_receipt(
        receipt_id="06060606-0606-4606-8606-060606060606",
        issued_at="2026-05-21T20:30:00Z",
        category="other",
        human_summary="Performed a custom workflow step: archive-quarterly-snapshot.",
    )
    r["action"]["machine_payload"] = {
        "action_type_label": "archive_quarterly_snapshot",
        "snapshot_id": "Q2-2026",
    }
    sign_receipt(ISSUER_SK, r)
    emit(
        "22-unknown-category-tolerant",
        "category='other' with machine_payload.action_type_label — required for 'other'.",
        "spec.md §4.3, §12.2",
        "verify_pass",
        r,
    )


def _witnessed_receipt(*, receipt_id: str, issued_at: str) -> dict:
    """An issuer-signed purchase (the shape vectors 23 and 24 share) that the
    counterparty corroborates and an unrelated witness co-signs, both AFTER issuance."""
    r = base_receipt(
        receipt_id=receipt_id,
        issued_at=issued_at,
        category="purchase",
        human_summary="Paid Toscanini's $9.50 for two scoops; the shop's agent co-signed.",
    )
    r["action"]["counterparty_did"] = COUNTERPARTY_DID
    r["action"]["counterparty_label"] = "Toscanini's Ice Cream"
    r["action"]["amount"] = {"currency": "USD", "cents": -950}
    r["evidence"] = {"external_refs": ["TOSC-20260521-0042"]}
    sign_receipt(ISSUER_SK, r)
    # Witnesses are appended to an already-signed receipt — the issuer signature
    # computed above MUST keep verifying (spec §5, §6.1: detached witness evidence).
    r["evidence"]["witness_signatures"] = [
        witness_entry(COUNTERPARTY_SK, COUNTERPARTY_DID, r),
        witness_entry(WITNESS_SK, WITNESS_DID, r),
    ]
    return r


def vector_23_witnessed_receipt() -> None:
    """Witness co-signatures appended after issuance leave the issuer signature valid."""
    r = _witnessed_receipt(
        receipt_id="07070707-0707-4707-8707-070707070707", issued_at="2026-05-21T20:45:00Z"
    )
    emit(
        "23-witnessed-receipt",
        "Counterparty + third-party witness co-signatures appended after issuance. "
        "Witnesses are detached evidence: the issuer signature still verifies, and the "
        "counterparty entry corroborates the receipt (VRP §A).",
        "spec.md §5, §6.1, §6.4",
        "verify_pass",
        r,
        extra_keys=witness_keys_b64(),
    )


def vector_24_witness_tampered() -> None:
    """A tampered witness entry does not touch the issuer signature — but no longer
    corroborates (the counterparty's co-signature no longer verifies)."""
    r = _witnessed_receipt(
        receipt_id="09090909-0909-4909-8909-090909090909", issued_at="2026-05-21T20:50:00Z"
    )
    counterparty_entry = r["evidence"]["witness_signatures"][0]
    assert counterparty_entry["witness_did"] == COUNTERPARTY_DID
    # Flip the first byte of the counterparty's co-signature.
    sig = bytearray(base64.b64decode(counterparty_entry["signature"]))
    sig[0] ^= 0xFF
    counterparty_entry["signature"] = base64.b64encode(bytes(sig)).decode("ascii")
    emit(
        "24-witness-tampered",
        "Counterparty co-signature tampered after the fact. The issuer signature still "
        "verifies (witnesses are outside it) but the receipt is NOT corroborated: "
        "is_corroborated MUST be false. Tampering a witness breaks only that witness.",
        "spec.md §5, §6.1; VRP §A",
        "verify_pass",
        r,
        extra_keys=witness_keys_b64(),
    )


def vector_25_unknown_top_level_member() -> None:
    """An unknown top-level member MUST be rejected by a strict verifier (§3) even
    though the issuer signed over it — `extensions` is the carrier for additions."""
    r = base_receipt(
        receipt_id="08080808-0808-4808-8808-080808080808",
        issued_at="2026-05-21T21:00:00Z",
        category="message_sent",
        human_summary="A message carrying an unknown top-level member instead of an extension.",
    )
    r["workflow_id"] = "WF-12345"  # should have been extensions["acme.example.workflow-id"]
    sign_receipt(ISSUER_SK, r)
    emit(
        "25-unknown-top-level-member",
        "Unknown top-level member 'workflow_id' (signed over, so the signature is fine). "
        "Strict verifiers MUST reject it at the structural stage; additions belong in "
        "the namespace-prefixed 'extensions' object.",
        "spec.md §3, §12.1",
        "schema_fail",
        r,
    )


def _message_receipt(*, receipt_id: str, issued_at: str, human_summary: str) -> dict:
    r = base_receipt(
        receipt_id=receipt_id,
        issued_at=issued_at,
        category="message_sent",
        human_summary=human_summary,
    )
    r["action"]["counterparty_did"] = COUNTERPARTY_DID
    return sign_receipt(ISSUER_SK, r)


def vector_26_stale_issued_at() -> None:
    """issued_at 301 s before the verifier's reference instant: stale (§3.3)."""
    r = _message_receipt(
        receipt_id="0b0b0b0b-0b0b-4b0b-8b0b-0b0b0b0b0b0b",
        issued_at="2026-05-21T21:15:00Z",
        human_summary="Sent the signed lease back to the landlord.",
    )
    emit(
        "26-stale-issued-at",
        "Validly signed, but issued_at is 301 s before verifier_now. A verifier accepting "
        "it as a live event at verifier_now with the default ±300 s window MUST reject it "
        "as stale. Without a reference instant (after-the-fact audit) it verifies.",
        "spec.md §3.3, §6.3 step 6",
        "freshness_fail",
        r,
        verifier_now="2026-05-21T21:20:01Z",
    )


def vector_27_forward_dated_issued_at() -> None:
    """issued_at 301 s after the verifier's reference instant: forward-dated (§3.3)."""
    r = _message_receipt(
        receipt_id="0c0c0c0c-0c0c-4c0c-8c0c-0c0c0c0c0c0c",
        issued_at="2026-05-21T21:30:00Z",
        human_summary="Confirmed the plumber for Thursday morning.",
    )
    emit(
        "27-forward-dated-issued-at",
        "Validly signed, but issued_at is 301 s after verifier_now. The ±300 s window is "
        "symmetric: a forward-dated receipt MUST be rejected like a stale one.",
        "spec.md §3.3, §6.3 step 6",
        "freshness_fail",
        r,
        verifier_now="2026-05-21T21:24:59Z",
    )


def vector_28_fresh_at_window_edge() -> None:
    """issued_at exactly 300 s before the reference instant: inside the window (§3.3)."""
    r = _message_receipt(
        receipt_id="0d0d0d0d-0d0d-4d0d-8d0d-0d0d0d0d0d0d",
        issued_at="2026-05-21T21:45:00Z",
        human_summary="Told the school the kids will be picked up at 3pm.",
    )
    emit(
        "28-fresh-at-window-edge",
        "issued_at is exactly 300 s before verifier_now. The default window is inclusive, "
        "so a live-acceptance verifier MUST accept it.",
        "spec.md §3.3, §6.3 step 6",
        "verify_pass",
        r,
        verifier_now="2026-05-21T21:50:00Z",
    )


def vector_29_reversal_issuer_mismatch() -> None:
    """A different agent 'reverses' vector 01's purchase: §4.2 requires the reversal's
    issuer to be the original's issuer."""
    r = base_receipt(
        receipt_id="0e0e0e0e-0e0e-4e0e-8e0e-0e0e0e0e0e0e",
        issued_at="2026-05-21T22:00:00Z",
        category="purchase",
        human_summary="Refunded the AMC Boston Common 19 ticket purchase ($34.50).",
        outcome="reversed",
    )
    r["issuer_did"] = OTHER_ISSUER_DID
    r["action"]["counterparty_did"] = COUNTERPARTY_DID
    r["action"]["counterparty_label"] = "AMC Boston Common 19"
    r["action"]["amount"] = {"currency": "USD", "cents": 3450}
    r["action"]["reversal_of_receipt_id"] = "11111111-1111-4111-8111-111111111111"
    sign_receipt(OTHER_ISSUER_SK, r)
    emit(
        "29-reversal-issuer-mismatch",
        "Reversal of vector 01 signed by a different agent than vector 01's issuer. Its "
        "own signature verifies; a verifier holding vector 01 MUST reject it because the "
        "reversal's issuer is not the original's issuer.",
        "spec.md §4.2",
        "reversal_fail",
        r,
        extra_keys={"other_issuer": base64.b64encode(OTHER_ISSUER_SEED).decode("ascii")},
    )


def vector_30_noncanonical_signature_encoding() -> None:
    """The right signature bytes, spelled differently — MUST be rejected.

    88 base64 characters carry 528 bits and a 64-byte signature has 512. The last
    data character holds two signature bits and four unused ones, which RFC 4648
    §3.5 says an encoder sets to zero. Setting one gives text that a lenient
    decoder turns into the same 64 bytes."""
    r = _message_receipt(
        receipt_id="30303030-3030-4030-8030-303030303030",
        issued_at="2026-05-21T21:30:00Z",
        human_summary="Sent the signed agreement to the counterparty.",
    )
    sign_receipt(ISSUER_SK, r)
    canonical = r["signature"]
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    assert canonical.endswith("==") and len(canonical) == 88
    respelled = canonical[:-3] + alphabet[alphabet.index(canonical[-3]) | 1] + "=="
    assert respelled != canonical
    assert base64.b64decode(respelled) == base64.b64decode(canonical)
    r["signature"] = respelled
    emit(
        "30-noncanonical-signature-encoding",
        "A valid receipt whose signature text has a non-zero unused bit in its last "
        "base64 character. A lenient decoder yields the same 64 bytes, which verify; "
        "a conforming verifier MUST reject the text, because the signature is inside "
        "the bytes a chain link hashes and one receipt must not have several hashes.",
        "spec.md §6.3 step 4",
        "signature_fail",
        r,
    )


def vector_31_small_order_issuer_key() -> None:
    """An issuer key nobody holds, and a signature that verifies anyway.

    The key is the identity point of edwards25519 (y = 1), a point of order 1. No
    private key exists for it. The signature is R = the identity point, S = 0:
    under a small-order key that pair satisfies the Ed25519 equation for every
    message, so nothing was signed and anyone can write this receipt."""
    identity_point = bytes([1]) + bytes(31)
    r = _message_receipt(
        receipt_id="31313131-3131-4131-8131-313131313131",
        issued_at="2026-05-21T21:45:00Z",
        human_summary="Agreed to the terms on behalf of the principal.",
    )
    r["issuer_did"] = did_key_from_pubkey(identity_point)
    r["signature"] = base64.b64encode(identity_point + bytes(32)).decode("ascii")
    emit(
        "31-small-order-issuer-key",
        "issuer_did encodes the identity point of the curve, a key of order 1 that "
        "nobody holds. The signature (R = identity, S = 0) satisfies the Ed25519 "
        "equation for every message under such a key, so a verifier that only runs "
        "the equation accepts it. A conforming verifier MUST refuse the key.",
        "spec.md §6.3 step 2",
        "signature_fail",
        r,
    )


def vector_32_issuer_did_trailing_newline() -> None:
    """The issuer's did:key with a line feed after it, signed by the issuer.

    A base58 decoder that ignores surrounding whitespace resolves it to the
    issuer's key, and the signature is genuinely over these bytes. Accepting it
    would give one key two names."""
    r = _message_receipt(
        receipt_id="32323232-3232-4232-8232-323232323232",
        issued_at="2026-05-21T22:00:00Z",
        human_summary="Sent a reminder to the counterparty.",
    )
    r["issuer_did"] = ISSUER_DID + "\n"
    sign_receipt(ISSUER_SK, r)
    emit(
        "32-issuer-did-trailing-newline",
        "issuer_did is the issuer's did:key followed by a line feed, and the "
        "signature is valid over the receipt as written. A pattern check whose `$` "
        "also matches before a final line feed, plus a base58 decoder that ignores "
        "whitespace, accepts it as a second name for the same key. A conforming "
        "verifier MUST reject it: a pattern matches the whole value.",
        "spec.md §3.3",
        "schema_fail",
        r,
    )


def vector_33_receipt_id_trailing_newline() -> None:
    """A receipt_id with a line feed after it, validly signed."""
    r = _message_receipt(
        receipt_id="33333333-3333-4333-8333-333333333333\n",
        issued_at="2026-05-21T22:15:00Z",
        human_summary="Sent a second reminder to the counterparty.",
    )
    sign_receipt(ISSUER_SK, r)
    emit(
        "33-receipt-id-trailing-newline",
        "receipt_id is a UUID followed by a line feed, and the signature is valid "
        "over the receipt as written. Accepted, it would be a second receipt under "
        "what reads as the same id. A conforming verifier MUST reject it: a pattern "
        "matches the whole value.",
        "spec.md §3.1",
        "schema_fail",
        r,
    )


def vector_34_issued_at_names_no_instant() -> None:
    """The right shape, but no such moment: month 13, hour 99."""
    r = _message_receipt(
        receipt_id="34343434-3434-4434-8434-343434343434",
        issued_at="2026-13-45T99:99:99Z",
        human_summary="Sent a message at a time that does not exist.",
    )
    sign_receipt(ISSUER_SK, r)
    emit(
        "34-issued-at-names-no-instant",
        "issued_at matches the timestamp pattern digit for digit and names no "
        "instant (month 13, day 45, 99:99:99). The signature is valid. A verifier "
        "that checks only the pattern accepts a receipt that can never be placed "
        "in time. A conforming verifier MUST reject it.",
        "spec.md §3.3",
        "schema_fail",
        r,
    )


def vector_35_witness_under_signer_did() -> None:
    """A co-signature whose co-signer is named under the alias readers accept."""
    r = _witnessed_receipt(
        receipt_id="35353535-3535-4535-8535-353535353535", issued_at="2026-05-21T22:30:00Z"
    )
    counterparty_entry = r["evidence"]["witness_signatures"][0]
    counterparty_entry["signer_did"] = counterparty_entry.pop("witness_did")
    emit(
        "35-witness-under-signer-did",
        "The counterparty's co-signature names the co-signer under `signer_did`, "
        "the older name some writers still use. Writers emit `witness_did`; readers "
        "accept both. A conforming verifier MUST accept this receipt, and the "
        "co-signature corroborates it as it would under `witness_did`.",
        "spec.md §5.1",
        "verify_pass",
        r,
        extra_keys=witness_keys_b64(),
    )


def _malformed(
    name: str, receipt_id: str, description: str, spec_ref: str, change: Callable[[dict], None]
) -> None:
    """A purchase with every member in order, then ``change`` applied, then signed:
    the signature is valid over the receipt as written, so its shape is the only
    thing a verifier can refuse it for."""
    r = base_receipt(
        receipt_id=receipt_id,
        issued_at="2026-05-21T22:45:00Z",
        category="purchase",
        human_summary="Paid Toscanini's $9.50 for two scoops.",
    )
    r["action"]["counterparty_did"] = COUNTERPARTY_DID
    r["action"]["amount"] = {"currency": "USD", "cents": -950}
    change(r)
    sign_receipt(ISSUER_SK, r)
    emit(name, description, spec_ref, "schema_fail", r)


def vector_36_unknown_action_member() -> None:
    _malformed(
        "36-unknown-action-member",
        "36363636-3636-4636-8636-363636363636",
        "The action carries `order_id`, a member the action schema does not define. "
        "The signature is valid. An action has no unknown members in strict or "
        "tolerant mode: tolerance covers an unknown top-level member and an unknown "
        "category, nothing inside a known object. A conforming verifier MUST reject.",
        "spec.md §3, §4",
        lambda r: r["action"].update(order_id="TOSC-20260521-0042"),
    )


def vector_37_amount_cents_not_a_whole_number() -> None:
    _malformed(
        "37-amount-cents-not-a-whole-number",
        "37373737-3737-4737-8737-373737373737",
        "action.amount.cents is -950.5. Cents are a whole number of the currency's "
        "minor unit. The signature is valid. A conforming verifier MUST reject.",
        "spec.md §4.2",
        lambda r: r["action"]["amount"].update(cents=-950.5),
    )


def vector_38_other_without_action_type_label() -> None:
    _malformed(
        "38-other-without-action-type-label",
        "38383838-3838-4838-8838-383838383838",
        "The category is `other` and there is no machine_payload.action_type_label "
        "to say what the action was. The signature is valid. A conforming verifier "
        "MUST reject.",
        "spec.md §4.3",
        lambda r: r["action"].update(category="other"),
    )


def vector_39_region_code_in_lower_case() -> None:
    _malformed(
        "39-region-code-in-lower-case",
        "39393939-3939-4939-8939-393939393939",
        "jurisdiction.action_locus is `us-ma`. A region is an ISO 3166 code in "
        "upper case. The signature is valid. A conforming verifier MUST reject.",
        "spec.md §8",
        lambda r: r.update(jurisdiction={"action_locus": "us-ma"}),
    )


def vector_40_extension_key_without_namespace() -> None:
    _malformed(
        "40-extension-key-without-namespace",
        "40404040-4040-4040-8040-404040404040",
        "extensions carries the key `workflow_id`. An extension key is "
        "`<namespace>.<field>`, the namespace being a domain its author controls, so "
        "that two authors cannot pick the same key. The signature is valid. A "
        "conforming verifier MUST reject.",
        "spec.md §12.1",
        lambda r: r.update(extensions={"workflow_id": "WF-12345"}),
    )


def vector_41_evidence_hash_not_a_sha256() -> None:
    _malformed(
        "41-evidence-hash-not-a-sha256",
        "41414141-4141-4141-8141-414141414141",
        "evidence.screenshots[0].hash is an MD5 digest. Evidence is referred to by "
        "`sha256:` and 64 lower-case hex digits. The signature is valid. A "
        "conforming verifier MUST reject.",
        "spec.md §5",
        lambda r: r.update(
            evidence={
                "screenshots": [
                    {"hash": "md5:9e107d9d372bb6826bd81d3542a419d6", "mime": "image/png"}
                ]
            }
        ),
    )


def _purchase_for(receipt_id: str, cents: int) -> dict:
    r = base_receipt(
        receipt_id=receipt_id,
        issued_at="2026-05-21T22:45:00Z",
        category="purchase",
        human_summary="Paid Toscanini's for two scoops.",
    )
    r["action"]["counterparty_did"] = COUNTERPARTY_DID
    r["action"]["amount"] = {"currency": "USD", "cents": cents}
    return r


def vector_42_amount_cents_beyond_safe_integer() -> None:
    r = _purchase_for("42424242-4242-4242-8242-424242424242", -(2**53 + 1))
    # Signed the way a JCS writer that does not refuse the value signs it: the
    # integer becomes its nearest double, -9007199254740992. The same signature
    # would then also cover cents = -9007199254740992 (spec §6.1).
    rounded = copy.deepcopy(r)
    rounded["action"]["amount"]["cents"] = float(-(2**53 + 1))
    signature = ISSUER_SK.sign(signing_bytes(rounded))
    r["signature"] = base64.b64encode(signature).decode("ascii")
    emit(
        "42-amount-cents-beyond-safe-integer",
        "action.amount.cents is -9007199254740993, one beyond -(2^53 - 1). RFC 8785 "
        "writes every number as an IEEE-754 double, and this one as "
        "-9007199254740992, so the signature, made over those bytes, would equally "
        "cover cents = -9007199254740992: it does not commit to the amount. A "
        "conforming verifier MUST reject, before it checks the signature.",
        "spec.md §6.1",
        "schema_fail",
        r,
    )


def vector_43_amount_cents_at_safe_integer_limit() -> None:
    r = _purchase_for("43434343-4343-4343-8343-434343434343", -(2**53 - 1))
    sign_receipt(ISSUER_SK, r)
    emit(
        "43-amount-cents-at-safe-integer-limit",
        "action.amount.cents is -9007199254740991, -(2^53 - 1): the largest amount "
        "a receipt can carry, exactly representable as a double. A conforming "
        "verifier MUST accept.",
        "spec.md §6.1",
        "verify_pass",
        r,
    )


def vector_44_currency_not_iso_4217() -> None:
    _malformed(
        "44-currency-not-iso-4217",
        "44444444-4444-4444-8444-444444444444",
        "action.amount.currency is `BTC`. Three capital letters, but not a currency "
        "ISO 4217 lists: an amount is money, in a currency of the list in "
        "`iso4217.json`. The signature is valid. A conforming verifier MUST reject.",
        "spec.md §4.2",
        lambda r: r["action"]["amount"].update(currency="BTC"),
    )


def vector_45_currency_is_a_metal() -> None:
    _malformed(
        "45-currency-is-a-metal",
        "45454545-4545-4545-8545-454545454545",
        "action.amount.currency is `XAU`, gold. ISO 4217 gives it a code but no "
        "minor unit: it is not a currency, and `cents` of it mean nothing. The "
        "signature is valid. A conforming verifier MUST reject.",
        "spec.md §4.2",
        lambda r: r["action"]["amount"].update(currency="XAU"),
    )


def vector_46_amount_in_yen() -> None:
    r = _purchase_for("46464646-4646-4646-8646-464646464646", -1500)
    r["action"]["human_summary"] = "Paid ¥1,500 for two scoops."
    r["action"]["amount"]["currency"] = "JPY"
    sign_receipt(ISSUER_SK, r)
    emit(
        "46-amount-in-yen",
        "action.amount is -1500 JPY. `cents` counts the currency's minor unit, and "
        "the yen has none: this is ¥1,500, not ¥15.00. A conforming verifier MUST "
        "accept.",
        "spec.md §4.2",
        "verify_pass",
        r,
    )


# edwards25519 group order (RFC 8032 §5.1).
GROUP_ORDER = 2**252 + 27742317777372353535851937790883648493
#: The encoding of a point of order 8 (one of the small-order encodings of §6.3).
ORDER_8_POINT = bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")


def _issuer_scalar() -> int:
    """The issuer's secret scalar a (RFC 8032 §5.1.5), from its public seed."""
    h = bytearray(hashlib.sha512(ISSUER_SEED).digest()[:32])
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    return int.from_bytes(h, "little")


def _zero_nonce_signature(message: bytes) -> bytes:
    """What a signer whose nonce r is 0 writes: R = the identity point, S = k*a.
    It satisfies [S]B = R + [k]A, and it hands out a = S / k mod L."""
    r_point = bytes([1]) + bytes(31)
    k = int.from_bytes(hashlib.sha512(r_point + ISSUER_PK + message).digest(), "little")
    s = (k % GROUP_ORDER) * _issuer_scalar() % GROUP_ORDER
    return r_point + s.to_bytes(32, "little")


def vector_47_signature_r_is_identity() -> None:
    r = base_receipt(
        receipt_id="47474747-4747-4747-8747-474747474747",
        issued_at="2026-05-21T21:45:00Z",
        category="message_sent",
        human_summary="Sent the signed contract to the counterparty.",
    )
    r["action"]["counterparty_did"] = COUNTERPARTY_DID
    signature = _zero_nonce_signature(signing_bytes(r))
    r["signature"] = base64.b64encode(signature).decode("ascii")
    emit(
        "47-signature-r-is-identity",
        "Signed by the issuer with a nonce of zero: R is the identity point and "
        "S = k*a mod L, which satisfies the Ed25519 equation. Such a signature hands "
        "out the issuer's secret scalar (a = S/k mod L), and some libraries accept "
        "it while others refuse it. A conforming verifier MUST reject an R of small "
        "order.",
        "spec.md §6.3 step 5",
        "signature_fail",
        r,
    )


def vector_48_signature_r_of_order_8() -> None:
    r = _message_receipt(
        receipt_id="48484848-4848-4848-8848-484848484848",
        issued_at="2026-05-21T21:45:00Z",
        human_summary="Sent the signed contract to the counterparty.",
    )
    signature = base64.b64decode(r["signature"])
    r["signature"] = base64.b64encode(ORDER_8_POINT + signature[32:]).decode("ascii")
    emit(
        "48-signature-r-of-order-8",
        "The signature's R is a point of order 8. No signature with such an R "
        "satisfies the cofactorless equation, but a verifier that multiplies by the "
        "cofactor can accept one. A conforming verifier MUST reject an R of small "
        "order.",
        "spec.md §6.3 step 5",
        "signature_fail",
        r,
    )


def vector_49_signature_s_not_reduced() -> None:
    r = _message_receipt(
        receipt_id="49494949-4949-4949-8949-494949494949",
        issued_at="2026-05-21T21:45:00Z",
        human_summary="Sent the signed contract to the counterparty.",
    )
    signature = base64.b64decode(r["signature"])
    s = int.from_bytes(signature[32:], "little") + GROUP_ORDER
    r["signature"] = base64.b64encode(signature[:32] + s.to_bytes(32, "little")).decode("ascii")
    emit(
        "49-signature-s-not-reduced",
        "A valid signature with L added to its S. A verifier that reduces S modulo "
        "L accepts it, so the receipt would have two signatures and two chain links "
        "(§6.4). A conforming verifier MUST reject an S that is not below L.",
        "spec.md §6.3 step 5",
        "signature_fail",
        r,
    )


def vector_50_issuer_key_not_on_curve() -> None:
    off_curve = (2).to_bytes(32, "little")  # y = 2: no x satisfies the curve equation
    r = _message_receipt(
        receipt_id="50505050-5050-4050-8050-505050505050",
        issued_at="2026-05-21T21:45:00Z",
        human_summary="Agreed to the terms on behalf of the principal.",
    )
    r["issuer_did"] = did_key_from_pubkey(off_curve)
    emit(
        "50-issuer-key-not-on-curve",
        "issuer_did encodes y = 2, for which no point of edwards25519 exists: the "
        "did:key names nobody. A conforming verifier MUST refuse to resolve it.",
        "spec.md §6.3 step 2",
        "signature_fail",
        r,
    )


def main() -> int:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    print(f"Generating ARP v0.1 conformance vectors in {OUTPUT_DIR}\n")
    print(f"Issuer DID:    {ISSUER_DID}")
    print(f"Principal DID: {PRINCIPAL_DID}\n")

    vector_01_basic_purchase()
    vector_02_purchase_full()
    vector_03_message_sent()
    vector_04_data_shared_gdpr()
    vector_05_attestation_issued()
    vector_06_vote_cast()
    vector_07_decision_made()
    vector_08_record_filed()
    vector_09_appointment_booked()
    vector_10_reversal()
    chain_genesis = vector_11_chain_genesis()
    vector_12_chain_linked(chain_genesis)
    vector_13_multilang_summary()
    vector_14_requires_review()
    vector_15_with_tool_invocations()
    vector_16_invalid_signature()
    vector_17_wrong_version()
    vector_18_oversized_summary()
    vector_19_broken_hash_chain()
    vector_20_invalid_did()
    vector_21_unknown_extension_tolerant()
    vector_22_unknown_category_tolerant()
    vector_23_witnessed_receipt()
    vector_24_witness_tampered()
    vector_25_unknown_top_level_member()
    vector_26_stale_issued_at()
    vector_27_forward_dated_issued_at()
    vector_28_fresh_at_window_edge()
    vector_29_reversal_issuer_mismatch()
    vector_30_noncanonical_signature_encoding()
    vector_31_small_order_issuer_key()
    vector_32_issuer_did_trailing_newline()
    vector_33_receipt_id_trailing_newline()
    vector_34_issued_at_names_no_instant()
    vector_35_witness_under_signer_did()
    vector_36_unknown_action_member()
    vector_37_amount_cents_not_a_whole_number()
    vector_38_other_without_action_type_label()
    vector_39_region_code_in_lower_case()
    vector_40_extension_key_without_namespace()
    vector_41_evidence_hash_not_a_sha256()
    vector_42_amount_cents_beyond_safe_integer()
    vector_43_amount_cents_at_safe_integer_limit()
    vector_44_currency_not_iso_4217()
    vector_45_currency_is_a_metal()
    vector_46_amount_in_yen()
    vector_47_signature_r_is_identity()
    vector_48_signature_r_of_order_8()
    vector_49_signature_s_not_reduced()
    vector_50_issuer_key_not_on_curve()

    print("\nDone. 50 vectors generated.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
