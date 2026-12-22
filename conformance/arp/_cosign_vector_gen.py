"""Generates the co-signing companion vectors (``spec/arp/0.1/cosign.md`` §7).

Writes ``vectors/arp/0.1-cosign/``. Deterministic: the seeds are those of
``_vector_gen.py`` and Ed25519 signing has no randomness, so a second run
produces identical files. Like ``_vector_gen.py`` it builds everything from
primitives and does not import the ``sm_arp`` library.

Usage::

    python conformance/arp/_cosign_vector_gen.py
"""

from __future__ import annotations

import base64
import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from conformance.arp._vector_gen import (
    COUNTERPARTY_DID,
    COUNTERPARTY_SEED,
    COUNTERPARTY_SK,
    ISSUER_DID,
    ISSUER_SEED,
    ISSUER_SK,
    PRINCIPAL_DID,
    PRINCIPAL_SEED,
    WITNESS_DID,
    WITNESS_SEED,
    WITNESS_SK,
    did_key_from_pubkey,
    keypair,
    receipt_hash_chain_link,
    sign_receipt,
    witness_entry,
)

OUTPUT_DIR = Path(__file__).resolve().parent.parent.parent / "vectors" / "arp" / "0.1-cosign"
PROFILE = "cosign"
COUNTERPART_KEY = "stellarminds.ai.counterpart"

# The human the counterparty's agent acts for.
COUNTERPARTY_PRINCIPAL_SEED = b"arp-vector-cp-principal-seed32b!"
assert len(COUNTERPARTY_PRINCIPAL_SEED) == 32
_, _CP_PRINCIPAL_PK = keypair(COUNTERPARTY_PRINCIPAL_SEED)
COUNTERPARTY_PRINCIPAL_DID = did_key_from_pubkey(_CP_PRINCIPAL_PK)

KEYS = {
    "issuer": ISSUER_SEED,
    "principal": PRINCIPAL_SEED,
    "counterparty": COUNTERPARTY_SEED,
    "counterparty_principal": COUNTERPARTY_PRINCIPAL_SEED,
    "witness": WITNESS_SEED,
}


def receipt_hash(receipt: dict) -> str:
    return receipt_hash_chain_link(receipt).removeprefix("sha256:")


def payment(receipt_id: str, *, cents: int = -1250, summary: str | None = None) -> dict:
    """The issuer's receipt for a payment to the counterparty."""
    r = {
        "version": "arp/0.1",
        "receipt_id": receipt_id,
        "issuer_did": ISSUER_DID,
        "principal_did": PRINCIPAL_DID,
        "issued_at": "2026-05-21T22:00:00Z",
        "action": {
            "category": "payment_sent",
            "human_summary": summary or "Paid the bike shop $12.50 for a tube replacement.",
            "outcome": "completed",
            "counterparty_did": COUNTERPARTY_DID,
            "counterparty_label": "Broadway Bicycle School",
            "amount": {"currency": "USD", "cents": cents},
        },
    }
    return sign_receipt(ISSUER_SK, r)


def counterpart(
    receipt_id: str,
    original: dict,
    *,
    category: str = "payment_received",
    cents: int | None = 1250,
    signer=COUNTERPARTY_SK,
    signer_did: str = COUNTERPARTY_DID,
    link: dict | None = None,
) -> dict:
    """The counterparty's own receipt for the same payment, linked to ``original``."""
    r = {
        "version": "arp/0.1",
        "receipt_id": receipt_id,
        "issuer_did": signer_did,
        "principal_did": COUNTERPARTY_PRINCIPAL_DID,
        "issued_at": "2026-05-21T22:00:05Z",
        "action": {
            "category": category,
            "human_summary": "Received $12.50 from a customer's agent for a tube replacement.",
            "outcome": "completed",
            "counterparty_did": ISSUER_DID,
        },
        "extensions": {
            COUNTERPART_KEY: link
            or {
                "v": 1,
                "receipt_hash": receipt_hash(original),
                "receipt_id": original["receipt_id"],
                "issuer_did": original["issuer_did"],
            }
        },
    }
    if cents is not None:
        r["action"]["amount"] = {"currency": "USD", "cents": cents}
    return sign_receipt(signer, r)


def emit(name: str, description: str, spec_ref: str, expected_outcome: str, **body: object) -> None:
    doc = {
        "id": name,
        "description": description,
        "spec_ref": spec_ref,
        "profile": PROFILE,
        "expected_outcome": expected_outcome,
        "private_keys": {k: base64.b64encode(v).decode("ascii") for k, v in KEYS.items()},
        **body,
    }
    path = OUTPUT_DIR / f"{name}.json"
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
    print(f"  wrote {path.relative_to(OUTPUT_DIR.parent.parent.parent)}")


def exchange(receipt: dict, response: dict, *, attached: bool) -> dict:
    after = copy.deepcopy(receipt)
    if attached:
        after["evidence"] = {"witness_signatures": [response["witness"]]}
    return {
        "receipt": receipt,
        "request": {"type": "arp.cosign.request/0.1", "receipt": receipt},
        "response": response,
        "receipt_after": after,
        "corroborated_after": attached,
    }


def main() -> int:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    print(f"Generating co-signing vectors in {OUTPUT_DIR}\n")

    r = payment("c0510001-0000-4000-8000-000000000001")
    emit(
        "cs-01-cosign-exchange",
        "The issuer asks the counterparty named in its receipt for a co-signature and "
        "gets one. The issuer checks the response and attaches the entry. The issuer's "
        "signature and the receipt hash are the same before and after.",
        "cosign.md §3",
        "cosign_attached",
        **exchange(
            r,
            {
                "type": "arp.cosign.response/0.1",
                "receipt_hash": receipt_hash(r),
                "status": "cosigned",
                "witness": witness_entry(COUNTERPARTY_SK, COUNTERPARTY_DID, r),
            },
            attached=True,
        ),
    )

    r = payment("c0510002-0000-4000-8000-000000000002")
    emit(
        "cs-02-declined",
        "The counterparty declines. The receipt is unchanged: valid, and not "
        "corroborated. That is not an error.",
        "cosign.md §2.1, §3.3",
        "cosign_refused",
        **exchange(
            r,
            {
                "type": "arp.cosign.response/0.1",
                "receipt_hash": receipt_hash(r),
                "status": "refused",
                "reason": "declined",
            },
            attached=False,
        ),
    )

    r = payment("c0510003-0000-4000-8000-000000000003")
    emit(
        "cs-03-witness-not-counterparty",
        "The response says 'cosigned' and its signature verifies over the receipt, but "
        "it was made by a third party, not by the agent the receipt names as its "
        "counterparty. The issuer MUST NOT attach it as the counterparty's "
        "co-signature. The receipt is unchanged.",
        "cosign.md §3.3",
        "cosign_invalid_response",
        **exchange(
            r,
            {
                "type": "arp.cosign.response/0.1",
                "receipt_hash": receipt_hash(r),
                "status": "cosigned",
                "witness": witness_entry(WITNESS_SK, WITNESS_DID, r),
            },
            attached=False,
        ),
    )

    r = payment("c0510004-0000-4000-8000-000000000004")
    other = payment("c0510004-0000-4000-8000-0000000000ff", cents=-99)
    emit(
        "cs-04-response-for-another-receipt",
        "A genuine 'cosigned' response from the counterparty, for a different receipt "
        "of the same issuer. Its receipt_hash is not this receipt's and its "
        "co-signature does not verify over this receipt. The receipt is unchanged.",
        "cosign.md §3.3",
        "cosign_invalid_response",
        **exchange(
            r,
            {
                "type": "arp.cosign.response/0.1",
                "receipt_hash": receipt_hash(other),
                "status": "cosigned",
                "witness": witness_entry(COUNTERPARTY_SK, COUNTERPARTY_DID, other),
            },
            attached=False,
        ),
    )

    original = payment("c0510005-0000-4000-8000-000000000005")
    emit(
        "cs-05-counterpart-pair",
        "A payment recorded by both sides. The issuer's receipt says it paid $12.50; "
        "the counterparty's own receipt, for its own principal, says it received "
        "$12.50 and points at the first receipt by hash. The pair verifies.",
        "cosign.md §4",
        "pair_accept",
        original=original,
        counterpart=counterpart("c0510005-0000-4000-8000-0000000000c5", original),
    )

    original = payment("c0510006-0000-4000-8000-000000000006")
    rewritten = payment(
        "c0510006-0000-4000-8000-000000000006",
        summary="Paid the bike shop $12.50 for a new wheel.",
    )
    emit(
        "cs-06-counterpart-hash-mismatch",
        "The counterpart points at a receipt with this receipt_id and issuer, but by "
        "the hash of a different version of it. The verifier holds the version in "
        "'original'. Only the hash tells the two apart, and it does not match.",
        "cosign.md §4.2 item 3",
        "pair_reject",
        original=original,
        counterpart=counterpart("c0510006-0000-4000-8000-0000000000c6", rewritten),
    )

    original = payment("c0510007-0000-4000-8000-000000000007")
    emit(
        "cs-07-counterpart-parties-not-mirrored",
        "The counterpart is issued by an agent that the original does not name as its "
        "counterparty. A third party cannot make itself the other side of someone "
        "else's interaction.",
        "cosign.md §4.2 item 5",
        "pair_reject",
        original=original,
        counterpart=counterpart(
            "c0510007-0000-4000-8000-0000000000c7",
            original,
            signer=WITNESS_SK,
            signer_did=WITNESS_DID,
        ),
    )

    original = payment("c0510008-0000-4000-8000-000000000008")
    emit(
        "cs-08-counterpart-category-mismatch",
        "The original is a payment_sent. Its counterpart must be a payment_received; "
        "this one is a message_received.",
        "cosign.md §4.2 item 6",
        "pair_reject",
        original=original,
        counterpart=counterpart(
            "c0510008-0000-4000-8000-0000000000c8",
            original,
            category="message_received",
            cents=None,
        ),
    )

    original = payment("c0510009-0000-4000-8000-000000000009")
    emit(
        "cs-09-counterpart-amount-mismatch",
        "The original says $12.50 was paid; the counterpart says $10.00 was received. "
        "The two amounts do not add up to zero.",
        "cosign.md §4.2 item 7",
        "pair_reject",
        original=original,
        counterpart=counterpart("c0510009-0000-4000-8000-0000000000c9", original, cents=1000),
    )

    first = payment("c0510010-0000-4000-8000-000000000010")
    middle = counterpart("c0510010-0000-4000-8000-0000000000ca", first)
    # The issuer answers the counterpart with a receipt that points back at it.
    third = {
        "version": "arp/0.1",
        "receipt_id": "c0510010-0000-4000-8000-0000000000cb",
        "issuer_did": ISSUER_DID,
        "principal_did": PRINCIPAL_DID,
        "issued_at": "2026-05-21T22:00:10Z",
        "action": {
            "category": "payment_sent",
            "human_summary": "Paid the bike shop $12.50 for a tube replacement.",
            "outcome": "completed",
            "counterparty_did": COUNTERPARTY_DID,
            "amount": {"currency": "USD", "cents": -1250},
        },
        "extensions": {
            COUNTERPART_KEY: {
                "v": 1,
                "receipt_hash": receipt_hash(middle),
                "receipt_id": middle["receipt_id"],
                "issuer_did": middle["issuer_did"],
            }
        },
    }
    sign_receipt(ISSUER_SK, third)
    emit(
        "cs-10-counterpart-of-counterpart",
        "The link points at a receipt that is itself a counterpart. Parties, "
        "categories and amounts all mirror. A pair is a pair, not a chain, so it is "
        "rejected.",
        "cosign.md §4.2 item 4",
        "pair_reject",
        original=middle,
        counterpart=third,
    )

    r = payment("c0510011-0000-4000-8000-000000000011")
    r["evidence"] = {}
    sign_receipt(ISSUER_SK, r)
    emit(
        "cs-11-empty-evidence-object",
        "The issuer signed its receipt with an empty evidence object. The response's "
        "co-signature is the counterparty's and verifies over the receipt, but it "
        "cannot be attached: with only witness_signatures inside it, evidence is "
        "dropped from the signed form, which is then no longer what the issuer signed "
        "(spec.md §6.1). The receipt is left unchanged. A writer that has no evidence "
        "omits the member.",
        "cosign.md §3.3",
        "cosign_invalid_response",
        **exchange(
            r,
            {
                "type": "arp.cosign.response/0.1",
                "receipt_hash": receipt_hash(r),
                "status": "cosigned",
                "witness": witness_entry(COUNTERPARTY_SK, COUNTERPARTY_DID, r),
            },
            attached=False,
        ),
    )

    original = payment("c0510012-0000-4000-8000-000000000012")
    emit(
        "cs-12-counterpart-link-with-chain-link-spelling",
        "The counterpart's link cites the original as `sha256:<hex>`, the spelling "
        "spec.md §6.4 gives every citation of a receipt, instead of the hex digits "
        "alone. A reader takes both spellings and compares the digits. The pair "
        "verifies.",
        "cosign.md §3.4, spec.md §6.4",
        "pair_accept",
        original=original,
        counterpart=counterpart(
            "c0510012-0000-4000-8000-0000000000d2",
            original,
            link={
                "v": 1,
                "receipt_hash": "sha256:" + receipt_hash(original),
                "receipt_id": original["receipt_id"],
                "issuer_did": original["issuer_did"],
            },
        ),
    )

    r = payment("c0510013-0000-4000-8000-000000000013")
    emit(
        "cs-13-response-with-chain-link-spelling",
        "The counterparty's response names the receipt as `sha256:<hex>` (spec.md "
        "§6.4) instead of the hex digits alone. The issuer compares the digits and "
        "attaches the co-signature.",
        "cosign.md §3.4, spec.md §6.4",
        "cosign_attached",
        **exchange(
            r,
            {
                "type": "arp.cosign.response/0.1",
                "receipt_hash": "sha256:" + receipt_hash(r),
                "status": "cosigned",
                "witness": witness_entry(COUNTERPARTY_SK, COUNTERPARTY_DID, r),
            },
            attached=True,
        ),
    )

    print("\nDone. 13 vectors generated.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
