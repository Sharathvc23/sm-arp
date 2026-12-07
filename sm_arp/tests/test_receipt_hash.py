"""``receipt_hash`` — one receipt, one hash, the one a successor already links to."""

from __future__ import annotations

import copy
import hashlib
import re
from typing import Any

from sm_arp import (
    Identity,
    build_action,
    canonical_bytes,
    chain_link,
    issue_receipt,
    receipt_hash,
)
from sm_arp.vrp import cosign_receipt

ISSUER = Identity.from_seed(b"i" * 32)
COUNTERPARTY_SEED = b"c" * 32
COUNTERPARTY = Identity.from_seed(COUNTERPARTY_SEED)


def _receipt(summary: str = "Sent the report.") -> dict[str, Any]:
    return issue_receipt(
        ISSUER,
        principal_did=ISSUER.did,
        issued_at="2026-03-03T00:00:00Z",
        receipt_id="11111111-1111-4111-8111-111111111111",
        action=build_action(
            category="message_sent", human_summary=summary, counterparty_did=COUNTERPARTY.did
        ),
    )


def test_it_is_the_chain_link_digest_as_bare_lowercase_hex() -> None:
    receipt = _receipt()
    digest = receipt_hash(receipt)
    assert re.fullmatch(r"[0-9a-f]{64}", digest)
    assert f"sha256:{digest}" == chain_link(receipt)
    # Computed independently: SHA-256 of the signed, witness-detached JCS bytes.
    assert digest == hashlib.sha256(canonical_bytes(receipt, include_signature=True)).hexdigest()


def test_a_successor_links_to_the_hash_a_citation_uses() -> None:
    first = _receipt()
    second = issue_receipt(
        ISSUER,
        principal_did=ISSUER.did,
        action=build_action(category="message_sent", human_summary="Sent a follow-up."),
        previous_receipt_hash=chain_link(first),
    )
    assert second["previous_receipt_hash"] == "sha256:" + receipt_hash(first)


def test_a_cosignature_added_later_does_not_change_it() -> None:
    receipt = _receipt()
    before = receipt_hash(receipt)
    receipt["evidence"] = {
        "witness_signatures": [cosign_receipt(receipt, signing_key_bytes=COUNTERPARTY_SEED)]
    }
    assert receipt_hash(receipt) == before


def test_it_commits_to_the_content_and_to_the_signature() -> None:
    receipt = _receipt()
    assert receipt_hash(_receipt("Sent a different report.")) != receipt_hash(receipt)

    resigned = copy.deepcopy(receipt)
    resigned["signature"] = _receipt("Sent a different report.")["signature"]
    assert receipt_hash(resigned) != receipt_hash(receipt)

    unsigned = {k: v for k, v in receipt.items() if k != "signature"}
    assert receipt_hash(unsigned) != receipt_hash(receipt)
