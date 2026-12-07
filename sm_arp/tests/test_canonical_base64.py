"""§6.3 step 4 — a signature has exactly one accepted spelling.

MALLEABLE    every re-spelling of a valid signature is rejected, at ``signature``
STABLE       so one receipt has one chain link
UNAFFECTED   what the library issues still verifies
WITNESSES    a re-spelled co-signature does not corroborate
"""

from __future__ import annotations

import base64
import copy
from typing import Any

import pytest

from sm_arp import (
    Identity,
    build_action,
    chain_link,
    issue_receipt,
    verify_receipt,
    verify_signature,
)
from sm_arp.vrp import cosign_receipt, is_corroborated

ISSUER = Identity.from_seed(b"i" * 32)
COUNTERPARTY = Identity.from_seed(b"c" * 32)
_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def _receipt() -> dict[str, Any]:
    return issue_receipt(
        ISSUER,
        principal_did=ISSUER.did,
        issued_at="2026-03-03T00:00:00Z",
        action=build_action(
            category="message_sent",
            human_summary="Sent the report.",
            counterparty_did=COUNTERPARTY.did,
        ),
    )


def _cosigned() -> dict[str, Any]:
    receipt = _receipt()
    entry = cosign_receipt(receipt, signing_key_bytes=b"c" * 32)
    receipt["evidence"] = {"witness_signatures": [entry]}
    return receipt


def _respellings(sig: str) -> list[str]:
    """The 15 other texts a lenient decoder turns into the same 64 bytes."""
    assert len(sig) == 88 and sig.endswith("==")
    index = _ALPHABET.index(sig[-3])
    assert index % 16 == 0, "a canonical encoding leaves the four unused bits zero"
    return [sig[:-3] + _ALPHABET[index | bits] + "==" for bits in range(1, 16)]


def test_the_respellings_really_are_the_same_signature() -> None:
    """Guards the test itself: if these did not decode to the signed bytes, the
    rejections below would prove nothing about encoding."""
    sig = _receipt()["signature"]
    variants = _respellings(sig)
    assert len(set(variants)) == 15 and sig not in variants
    assert {base64.b64decode(v, validate=True) for v in variants} == {base64.b64decode(sig)}


def test_every_respelling_of_a_valid_signature_is_rejected() -> None:
    receipt = _receipt()
    assert verify_receipt(receipt).ok
    for variant in _respellings(receipt["signature"]):
        forged = copy.deepcopy(receipt)
        forged["signature"] = variant
        for res in (verify_receipt(forged), verify_signature(forged)):
            assert (res.ok, res.stage) == (False, "signature"), variant
            assert "canonical" in res.detail


def test_a_respelled_copy_would_have_had_a_different_chain_link() -> None:
    """Why the rule exists: the signature text is inside the hashed bytes."""
    receipt = _receipt()
    forged = copy.deepcopy(receipt)
    forged["signature"] = _respellings(receipt["signature"])[0]
    assert chain_link(forged) != chain_link(receipt)
    assert not verify_receipt(forged).ok


@pytest.mark.parametrize(
    "mangle",
    [
        lambda s: s.rstrip("="),
        lambda s: s[:-1],
        lambda s: s + "=",
        lambda s: s[:40] + "\n" + s[40:],
        lambda s: " " + s,
        lambda s: s.replace("+", "-").replace("/", "_") if ("+" in s or "/" in s) else s[:-2],
    ],
    ids=["unpadded", "half-padded", "over-padded", "newline", "leading-space", "urlsafe"],
)
def test_other_spellings_stay_rejected(mangle: Any) -> None:
    receipt = _receipt()
    receipt["signature"] = mangle(receipt["signature"])
    res = verify_receipt(receipt)
    assert (res.ok, res.stage) == (False, "signature")


def test_issued_receipts_are_canonical_for_many_keys() -> None:
    """The last two signature bits vary by key and message; all 4 values of the
    final data character must round-trip."""
    endings = set()
    for n in range(64):
        issuer = Identity.from_seed(bytes([n]) * 32)
        receipt = issue_receipt(
            issuer,
            principal_did=issuer.did,
            action=build_action(category="message_sent", human_summary=f"Message {n}."),
        )
        assert verify_receipt(receipt).ok
        endings.add(receipt["signature"][-3])
    assert endings <= {"A", "Q", "g", "w"}
    assert len(endings) > 1


def test_a_respelled_cosignature_does_not_corroborate() -> None:
    receipt = _cosigned()
    assert is_corroborated(receipt)
    entry = receipt["evidence"]["witness_signatures"][0]
    entry["signature"] = _respellings(entry["signature"])[0]
    assert not is_corroborated(receipt)
    # The issuer signature does not cover witnesses, so the receipt still verifies.
    assert verify_receipt(receipt).ok


@pytest.mark.parametrize("junk", [None, 7, ["QQ=="], {"sig": "QQ=="}, b"QQ==", ""])
def test_a_cosignature_that_is_not_text_never_raises(junk: Any) -> None:
    receipt = _cosigned()
    receipt["evidence"]["witness_signatures"][0]["signature"] = junk
    assert not is_corroborated(receipt)
