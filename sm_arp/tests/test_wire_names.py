"""Renamed VRP wire values (0.6.0): new names are written, old names still read.

| Old (deprecated alias)                         | New                                         |
|------------------------------------------------|---------------------------------------------|
| ``nanda-rep/0.1``                              | ``sm-rep/0.1``                              |
| ``nanda-rep/0.2``                              | ``sm-rep/0.2``                              |
| ``application/vnd.nanda.receipts-ledger+json`` | ``application/vnd.sm.receipts-ledger+json`` |

Assumptions under test: a reader maps each old name to its new name before it
dispatches on it; nothing rewrites a value that is already in a ledger or a
signed record; an unknown method keeps the behaviour it had (scored as 0.1).

Ways to get a wrong answer without an exception, each tested below:
- scoring an old ``nanda-rep/0.2`` ledger with the 0.1 formula (no corroboration
  gate), so a wash-trading ledger recomputes "correctly" at its inflated score;
- rewriting the stored method to the new name, which changes the bytes a party
  already signed or hashed;
- treating an unrelated string that merely resembles a name as an alias.

``data/vrp-ledger-legacy-names.json`` was written by the released sm-arp 0.5.2
(``nanda-rep/*`` names) and is pinned by SHA-256; ``data/vrp-ledger-new-names.json``
is the same scenario written by this version with the new names.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from sm_arp.identity import did_from_sk
from sm_arp.vrp import (
    LEDGER_MEDIA_TYPE,
    LEDGER_MEDIA_TYPES,
    LEGACY_LEDGER_MEDIA_TYPE,
    LEGACY_SCORING_METHOD,
    LEGACY_SCORING_METHOD_V2,
    SCORING_METHOD,
    SCORING_METHOD_ALIASES,
    SCORING_METHOD_V2,
    build_attestation,
    build_ledger,
    canonical_scoring_method,
    cosign_receipt,
    facet_from_ledger,
    facts_digest,
    is_corroborated_method,
    is_ledger_media_type,
    verify_attestation,
    verify_ledger,
)

DATA = Path(__file__).parent / "data"
LEGACY_FILE = DATA / "vrp-ledger-legacy-names.json"
NEW_FILE = DATA / "vrp-ledger-new-names.json"
# Pinned: written by the released sm-arp 0.5.2. Must never change.
LEGACY_SHA256 = "17040846f06392e4211960426b6b4a219d7e8ee4cd87eca2171cbcfe1bf4d070"
NEW_SHA256 = "d971ecadd29b9e2f7c658e492d1f680410f62bb4a51dc9819035a5be9720bcf4"

_TRUE = lambda _r: True  # noqa: E731 — validity is not what is under test

# A facts record signed under the old names by the released sm-arp 0.5.2.
_SEED = bytes([7]) * 32
_LEGACY_FACTS: dict[str, Any] = {
    "id": "did:key:zSubject",
    "verifiable_receipts": {
        "ledger_uri": "https://x/ledger",
        "ledger_media_type": "application/vnd.nanda.receipts-ledger+json",
        "behavioral_merkle_root": "sha256:abc",
        "scoring_method": "nanda-rep/0.2",
        "reputation_score": 1.0,
    },
}
_LEGACY_DIGEST = "sha256:58c5bab8c2ceca3bd0dd51389bbc916f0b66b082f2d351929ea855efb1e1ee88"
_LEGACY_SIG = (
    "McTVcg7NgRu4VvCjQoQOyg0AZmV+KLKvMXmiU0TmFoDugnoYKZ472nxJiX1nFMwC5Voa9lglhgVBi0cO2JLhAA=="
)


def _load(path: Path) -> dict[str, Any]:
    doc: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return doc


def _dump(doc: dict[str, Any]) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _rec(issuer: bytes, cp: bytes, rid: str, *, cosigned: bool) -> dict[str, Any]:
    r: dict[str, Any] = {
        "version": "arp/0.1",
        "receipt_id": rid,
        "issuer_did": did_from_sk(issuer),
        "issued_at": "2026-01-01T00:00:00Z",
        "action": {
            "category": "message_sent",
            "human_summary": "x",
            "outcome": "completed",
            "counterparty_did": did_from_sk(cp),
        },
    }
    if cosigned:
        r["evidence"] = {"witness_signatures": [cosign_receipt(r, signing_key_bytes=cp)]}
    return r


def _scenario(v1: str, v2: str) -> dict[str, Any]:
    """The scenario of the stored files, rebuilt with the given method names."""
    a, b, c = bytes([1]) * 32, bytes([2]) * 32, bytes([3]) * 32
    rs = [_rec(a, b, "r1", cosigned=True), _rec(a, c, "r2", cosigned=False)]
    out: dict[str, Any] = {}
    for key, method in (("v1", v1), ("v2", v2)):
        ledger = build_ledger(
            subject=did_from_sk(a),
            receipts=rs,
            is_valid=_TRUE,
            as_of="2026-01-01T00:00:00Z",
            method=method,
        )
        out[key] = {
            "ledger": ledger,
            "facet": facet_from_ledger(ledger, ledger_uri="https://example.invalid/ledger"),
        }
    return out


# ── names and mapping: boundaries first ────────────────────────────────


def test_names() -> None:
    assert (SCORING_METHOD, SCORING_METHOD_V2) == ("sm-rep/0.1", "sm-rep/0.2")
    assert LEDGER_MEDIA_TYPE == "application/vnd.sm.receipts-ledger+json"
    assert (LEGACY_SCORING_METHOD, LEGACY_SCORING_METHOD_V2) == ("nanda-rep/0.1", "nanda-rep/0.2")
    assert LEGACY_LEDGER_MEDIA_TYPE == "application/vnd.nanda.receipts-ledger+json"
    assert SCORING_METHOD_ALIASES == {"nanda-rep/0.1": "sm-rep/0.1", "nanda-rep/0.2": "sm-rep/0.2"}
    assert LEDGER_MEDIA_TYPES == (LEDGER_MEDIA_TYPE, LEGACY_LEDGER_MEDIA_TYPE)


@pytest.mark.parametrize(
    "value",
    [
        "",
        "sm-rep/0.3",
        "nanda-rep/0.3",
        "NANDA-REP/0.2",
        " nanda-rep/0.2",
        "nanda-rep/0.2 ",
        "rep/0.2",
    ],
)
def test_lookalikes_are_not_aliases(value: str) -> None:
    assert canonical_scoring_method(value) == value
    assert is_corroborated_method(value) is False


@pytest.mark.parametrize(
    "value", [None, 0.2, 2, b"nanda-rep/0.2", ["sm-rep/0.2"], {"m": "sm-rep/0.2"}]
)
def test_non_strings_are_not_methods(value: object) -> None:
    assert is_corroborated_method(value) is False
    assert is_ledger_media_type(value) is False


def test_mapping() -> None:
    assert canonical_scoring_method("nanda-rep/0.1") == "sm-rep/0.1"
    assert canonical_scoring_method("nanda-rep/0.2") == "sm-rep/0.2"
    assert canonical_scoring_method("sm-rep/0.2") == "sm-rep/0.2"
    assert is_corroborated_method("nanda-rep/0.2") and is_corroborated_method("sm-rep/0.2")
    assert not is_corroborated_method("nanda-rep/0.1") and not is_corroborated_method("sm-rep/0.1")
    assert is_ledger_media_type(LEDGER_MEDIA_TYPE) and is_ledger_media_type(
        LEGACY_LEDGER_MEDIA_TYPE
    )
    assert not is_ledger_media_type("application/json")


# ── stored data under the old names: still verifies, never rewritten ──


def test_legacy_file_is_byte_identical() -> None:
    assert hashlib.sha256(LEGACY_FILE.read_bytes()).hexdigest() == LEGACY_SHA256


def test_new_file_is_byte_identical() -> None:
    assert hashlib.sha256(NEW_FILE.read_bytes()).hexdigest() == NEW_SHA256


def test_legacy_ledgers_verify() -> None:
    doc = _load(LEGACY_FILE)
    assert doc["v1"]["ledger"]["scoring_method"] == "nanda-rep/0.1"
    assert doc["v2"]["ledger"]["scoring_method"] == "nanda-rep/0.2"
    for key in ("v1", "v2"):
        assert verify_ledger(doc[key]["ledger"], is_valid=_TRUE).ok is True


def test_legacy_v2_is_scored_with_the_corroboration_gate() -> None:
    """The 0.2 formula, not the 0.1 one: the uncorroborated receipt earns nothing."""
    ledger = _load(LEGACY_FILE)["v2"]["ledger"]
    assert ledger["reputation_score"] == 1.0 and ledger["corroboration_rate"] == 0.5
    inflated = copy.deepcopy(ledger)
    inflated["reputation_score"] = 2.0  # what the 0.1 formula gives this receipt set
    v = verify_ledger(inflated, is_valid=_TRUE)
    assert v.ok is False and v.stage == "score_mismatch"
    tampered = copy.deepcopy(ledger)
    tampered["corroboration_rate"] = 1.0
    v = verify_ledger(tampered, is_valid=_TRUE)
    assert v.ok is False and v.stage == "score_mismatch"


def test_legacy_ledger_without_corroboration_rate_is_rejected() -> None:
    ledger = copy.deepcopy(_load(LEGACY_FILE)["v2"]["ledger"])
    del ledger["corroboration_rate"]
    v = verify_ledger(ledger, is_valid=_TRUE)
    assert v.ok is False and v.stage == "score_mismatch"


def test_facet_keeps_the_ledger_method_as_written() -> None:
    legacy = _load(LEGACY_FILE)["v2"]["ledger"]
    facet = facet_from_ledger(legacy, ledger_uri="u")
    assert facet["scoring_method"] == "nanda-rep/0.2"  # not rewritten
    assert facet["ledger_media_type"] == LEDGER_MEDIA_TYPE  # a new facet: new name


def test_old_names_still_build_the_pinned_legacy_ledgers() -> None:
    """A caller that asks for an old name gets exactly what 0.5.2 wrote, except the
    facet's media type, which is newly issued and so carries the new name."""
    stored = _load(LEGACY_FILE)
    rebuilt = _scenario(LEGACY_SCORING_METHOD, LEGACY_SCORING_METHOD_V2)
    for key in ("v1", "v2"):
        assert rebuilt[key]["ledger"] == stored[key]["ledger"]
        expected_facet = dict(stored[key]["facet"], ledger_media_type=LEDGER_MEDIA_TYPE)
        assert rebuilt[key]["facet"] == expected_facet


def test_default_names_build_the_new_file() -> None:
    assert _dump(_scenario(SCORING_METHOD, SCORING_METHOD_V2)) == NEW_FILE.read_bytes()


def test_old_and_new_names_score_identically() -> None:
    old, new = _load(LEGACY_FILE), _load(NEW_FILE)
    for key in ("v1", "v2"):
        o, n = old[key]["ledger"], new[key]["ledger"]
        assert {k: v for k, v in o.items() if k != "scoring_method"} == {
            k: v for k, v in n.items() if k != "scoring_method"
        }
        assert canonical_scoring_method(o["scoring_method"]) == n["scoring_method"]


def test_signed_record_with_legacy_names_still_verifies() -> None:
    facts = copy.deepcopy(_LEGACY_FACTS)
    assert facts_digest(facts) == _LEGACY_DIGEST
    attestation = build_attestation(
        facts_record=facts, signing_key_bytes=_SEED, as_of="2026-01-01T00:00:00Z"
    )
    assert attestation["signature"] == _LEGACY_SIG
    facts["attestation"] = attestation
    assert verify_attestation(facts).ok is True
    # Rewriting the old name to the new one is a different record: it no longer verifies.
    facts["verifiable_receipts"]["scoring_method"] = "sm-rep/0.2"
    assert verify_attestation(facts).ok is False
