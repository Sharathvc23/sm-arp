"""A pattern matches the whole value, and ``issued_at`` names an instant.

Spec: ``spec.md`` §3.3. The harness validates with JSON Schema, whose patterns are
ECMA 262: ``$`` matches only at the end. Python's ``$`` also matches before a final
line feed, so the harness rewrites each pattern's final anchor when it loads the
schemas. These tests cover every member a pattern constrains, extension keys, and
the shape the rewrite depends on. Vectors ``32`` to ``34`` carry one receipt of
each kind for other implementations.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path
from typing import Any

import base58
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from conformance.arp import (
    SCHEMA_DIR,
    _anchor_patterns,
    _canonical_bytes_for_signing,
    _whole_value_pattern,
    verify_receipt,
    verify_signature,
)

_VECTORS = Path(__file__).resolve().parents[2] / "vectors" / "arp" / "0.1"
_SK = hashlib.sha256(b"arp-whole-value-issuer").digest()
_PK = Ed25519PrivateKey.from_private_bytes(_SK).public_key().public_bytes_raw()
_ISSUER = "did:key:z" + base58.b58encode(b"\xed\x01" + _PK).decode("ascii")
_HASH = "sha256:" + "ab" * 32
# The receipt's own schemas. cosign and pq-signatures describe other documents.
_RECEIPT_SCHEMAS = ("receipt", "action", "evidence", "jurisdiction", "accessibility")


def _sign(receipt: dict[str, Any]) -> dict[str, Any]:
    """Sign what the issuer signs (§6.1): no ``signature``, witnesses detached."""
    sig = Ed25519PrivateKey.from_private_bytes(_SK).sign(_canonical_bytes_for_signing(receipt))
    receipt["signature"] = base64.b64encode(sig).decode("ascii")
    return receipt


def _receipt(**overrides: Any) -> dict[str, Any]:
    receipt: dict[str, Any] = {
        "version": "arp/0.1",
        "receipt_id": "11111111-1111-4111-8111-111111111111",
        "issuer_did": _ISSUER,
        "principal_did": _ISSUER,
        "issued_at": "2026-06-07T00:00:00Z",
        "action": {"category": "message_sent", "human_summary": "hi", "outcome": "completed"},
    }
    receipt.update(overrides)
    return _sign(receipt)


def _full_receipt() -> dict[str, Any]:
    """An unsigned receipt that fills every member a pattern constrains."""
    receipt = _receipt(
        previous_receipt_hash=_HASH,
        action={
            "category": "message_sent",
            "human_summary": "Sent the agreed figures.",
            "outcome": "completed",
            "counterparty_did": _ISSUER,
            "amount": {"currency": "USD", "cents": -425},
            "granted_by_receipt_id": "22222222-2222-4222-8222-222222222222",
            "reversal_of_receipt_id": "33333333-3333-4333-8333-333333333333",
        },
        evidence={
            "prompt_lineage_hash": _HASH,
            "decision_trace_hash": _HASH,
            "screenshots": [{"hash": _HASH, "mime": "image/png"}],
            "tool_invocations": [
                {
                    "tool_did": _ISSUER,
                    "request_hash": _HASH,
                    "response_hash": _HASH,
                    "timestamp": "2026-06-07T00:00:00Z",
                }
            ],
            "witness_signatures": [
                {"witness_did": _ISSUER, "signature": "A" * 86 + "=="},
                # The name readers also accept for the co-signer (spec §5.1).
                {"signer_did": _ISSUER, "signature": "A" * 86 + "=="},
            ],
        },
        jurisdiction={
            "principal_residence": "US-CA",
            "action_locus": "US",
            "data_residency": ["US"],
            "consent_evidence_hash": _HASH,
        },
        accessibility={
            "summary_language": "en-US",
            "alt_summaries": [{"lang": "fr", "summary": "Chiffres envoyés."}],
        },
        extensions={"com.example.note": "x"},
    )
    receipt.pop("signature")
    return receipt


_PATTERNED: list[tuple[str | int, ...]] = [
    ("receipt_id",),
    ("issuer_did",),
    ("principal_did",),
    ("issued_at",),
    ("previous_receipt_hash",),
    ("action", "counterparty_did"),
    ("action", "amount", "currency"),
    ("action", "granted_by_receipt_id"),
    ("action", "reversal_of_receipt_id"),
    ("evidence", "prompt_lineage_hash"),
    ("evidence", "decision_trace_hash"),
    ("evidence", "screenshots", 0, "hash"),
    ("evidence", "screenshots", 0, "mime"),
    ("evidence", "tool_invocations", 0, "tool_did"),
    ("evidence", "tool_invocations", 0, "request_hash"),
    ("evidence", "tool_invocations", 0, "response_hash"),
    ("evidence", "tool_invocations", 0, "timestamp"),
    ("evidence", "witness_signatures", 0, "witness_did"),
    ("evidence", "witness_signatures", 0, "signature"),
    ("evidence", "witness_signatures", 1, "signer_did"),
    ("evidence", "witness_signatures", 1, "signature"),
    ("jurisdiction", "principal_residence"),
    ("jurisdiction", "action_locus"),
    ("jurisdiction", "data_residency", 0),
    ("jurisdiction", "consent_evidence_hash"),
    ("accessibility", "summary_language"),
    ("accessibility", "alt_summaries", 0, "lang"),
]


def _with_newline(path: tuple[str | int, ...]) -> dict[str, Any]:
    """The full receipt with a line feed appended to the member at ``path``, signed
    validly over the result."""
    receipt = _full_receipt()
    target: Any = receipt
    for key in path[:-1]:
        target = target[key]
    assert isinstance(target[path[-1]], str)
    target[path[-1]] += "\n"
    return _sign(receipt)


def test_full_receipt_passes_schema_and_signature() -> None:
    """The control for the tests below: with no line feed added, the receipt they
    start from gets past the schema and the signature."""
    result = verify_receipt(_sign(_full_receipt()), mode="tolerant")
    assert result.ok, result


@pytest.mark.parametrize("path", _PATTERNED, ids=lambda p: ".".join(map(str, p)))
def test_patterned_value_with_trailing_newline_is_a_schema_failure(
    path: tuple[str | int, ...],
) -> None:
    result = verify_receipt(_with_newline(path), mode="tolerant")
    assert not result.ok and result.stage == "schema", result


def _common_defs() -> dict[str, Any]:
    common = json.loads((SCHEMA_DIR / "common.schema.json").read_text())
    defs: dict[str, Any] = common["$defs"]
    return defs


def _refs(node: Any) -> list[str]:
    if isinstance(node, dict):
        own = [node["$ref"]] if isinstance(node.get("$ref"), str) else []
        return own + [ref for value in node.values() for ref in _refs(value)]
    if isinstance(node, list):
        return [ref for value in node for ref in _refs(value)]
    return []


def test_patterned_list_covers_every_patterned_schema_member() -> None:
    """Each ``$ref`` to a patterned definition in the receipt schemas is exercised
    above. A patterned member added to the schema without a case here fails."""
    patterned = {name for name, definition in _common_defs().items() if "pattern" in definition}
    expected = 0
    for name in _RECEIPT_SCHEMAS:
        schema = json.loads((SCHEMA_DIR / f"{name}.schema.json").read_text())
        expected += sum(1 for ref in _refs(schema) if ref.rsplit("/", 1)[-1] in patterned)
    # Not in _PATTERNED but covered by their own tests below: `signature`, and the
    # two members under `machine_payload` of the authority categories. In
    # _PATTERNED but not a direct reference: `action.amount.currency`, which is
    # reached through the `amount` definition.
    # `signature` of the second co-signature is in _PATTERNED twice over: the
    # schema references it once, for every entry of the array.
    assert expected == (len(_PATTERNED) - 2) + 3, expected


def test_extension_key_with_trailing_newline_is_a_schema_failure() -> None:
    """Extension keys are matched by ``patternProperties``: the same rule applies."""
    receipt = _full_receipt()
    receipt["extensions"] = {"com.example.note\n": "x"}
    result = verify_receipt(_sign(receipt), mode="tolerant")
    assert not result.ok and result.stage == "schema", result


@pytest.mark.parametrize("suffix", ["", "\n"])
def test_authority_grant_payload_did_follows_the_same_rule(suffix: str) -> None:
    receipt = _receipt(
        action={
            "category": "authority_granted",
            "human_summary": "Authorized my agent to send messages.",
            "outcome": "completed",
            "machine_payload": {
                "granted_to_did": _ISSUER + suffix,
                "granted_scope": ["message_sent"],
                "grant_expires_at": "2027-01-01T00:00:00Z",
            },
        },
    )
    result = verify_receipt(receipt)
    assert result.ok is (suffix == ""), result
    if not result.ok:
        assert result.stage == "schema"


@pytest.mark.parametrize("suffix", ["", "\n"])
def test_authority_revocation_payload_id_follows_the_same_rule(suffix: str) -> None:
    receipt = _receipt(
        action={
            "category": "authority_revoked",
            "human_summary": "Withdrew my agent's authority to send messages.",
            "outcome": "completed",
            "machine_payload": {
                "revokes_receipt_id": "44444444-4444-4444-8444-444444444444" + suffix
            },
        },
    )
    result = verify_receipt(receipt)
    assert result.ok is (suffix == ""), result
    if not result.ok:
        assert result.stage == "schema"


def test_trailing_newline_in_signature_is_a_schema_failure() -> None:
    receipt = _receipt()
    receipt["signature"] += "\n"
    result = verify_receipt(receipt)
    assert not result.ok and result.stage == "schema"


def test_free_text_may_end_in_a_newline() -> None:
    """Only patterned values are constrained: a summary is free text."""
    receipt = _receipt(
        action={"category": "message_sent", "human_summary": "hi\n", "outcome": "completed"},
    )
    assert verify_receipt(receipt).ok


# ── the shape the rewrite depends on ───────────────────────────────


def _schema_patterns() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []

    def walk(node: Any, where: str) -> None:
        if isinstance(node, dict):
            if isinstance(node.get("pattern"), str):
                found.append((where, node["pattern"]))
            for key in node.get("patternProperties", {}):
                found.append((f"{where}/patternProperties", key))
            for key, value in node.items():
                walk(value, f"{where}/{key}")
        elif isinstance(node, list):
            for i, value in enumerate(node):
                walk(value, f"{where}/{i}")

    for path in sorted(SCHEMA_DIR.glob("*.schema.json")):
        walk(json.loads(path.read_text()), path.name)
    return found


def test_every_schema_pattern_is_anchored_at_both_ends() -> None:
    """The whole-value rule rests on each pattern being ``^…$`` with no other ``$``.
    A pattern added in another shape would not get the end-of-value anchor, so it
    fails here rather than passing unnoticed."""
    patterns = _schema_patterns()
    assert len(patterns) >= 10
    for where, pattern in patterns:
        assert pattern.startswith("^") and pattern.endswith("$"), (where, pattern)
        assert not pattern.endswith("\\$"), (where, pattern)
        # A `$` inside a character class or after a backslash is a literal.
        bare = re.sub(r"\\.|\[(?:\\.|[^\]\\])*\]", "", pattern)
        assert bare.endswith("$") and "$" not in bare[:-1], (where, pattern)


def test_every_named_pattern_rejects_a_trailing_newline() -> None:
    """For each pattern: whatever it accepts, it does not accept with white space
    appended. Checked on a sample value that the pattern itself matches."""
    samples = {
        "didKey": _ISSUER,
        "uuidv4": "11111111-1111-4111-8111-111111111111",
        "rfc3339UtcTimestamp": "2026-06-07T00:00:00Z",
        "rfc3339Timestamp": "2026-06-07T00:00:00+02:00",
        "base64Ed25519Signature": "A" * 86 + "==",
        "sha256Hash": "sha256:" + "0" * 64,
        "iso4217Currency": "USD",
        "iso3166Code": "US-CA",
        "bcp47LanguageTag": "en-US",
        "ianaMediaType": "application/json",
    }
    defs = _common_defs()
    for name, sample in samples.items():
        compiled = re.compile(_whole_value_pattern(defs[name]["pattern"]))
        assert compiled.search(sample), (name, sample)
        for suffix in ("\n", "\r\n", " ", "\n\n", "\t"):
            assert not compiled.search(sample + suffix), (name, suffix)
    unsampled = {n for n, d in defs.items() if "pattern" in d} - set(samples)
    assert not unsampled, f"add a sample for {sorted(unsampled)}"


def test_whole_value_pattern_only_rewrites_a_final_anchor() -> None:
    assert _whole_value_pattern("^a$") == "^a\\Z"
    assert _whole_value_pattern("^a\\$") == "^a\\$"  # an escaped, literal dollar
    assert _whole_value_pattern("a") == "a"


def test_anchoring_leaves_data_keywords_alone() -> None:
    """A ``pattern`` member inside ``const``/``enum``/``default``/``examples`` is
    data, and a property that happens to be called ``pattern`` is a schema."""
    schema = {
        "pattern": "^a$",
        "patternProperties": {"^k$": {"pattern": "^v$"}},
        "properties": {"pattern": {"type": "string", "pattern": "^p$"}},
        "examples": [{"pattern": "^a$"}],
        "const": {"pattern": "^a$"},
        "enum": [{"pattern": "^a$"}],
        "default": {"pattern": "^a$"},
    }
    assert _anchor_patterns(schema) == {
        "pattern": "^a\\Z",
        "patternProperties": {"^k\\Z": {"pattern": "^v\\Z"}},
        "properties": {"pattern": {"type": "string", "pattern": "^p\\Z"}},
        "examples": [{"pattern": "^a$"}],
        "const": {"pattern": "^a$"},
        "enum": [{"pattern": "^a$"}],
        "default": {"pattern": "^a$"},
    }
    assert schema["pattern"] == "^a$", "the input is not modified"


# ── issued_at names an instant ─────────────────────────────────────


@pytest.mark.parametrize(
    "issued_at",
    [
        "2026-13-45T99:99:99Z",  # vector 34
        "2026-00-10T10:00:00Z",
        "2026-02-30T10:00:00Z",
        "2025-02-29T10:00:00Z",  # not a leap year
        "2026-06-07T24:00:00Z",
        "2026-06-07T10:60:00Z",
        "2026-06-07T23:59:60Z",  # a leap second cannot be compared as an instant
        "0000-01-01T00:00:00Z",
    ],
)
def test_issued_at_that_names_no_instant_is_a_schema_failure(issued_at: str) -> None:
    """Each value matches the pattern and is validly signed."""
    result = verify_receipt(_receipt(issued_at=issued_at))
    assert not result.ok and result.stage == "schema", result
    assert "instant" in result.detail


@pytest.mark.parametrize(
    "issued_at",
    [
        "2024-02-29T23:59:59Z",
        "2026-12-31T00:00:00Z",
        "9999-12-31T23:59:59Z",
        "1970-01-01T00:00:00Z",
    ],
)
def test_real_instants_are_accepted(issued_at: str) -> None:
    assert verify_receipt(_receipt(issued_at=issued_at)).ok


@pytest.mark.parametrize("value", [None, [], "receipt", 7, True])
def test_non_object_input_is_a_schema_failure(value: Any) -> None:
    result = verify_receipt(value)
    assert not result.ok and result.stage == "schema"


# ── the vectors ────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "name",
    [
        "32-issuer-did-trailing-newline",
        "33-receipt-id-trailing-newline",
        "34-issued-at-names-no-instant",
    ],
)
def test_vectors_fail_the_schema_and_carry_a_valid_signature(name: str) -> None:
    """Rejected for what they say, not for a broken signature: the signature stage
    alone accepts 33 and 34, and refuses 32 only for the DID's spelling."""
    vector = json.loads((_VECTORS / f"{name}.json").read_text())
    assert vector["expected_outcome"] == "schema_fail"
    result = verify_receipt(vector["receipt"])
    assert not result.ok and result.stage == "schema", result
    if not name.startswith("32"):
        assert verify_signature(vector["receipt"]).ok
