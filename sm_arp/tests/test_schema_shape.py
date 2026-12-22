"""The library rejects every receipt the JSON Schemas reject.

Until 0.8.0 the structure stage checked the required members, the category, the
outcome and the identifiers, and left the shape of everything else to the
schemas, which only the conformance harness applies. A validly signed receipt
with a fractional ``amount.cents``, an unknown member inside ``action`` or a
malformed ``jurisdiction`` was accepted by ``sm_arp.verify_receipt`` and
rejected by ``conformance.arp.verify_receipt``.

Three kinds of test:

* one case per rule, each a signed receipt that differs from a valid one in one
  place;
* the same mutated receipts given to the library and to the schemas, which must
  agree on every one of them (the seeds are fixed, so a failure reproduces);
* ``issue_receipt`` refuses to sign what the verifier would reject.

Vectors ``35`` to ``41`` carry one receipt of each kind for other implementations.
"""

from __future__ import annotations

import copy
import json
import random
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from sm_arp import Identity, build_action, issue_receipt, verify_receipt
from sm_arp.tests.unchecked import sign_unchecked
from sm_arp.vrp import is_corroborated

VECTORS = Path(__file__).resolve().parents[2] / "vectors" / "arp" / "0.1"
ISSUER = Identity.from_seed(b"\x07" * 32)
DID = ISSUER.did
HASH = "sha256:" + "ab" * 32
SIGNATURE = "A" * 86 + "=="
GRANT = {
    "granted_scope": ["purchase"],
    "granted_to_did": DID,
    "grant_expires_at": "2099-01-01T00:00:00Z",
}


def _full(category: str = "purchase", payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """An unsigned receipt that carries every member the schemas define."""
    action: dict[str, Any] = {
        "category": category,
        "human_summary": "Bought two scoops.",
        "outcome": "completed",
        "counterparty_did": DID,
        "counterparty_label": "The ice cream shop",
        "amount": {"currency": "USD", "cents": -950},
        "reversal_of_receipt_id": "22222222-2222-4222-8222-222222222222",
    }
    if payload is not None:
        action["machine_payload"] = payload
    return {
        "version": "arp/0.1",
        "receipt_id": "11111111-1111-4111-8111-111111111111",
        "issuer_did": DID,
        "principal_did": DID,
        "issued_at": "2026-06-07T00:00:00Z",
        "action": action,
        "authority_chain": ["a", "b"],
        "evidence": {
            "screenshots": [{"hash": HASH, "mime": "image/png", "ref": "s3://bucket/1"}],
            "external_refs": ["ORDER-1"],
            "prompt_lineage_hash": HASH,
            "decision_trace_hash": HASH,
            "tool_invocations": [
                {
                    "tool_did": DID,
                    "mcp_server_uri": "https://tools.example",
                    "request_hash": HASH,
                    "response_hash": HASH,
                    "timestamp": "2026-06-07T00:00:00.5+02:00",
                }
            ],
            "witness_signatures": [
                {"witness_did": DID, "signature": SIGNATURE},
                {"signer_did": DID, "signature": SIGNATURE},
            ],
        },
        "previous_receipt_hash": HASH,
        "jurisdiction": {
            "principal_residence": "US-CA",
            "action_locus": "DE",
            "data_residency": ["US", "DE"],
            "applicable_regimes": ["GDPR", "CCPA"],
            "consent_evidence_hash": HASH,
        },
        "accessibility": {
            "summary_language": "en-US",
            "alt_summaries": [{"lang": "de", "summary": "Zwei Kugeln gekauft."}],
            "screen_reader_hints": {
                "aria_label": "Purchase",
                "pronunciation": {"scoops": "skoops"},
                "priority": "routine",
            },
            "complexity_level": "simple",
            "requires_review": False,
        },
        "extensions": {"example.com.note": {"any": ["thing", 1]}},
    }


BASES: list[dict[str, Any]] = [
    _full(),
    _full("other", {"action_type_label": "custom"}),
    _full("authority_granted", dict(GRANT)),
    _full("authority_revoked", {"revokes_receipt_id": "33333333-3333-4333-8333-333333333333"}),
    _full("message_sent", {"free": "form"}),
]


def _signed(receipt: dict[str, Any]) -> dict[str, Any]:
    return sign_unchecked(copy.deepcopy(receipt), ISSUER)


def _schema_verdict(receipt: dict[str, Any]) -> bool:
    from conformance.arp import validate_schema

    return validate_schema(receipt).ok


# ── ONE CASE PER RULE ─────────────────────────────────────────────────

Change = Callable[[dict[str, Any]], Any]
Path_ = str | tuple[str, ...]


def _steps(path: Path_) -> list[str | int]:
    """``f"{SHOT}.hash"`` as the steps to that member. A path whose
    member names contain dots (extension keys) is given as a tuple instead."""
    if isinstance(path, tuple):
        return list(path)
    return [int(step) if step.isdigit() else step for step in path.split(".")]


def _set(path: Path_, to: Any) -> Change:
    def change(receipt: dict[str, Any]) -> None:
        *parents, last = _steps(path)
        node: Any = receipt
        for step in parents:
            node = node[step]
        node[last] = to

    return change


def _drop(path: Path_) -> Change:
    def change(receipt: dict[str, Any]) -> None:
        *parents, last = _steps(path)
        node: Any = receipt
        for step in parents:
            node = node[step]
        del node[last]

    return change


PAYLOAD = "action.machine_payload"
SHOT = "evidence.screenshots.0"
TOOL = "evidence.tool_invocations.0"
WITNESSES = "evidence.witness_signatures"
HINTS = "accessibility.screen_reader_hints"
REGIMES = "jurisdiction.applicable_regimes"

# (what is wrong, the base receipt it is wrong in, the change that makes it wrong)
MALFORMED: list[tuple[str, int, Change]] = [
    # action
    ("unknown member in action", 0, _set("action.order_id", "X")),
    ("cents beyond 2^53 - 1", 0, _set("action.amount.cents", 2**53 + 1)),
    ("cents far beyond 2^53 - 1", 0, _set("action.amount.cents", -(2**70))),
    ("whole float cents beyond 2^53 - 1", 0, _set("action.amount.cents", 1e23)),
    ("empty human_summary", 0, _set("action.human_summary", "")),
    ("counterparty_label is not text", 0, _set("action.counterparty_label", 7)),
    ("counterparty_label is empty", 0, _set("action.counterparty_label", "")),
    ("counterparty_label too long", 0, _set("action.counterparty_label", "x" * 201)),
    ("amount is text", 0, _set("action.amount", "five dollars")),
    ("amount is a number", 0, _set("action.amount", 500)),
    ("amount without cents", 0, _drop("action.amount.cents")),
    ("amount without currency", 0, _drop("action.amount.currency")),
    ("amount with a third member", 0, _set("action.amount.tax", 1)),
    ("cents with a fraction", 0, _set("action.amount.cents", -950.5)),
    ("cents as text", 0, _set("action.amount.cents", "950")),
    ("cents as a boolean", 0, _set("action.amount.cents", True)),
    ("cents null", 0, _set("action.amount.cents", None)),
    ("currency in lower case", 0, _set("action.amount.currency", "usd")),
    ("currency of four letters", 0, _set("action.amount.currency", "USDX")),
    ("currency then a line feed", 0, _set("action.amount.currency", "USD\n")),
    ("currency as a number", 0, _set("action.amount.currency", 840)),
    ("machine_payload is a list", 4, _set(PAYLOAD, ["x"])),
    ("machine_payload is null", 4, _set(PAYLOAD, None)),
    # what machine_payload must carry for a category
    ("other without a payload", 1, _drop(PAYLOAD)),
    ("other without a label", 1, _set(PAYLOAD, {})),
    ("other with an empty label", 1, _set(f"{PAYLOAD}.action_type_label", "")),
    ("other with a label that is not text", 1, _set(f"{PAYLOAD}.action_type_label", 3)),
    ("grant without a payload", 2, _drop(PAYLOAD)),
    ("grant without a scope", 2, _drop(f"{PAYLOAD}.granted_scope")),
    ("grant with an empty scope", 2, _set(f"{PAYLOAD}.granted_scope", [])),
    ("grant with a scope that is text", 2, _set(f"{PAYLOAD}.granted_scope", "*")),
    ("grant with an empty scope entry", 2, _set(f"{PAYLOAD}.granted_scope", [""])),
    ("grant with a scope entry that is not text", 2, _set(f"{PAYLOAD}.granted_scope", [1])),
    ("grant without a grantee", 2, _drop(f"{PAYLOAD}.granted_to_did")),
    ("grant to something that is not a DID", 2, _set(f"{PAYLOAD}.granted_to_did", "alice")),
    ("grant without an expiry", 2, _drop(f"{PAYLOAD}.grant_expires_at")),
    ("grant with an expiry that is not text", 2, _set(f"{PAYLOAD}.grant_expires_at", 0)),
    ("revocation without a payload", 3, _drop(PAYLOAD)),
    ("revocation that names nothing", 3, _drop(f"{PAYLOAD}.revokes_receipt_id")),
    ("revocation of something that is not an id", 3, _set(f"{PAYLOAD}.revokes_receipt_id", "it")),
    # authority_chain
    ("authority_chain is text", 0, _set("authority_chain", "a")),
    ("authority_chain with an empty entry", 0, _set("authority_chain", ["a", ""])),
    ("authority_chain with an entry that is not text", 0, _set("authority_chain", [1])),
    # evidence
    ("evidence is a list", 0, _set("evidence", [])),
    ("unknown member in evidence", 0, _set("evidence.notes", "x")),
    ("screenshots is an object", 0, _set("evidence.screenshots", {})),
    ("screenshot without a hash", 0, _drop(f"{SHOT}.hash")),
    ("screenshot without a media type", 0, _drop(f"{SHOT}.mime")),
    ("screenshot hash that is not sha256", 0, _set(f"{SHOT}.hash", "md5:" + "9e" * 16)),
    ("screenshot media type without a slash", 0, _set(f"{SHOT}.mime", "png")),
    ("screenshot with an empty ref", 0, _set(f"{SHOT}.ref", "")),
    ("screenshot with an unknown member", 0, _set(f"{SHOT}.width", 1)),
    ("external_refs with an empty entry", 0, _set("evidence.external_refs", [""])),
    ("external_refs is text", 0, _set("evidence.external_refs", "ORDER-1")),
    ("prompt_lineage_hash in upper case", 0, _set("evidence.prompt_lineage_hash", HASH.upper())),
    ("decision_trace_hash too short", 0, _set("evidence.decision_trace_hash", HASH[:-1])),
    ("tool invocation without its tool", 0, _drop(f"{TOOL}.tool_did")),
    ("tool invocation without a request hash", 0, _drop(f"{TOOL}.request_hash")),
    ("tool invocation without a response hash", 0, _drop(f"{TOOL}.response_hash")),
    ("tool invocation without a timestamp", 0, _drop(f"{TOOL}.timestamp")),
    ("tool timestamp with a space", 0, _set(f"{TOOL}.timestamp", "2026-06-07 00:00:00Z")),
    ("tool that is not a DID", 0, _set(f"{TOOL}.tool_did", "calculator")),
    ("tool request hash that is not sha256", 0, _set(f"{TOOL}.request_hash", "abc")),
    ("tool response hash in upper case", 0, _set(f"{TOOL}.response_hash", HASH.upper())),
    ("tool invocation with an empty server", 0, _set(f"{TOOL}.mcp_server_uri", "")),
    ("tool invocation with an unknown member", 0, _set(f"{TOOL}.cost", 1)),
    ("tool invocation that is text", 0, _set("evidence.tool_invocations", ["x"])),
    ("co-signatures is an object", 0, _set(WITNESSES, {})),
    ("co-signature that names nobody", 0, _set(f"{WITNESSES}.0", {"signature": SIGNATURE})),
    ("co-signature without a signature", 0, _drop(f"{WITNESSES}.0.signature")),
    ("co-signature of the wrong length", 0, _set(f"{WITNESSES}.0.signature", "AA==")),
    ("co-signer that is not a DID", 0, _set(f"{WITNESSES}.0.witness_did", "bob")),
    ("co-signer alias that is not a DID", 0, _set(f"{WITNESSES}.1.signer_did", "bob")),
    ("co-signature with an unknown member", 0, _set(f"{WITNESSES}.0.role", "shop")),
    # jurisdiction
    ("jurisdiction is text", 0, _set("jurisdiction", "US")),
    ("unknown member in jurisdiction", 0, _set("jurisdiction.court", "x")),
    ("residence in lower case", 0, _set("jurisdiction.principal_residence", "us-ca")),
    ("locus of three letters", 0, _set("jurisdiction.action_locus", "USA")),
    ("data_residency repeats a code", 0, _set("jurisdiction.data_residency", ["US", "US"])),
    ("data_residency with a bad code", 0, _set("jurisdiction.data_residency", ["US", "germany"])),
    ("data_residency is text", 0, _set("jurisdiction.data_residency", "US")),
    ("applicable_regimes repeats a regime", 0, _set(f"{REGIMES}", ["GDPR", "GDPR"])),
    ("applicable_regimes with an empty entry", 0, _set(f"{REGIMES}", [""])),
    ("applicable_regimes with a long entry", 0, _set(f"{REGIMES}", ["x" * 33])),
    ("consent hash that is not sha256", 0, _set("jurisdiction.consent_evidence_hash", "a.pdf")),
    # accessibility
    ("accessibility is a list", 0, _set("accessibility", [])),
    ("unknown member in accessibility", 0, _set("accessibility.font", "x")),
    ("language of one letter", 0, _set("accessibility.summary_language", "e")),
    ("language then a line feed", 0, _set("accessibility.summary_language", "en\n")),
    ("alt summary without a language", 0, _drop("accessibility.alt_summaries.0.lang")),
    ("alt summary without a summary", 0, _drop("accessibility.alt_summaries.0.summary")),
    ("alt summary that is empty", 0, _set("accessibility.alt_summaries.0.summary", "")),
    ("alt summary too long", 0, _set("accessibility.alt_summaries.0.summary", "x" * 281)),
    ("alt summary with an unknown member", 0, _set("accessibility.alt_summaries.0.voice", "x")),
    ("screen reader hints is text", 0, _set(HINTS, "x")),
    ("unknown screen reader hint", 0, _set(f"{HINTS}.speed", 2)),
    ("aria_label that is empty", 0, _set(f"{HINTS}.aria_label", "")),
    ("aria_label too long", 0, _set(f"{HINTS}.aria_label", "x" * 281)),
    ("pronunciation is text", 0, _set(f"{HINTS}.pronunciation", "x")),
    ("pronunciation of a word is empty", 0, _set(f"{HINTS}.pronunciation", {"a": ""})),
    ("pronunciation of a word is not text", 0, _set(f"{HINTS}.pronunciation", {"a": 1})),
    ("pronunciation of a word is too long", 0, _set(f"{HINTS}.pronunciation", {"a": "x" * 201})),
    ("priority that is not one of the three", 0, _set(f"{HINTS}.priority", "high")),
    ("complexity that is not one of the three", 0, _set("accessibility.complexity_level", "hard")),
    ("complexity that is not text", 0, _set("accessibility.complexity_level", 1)),
    ("requires_review as text", 0, _set("accessibility.requires_review", "yes")),
    ("requires_review as a number", 0, _set("accessibility.requires_review", 1)),
    # extensions
    ("extensions is a list", 0, _set("extensions", [])),
    ("extensions is text", 0, _set("extensions", "x")),
    ("extension key without a namespace", 0, _set(("extensions", "workflow_id"), 1)),
    ("extension key with one label", 0, _set(("extensions", "example.note"), 1)),
    ("extension key in upper case", 0, _set(("extensions", "Example.com.note"), 1)),
    ("extension key then a line feed", 0, _set(("extensions", "example.com.note\n"), 1)),
]  # fmt: skip


@pytest.mark.parametrize(("what", "base", "change"), MALFORMED, ids=[m[0] for m in MALFORMED])
def test_a_malformed_member_is_rejected_at_structure(what: str, base: int, change: Change) -> None:
    receipt = copy.deepcopy(BASES[base])
    change(receipt)
    receipt = _signed(receipt)
    for mode in ("strict", "tolerant"):
        result = verify_receipt(receipt, mode=mode)
        assert (result.ok, result.stage) == (False, "structure"), (what, mode, result)
    assert not _schema_verdict(receipt), what


@pytest.mark.parametrize("base", range(len(BASES)))
def test_a_receipt_with_every_member_verifies(base: int) -> None:
    receipt = _signed(BASES[base])
    assert verify_receipt(receipt, mode="strict").ok
    assert verify_receipt(receipt, mode="tolerant").ok
    assert _schema_verdict(receipt)


# (what is allowed, the change)
WELL_FORMED: list[tuple[str, Change]] = [
    ("cents written with a decimal point", _set("action.amount.cents", -950.0)),
    ("cents of zero", _set("action.amount.cents", 0)),
    ("the largest number of cents", _set("action.amount.cents", 2**53 - 1)),
    ("the smallest number of cents", _set("action.amount.cents", -(2**53 - 1))),
    ("a payload on a category that needs none", _set(PAYLOAD, {"a": [1, {"b": None}]})),
    ("an empty payload", _set(PAYLOAD, {})),
    ("human_summary of 280 code points", _set("action.human_summary", "é" * 280)),
    ("counterparty_label of 200 code points", _set("action.counterparty_label", "x" * 200)),
    ("an empty authority_chain", _set("authority_chain", [])),
    ("empty evidence", _set("evidence", {})),
    ("no co-signatures", _set(WITNESSES, [])),
    ("a co-signature under both names", _set(f"{WITNESSES}.0.signer_did", DID)),
    ("empty jurisdiction", _set("jurisdiction", {})),
    ("a two-letter region", _set("jurisdiction.principal_residence", "DE")),
    ("empty accessibility", _set("accessibility", {})),
    ("a three-part language tag", _set("accessibility.summary_language", "zh-Hant-TW")),
    ("empty extensions", _set("extensions", {})),
    ("an extension of any value", _set(("extensions", "example.com.deep"), [None, 1.5, {"x": []}])),
    ("a timestamp with a fraction", _set(f"{TOOL}.timestamp", "2026-06-07T00:00:00.123456Z")),
]  # fmt: skip


@pytest.mark.parametrize(("what", "change"), WELL_FORMED, ids=[w[0] for w in WELL_FORMED])
def test_what_the_schemas_allow_is_accepted(what: str, change: Change) -> None:
    receipt = copy.deepcopy(BASES[0])
    change(receipt)
    receipt = _signed(receipt)
    assert verify_receipt(receipt).ok, what
    assert _schema_verdict(receipt), what


def test_a_payload_may_carry_more_than_its_category_requires() -> None:
    for base, extra in ((1, "note"), (2, "delegation_depth"), (3, "reason")):
        receipt = copy.deepcopy(BASES[base])
        receipt["action"]["machine_payload"][extra] = {"anything": [1, 2]}
        receipt = _signed(receipt)
        assert verify_receipt(receipt).ok and _schema_verdict(receipt)


def test_tolerance_is_an_unknown_top_level_member_and_an_unknown_category() -> None:
    """Spec §3 and §7. Nothing inside a known object is forgiven."""
    unknown_member = copy.deepcopy(BASES[0])
    unknown_member["workflow_id"] = "WF-1"
    unknown_member = _signed(unknown_member)
    assert verify_receipt(unknown_member, mode="strict").stage == "structure"
    assert verify_receipt(unknown_member, mode="tolerant").ok

    unknown_category = copy.deepcopy(BASES[0])
    unknown_category["action"]["category"] = "parcel_collected"
    unknown_category = _signed(unknown_category)
    assert verify_receipt(unknown_category, mode="strict").stage == "structure"
    assert verify_receipt(unknown_category, mode="tolerant").ok

    inside = copy.deepcopy(BASES[0])
    inside["action"]["order_id"] = "X"
    inside["workflow_id"] = "WF-1"
    assert verify_receipt(_signed(inside), mode="tolerant").stage == "structure"


def test_a_co_signature_under_the_alias_verifies_and_corroborates() -> None:
    """Spec §5.1: writers emit ``witness_did``, readers also accept ``signer_did``.
    Vector 35 is such a receipt, and the schemas accept it."""
    vector = json.loads((VECTORS / "35-witness-under-signer-did.json").read_text())
    receipt = vector["receipt"]
    entries = receipt["evidence"]["witness_signatures"]
    assert "signer_did" in entries[0] and "witness_did" not in entries[0]
    assert verify_receipt(receipt).ok
    assert _schema_verdict(receipt)
    assert is_corroborated(receipt)


@pytest.mark.parametrize(
    "name",
    [
        "36-unknown-action-member",
        "37-amount-cents-not-a-whole-number",
        "38-other-without-action-type-label",
        "39-region-code-in-lower-case",
        "40-extension-key-without-namespace",
        "41-evidence-hash-not-a-sha256",
    ],
)
def test_the_vectors_for_these_rules_are_validly_signed_and_rejected(name: str) -> None:
    from sm_arp import verify_signature

    vector = json.loads((VECTORS / f"{name}.json").read_text())
    receipt = vector["receipt"]
    assert vector["expected_outcome"] == "schema_fail"
    assert verify_signature(receipt).ok, "the shape must be the only thing wrong"
    for mode in ("strict", "tolerant"):
        result = verify_receipt(receipt, mode=mode)
        assert (result.ok, result.stage) == (False, "structure"), result
    assert not _schema_verdict(receipt)


# ── THE LIBRARY AGAINST THE SCHEMAS ───────────────────────────────────

_VALUES: list[Any] = [
    None, 0, 1, -1, 1.5, 5.0, 1e300, True, False, [], {}, "", "x", "x" * 33, "x" * 201, "x" * 281,
    "a\n", "é", ["x"], ["x", "x"], [""], {"a": 1}, {"": 1}, 2**70,
    DID, DID + "\n", "did:key:z6Mk", HASH, HASH + "\n", HASH.upper(), SIGNATURE, SIGNATURE[:-1],
    "US", "us", "US-CA", "US-", "USD", "usd", "USDX", "en", "en-US", "e", "image/png", "image",
    "/png", "2026-13-01T00:00:00Z", "2026-06-07T00:00:00+00:00", "2026-06-07T00:00:00.5Z",
    "2026-06-07 00:00:00Z",
    "arp/0.2", "arp/0.1", "arp/0.3", "purchase", "authority_granted", "authority_revoked", "other",
    "message_sent", "parcel_collected", "completed", "failed", "denied", "routine", "urgent",
    "simple", "hard", "11111111-1111-4111-8111-111111111111",
    "11111111-1111-1111-8111-111111111111",
    {"currency": "USD", "cents": 1}, {"currency": "USD", "cents": 1.0}, {"currency": "USD"},
    {"action_type_label": "x"}, {"action_type_label": ""},
    {"granted_scope": ["*"], "granted_to_did": DID, "grant_expires_at": "never"},
    {"revokes_receipt_id": "x"},
    [{"witness_did": DID, "signature": SIGNATURE}], [{"signer_did": DID, "signature": SIGNATURE}],
    [{"signature": SIGNATURE}],
    [{"witness_did": DID, "signer_did": DID, "signature": SIGNATURE, "x": 1}],
]  # fmt: skip
_NAMES = [
    "extra", "x-y", "a.b", "example.com.x", "Example.com.x", "example.com.x\n", "evidence",
    "jurisdiction", "accessibility", "extensions", "previous_receipt_hash", "authority_chain",
    "granted_by_receipt_id", "amount", "machine_payload", "counterparty_did", "counterparty_label",
    "reversal_of_receipt_id", "signer_did", "witness_did", "ref", "mcp_server_uri", "currency",
    "cents", "lang", "summary", "priority", "pronunciation", "aria_label", "requires_review",
    "complexity_level", "action_type_label", "granted_scope", "granted_to_did", "grant_expires_at",
    "revokes_receipt_id", "composition", "human_summary", "category", "outcome",
]  # fmt: skip


def _paths(node: Any, here: tuple[Any, ...] = ()) -> Iterator[tuple[Any, ...]]:
    yield here
    if isinstance(node, dict):
        for name, value in node.items():
            yield from _paths(value, (*here, name))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _paths(value, (*here, index))


def _mutated(receipt: dict[str, Any], rnd: random.Random) -> dict[str, Any]:
    """``receipt`` with one to three random changes anywhere but its signature."""
    receipt = copy.deepcopy(receipt)
    for _ in range(rnd.choice((1, 1, 1, 2, 2, 3))):
        path = rnd.choice([p for p in _paths(receipt) if p])
        parent: Any = receipt
        for step in path[:-1]:
            parent = parent[step]
        last, roll = path[-1], rnd.random()
        current = parent[last]
        if roll < 0.2:
            del parent[last]
        elif roll < 0.4:
            target = current if isinstance(current, dict) and rnd.random() < 0.6 else parent
            if isinstance(target, dict):
                target[rnd.choice(_NAMES)] = copy.deepcopy(rnd.choice(_VALUES))
            else:
                target.append(copy.deepcopy(rnd.choice(_VALUES)))
        elif roll < 0.55 and isinstance(current, str):
            parent[last] = rnd.choice(
                [current + "\n", " " + current, current.upper(), current.lower(), current[:-1],
                 current + "A", current * 2, current[::-1]]
            )  # fmt: skip
        elif roll < 0.62 and isinstance(current, list) and current:
            current.append(copy.deepcopy(current[0]))
        else:
            parent[last] = copy.deepcopy(rnd.choice(_VALUES))
    return receipt


def _bases() -> list[dict[str, Any]]:
    """The receipts above, the same under ``arp/0.2`` where that needs no grant,
    and every positive vector."""
    bases = [copy.deepcopy(base) for base in BASES]
    for base in BASES[1:]:
        bases.append({**copy.deepcopy(base), "version": "arp/0.2"})
    for path in sorted(VECTORS.glob("[0-9]*.json")):
        vector = json.loads(path.read_text())
        if vector["expected_outcome"] == "verify_pass":
            bases.append({**vector["receipt"], "issuer_did": DID})
    return bases


@pytest.mark.parametrize("seed", [1, 2, 3, 4])
def test_the_library_and_the_schemas_agree_on_mutated_receipts(seed: int) -> None:
    """2,500 validly signed receipts per seed, each a valid one with a few random
    changes. In strict mode the structure stage accepts exactly the ones the
    schemas accept. In tolerant mode it accepts those and, beyond them, only a
    receipt whose first schema error is an unknown top-level member or an unknown
    category."""
    from conformance.arp import validate_schema
    from sm_arp.receipts import _check_structure

    rnd = random.Random(seed)
    bases = _bases()
    accepted = 0
    for _ in range(2500):
        receipt = sign_unchecked(_mutated(rnd.choice(bases), rnd), ISSUER)
        schema = validate_schema(receipt)
        strict = _check_structure(receipt, strict=True)
        assert (strict is None) is schema.ok, (schema.detail, strict, receipt)
        tolerant = _check_structure(receipt, strict=False)
        if schema.ok:
            accepted += 1
            assert tolerant is None, (tolerant, receipt)
        elif tolerant is None:
            unknown_member = schema.detail.startswith("Additional properties") and (
                schema.detail.endswith(" at []")
            )
            unknown_category = "is not one of ['purchase'" in schema.detail
            assert unknown_member or unknown_category, (schema.detail, receipt)
    assert accepted > 200, "the mutations must leave a fair share of receipts valid"


# ── ISSUING ───────────────────────────────────────────────────────────


def _refused_actions() -> list[tuple[str, dict[str, Any]]]:
    def action(category: str = "message_sent", summary: str = "x", **more: Any) -> dict[str, Any]:
        return build_action(category=category, human_summary=summary, **more)

    return [
        ("other without a label", action("other")),
        ("a grant without a payload", action("authority_granted")),
        ("a fractional amount", action("purchase", amount_cents=9.5)),
        ("a currency in lower case", action("purchase", amount_cents=1, currency="usd")),
        ("an empty summary", action(summary="")),
        ("an outcome that is not one", action(outcome="denied")),
        ("an unknown member", {**action(), "order_id": 1}),
    ]


@pytest.mark.parametrize(
    ("what", "action"), _refused_actions(), ids=[what for what, _ in _refused_actions()]
)
def test_issue_receipt_refuses_what_no_verifier_accepts(what: str, action: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="not a valid receipt"):
        issue_receipt(ISSUER, principal_did=DID, action=action)


def test_issue_receipt_refuses_malformed_optional_members() -> None:
    action = build_action(category="message_sent", human_summary="x")
    with pytest.raises(ValueError, match="extensions has a member name"):
        issue_receipt(ISSUER, principal_did=DID, action=action, extensions={"workflow_id": 1})
    with pytest.raises(ValueError, match="evidence has unknown member"):
        issue_receipt(ISSUER, principal_did=DID, action=action, evidence={"notes": "x"})
    with pytest.raises(ValueError, match="authority_chain"):
        issue_receipt(ISSUER, principal_did=DID, action=action, authority_chain=[""])


def test_issue_receipt_still_writes_a_category_this_version_does_not_know() -> None:
    """As before: such a receipt is for tolerant verifiers (spec §7)."""
    receipt = issue_receipt(
        ISSUER,
        principal_did=DID,
        action=build_action(category="parcel_collected", human_summary="Collected it."),
    )
    assert verify_receipt(receipt, mode="tolerant").ok
    assert verify_receipt(receipt, mode="strict").stage == "structure"
