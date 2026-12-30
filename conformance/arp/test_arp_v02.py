"""ARP v0.2 conformance test suite (``spec/arp/0.2/spec.md``).

Runs every vector in ``vectors/arp/0.2/*.json`` through ``verify_receipt`` and
asserts the documented ``expected_outcome``:

  - ``verify_pass`` — the receipt verifies.
  - ``authority_fail`` — schema and signature pass, and the receipt breaks one
    of the two authority rules ``arp/0.2`` adds (§3, §4).
  - ``schema_fail`` — the receipt carries a version this specification does not
    define.

A vector's ``grants`` and ``revocations`` members are what the verifier holds.
An absent member means it holds none.

The rest of the file tests the rules directly, and that an ``arp/0.2`` receipt
is otherwise an ``arp/0.1`` receipt: the 0.1 corpus, re-labelled, gets the same
verdicts.
"""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from conformance.arp import (
    AUTHORITY_CATEGORIES,
    HIGH_STAKES_CATEGORIES,
    SCHEMA_ROOT,
    SUPPORTED_VERSIONS,
    compute_chain_link,
    validate_schema,
    verify_authority,
    verify_receipt,
)
from conformance.arp import _v02_vector_gen as gen
from conformance.arp._vector_gen import sign_receipt
from conformance.arp.cosign import (
    MAX_CARRIED_GRANTS,
    carried_grants_problem,
    check_cosign_request,
)

ROOT = Path(__file__).resolve().parent.parent.parent
VECTORS_DIR = ROOT / "vectors" / "arp" / "0.2"
V01_VECTORS_DIR = ROOT / "vectors" / "arp" / "0.1"
ALL_VECTORS = sorted(VECTORS_DIR.glob("*.json"))
COSIGN_VECTORS = sorted((ROOT / "vectors" / "arp" / "0.2-cosign").glob("*.json"))
V01_VECTORS = sorted(V01_VECTORS_DIR.glob("*.json"))

EXPECTED_STAGE = {
    "verify_pass": "accepted",
    "schema_fail": "schema",
    "authority_fail": "authority",
}


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text())


def _v01(outcome: str) -> list[Path]:
    return [p for p in V01_VECTORS if _load(p)["expected_outcome"] == outcome]


V01_SCHEMA_FAILURES = _v01("schema_fail")
# A chained vector needs its prior re-signed too; the chain has its own test below.
V01_POSITIVES = [
    p for p in _v01("verify_pass") if "previous_receipt_hash" not in _load(p)["receipt"]
]


def _held(v: dict[str, Any]) -> dict[str, Any]:
    """What the verifier of vector ``v`` holds, as ``verify_receipt`` arguments."""
    held: dict[str, Any] = {}
    if "grants" in v:
        held["grants"] = {g["receipt_id"]: g for g in v["grants"]}
    if "revocations" in v:
        held["revocations"] = v["revocations"]
    return held


def _index(*grants: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {g["receipt_id"]: g for g in grants}


PURCHASE_ID = "d0d0d0d0-d0d0-4d0d-8d0d-d0d0d0d0d0d0"


def _stage(receipt: dict[str, Any], **held: Any) -> str:
    return verify_receipt(receipt, **held).stage


# ---------------------------------------------------------------------------
# The corpus
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("path", ALL_VECTORS, ids=lambda p: p.stem)
def test_vector_matches_expected_outcome(path: Path) -> None:
    v = _load(path)
    result = verify_receipt(v["receipt"], mode=v["verifier_mode"], **_held(v))
    assert result.stage == EXPECTED_STAGE[v["expected_outcome"]], result.detail
    assert result.ok is (v["expected_outcome"] == "verify_pass")


def test_corpus_is_complete() -> None:
    outcomes = [_load(p)["expected_outcome"] for p in ALL_VECTORS]
    assert len(ALL_VECTORS) == 36
    assert outcomes.count("verify_pass") == 13
    assert outcomes.count("authority_fail") == 21
    assert outcomes.count("schema_fail") == 2
    for path in ALL_VECTORS:
        v = _load(path)
        assert v["id"] == path.stem
        assert v["spec_ref"].startswith(("spec.md §", "spec 0.1 §"))


def test_generator_reproduces_the_committed_corpus(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "vectors" / "arp" / "0.2"
    monkeypatch.setattr(gen, "OUTPUT_DIR", out)
    assert gen.main() == 0
    capsys.readouterr()
    assert sorted(p.name for p in out.glob("*.json")) == [p.name for p in ALL_VECTORS]
    for path in ALL_VECTORS:
        assert (out / path.name).read_bytes() == path.read_bytes(), path.name
    requests = out.parent / gen.COSIGN_DIR_NAME
    assert sorted(p.name for p in requests.glob("*.json")) == [p.name for p in COSIGN_VECTORS]
    for path in COSIGN_VECTORS:
        assert (requests / path.name).read_bytes() == path.read_bytes(), path.name


def test_every_authority_failure_has_a_valid_signature() -> None:
    """An authority vector isolates the authority rule: nothing else is wrong
    with the receipt, so the same bytes verify once the rule does not apply."""
    for path in ALL_VECTORS:
        v = _load(path)
        if v["expected_outcome"] != "authority_fail":
            continue
        assert validate_schema(v["receipt"]).ok, path.stem
        relabelled = dict(v["receipt"], version="arp/0.1")
        assert verify_receipt(relabelled).stage == "signature", path.stem  # signed as 0.2


# ---------------------------------------------------------------------------
# §2: the version selects the rules
# ---------------------------------------------------------------------------


def test_supported_versions() -> None:
    assert SUPPORTED_VERSIONS == ("arp/0.1", "arp/0.2")


@pytest.mark.parametrize(
    "version",
    ["arp/0.3", "arp/0.20", "arp/0.2 ", "ARP/0.2", "arp/0.2\n", "0.2", "", None, 0.2, ["arp/0.2"]],
)
def test_unknown_version_is_a_schema_failure(version: object) -> None:
    body = gen.receipt(PURCHASE_ID, "message_sent", "hello")
    body["version"] = version
    result = verify_receipt(sign_receipt(gen.AGENT_SK, body))
    assert (result.ok, result.stage) == (False, "schema")
    assert "unsupported version" in result.detail


def test_missing_version_is_a_schema_failure() -> None:
    signed = sign_receipt(gen.AGENT_SK, gen.receipt(PURCHASE_ID, "message_sent", "hello"))
    del signed["version"]
    assert _stage(signed) == "schema"


def test_the_version_is_signed() -> None:
    """Re-labelling a signed 0.2 receipt as 0.1 to escape the rule breaks its signature."""
    bare = gen.purchase(PURCHASE_ID, granted_by=None)
    assert _stage(bare) == "authority"
    assert _stage(dict(bare, version="arp/0.1")) == "signature"


def test_the_same_purchase_under_0_1_needs_no_grant() -> None:
    assert _stage(gen.purchase(PURCHASE_ID, granted_by=None, version="arp/0.1")) == "accepted"


def test_verify_authority_accepts_any_0_1_receipt() -> None:
    forged = gen.grant(sk=gen.AGENT_SK, issuer_did=gen.AGENT_DID, version="arp/0.1")
    assert verify_authority(forged).ok
    assert verify_authority(gen.purchase(PURCHASE_ID, granted_by=None, version="arp/0.1")).ok


# ---------------------------------------------------------------------------
# The 0.2 envelope is the 0.1 envelope
# ---------------------------------------------------------------------------


def test_v02_schema_is_the_v01_schema_with_another_version() -> None:
    old = json.loads((SCHEMA_ROOT / "0.1" / "receipt.schema.json").read_text())
    new = json.loads((SCHEMA_ROOT / "0.2" / "receipt.schema.json").read_text())
    assert new["properties"]["version"]["const"] == "arp/0.2"
    assert old["properties"]["version"]["const"] == "arp/0.1"
    for key in ("$schema", "type", "required", "additionalProperties"):
        assert new[key] == old[key], key
    assert set(new["properties"]) == set(old["properties"])
    for name, definition in old["properties"].items():
        if name == "version":
            continue
        if "$ref" in definition:
            assert new["properties"][name] == {"$ref": "../0.1/" + definition["$ref"]}, name
        else:
            assert new["properties"][name] == definition, name
    assert sorted(p.name for p in (SCHEMA_ROOT / "0.2").iterdir()) == ["receipt.schema.json"]


def _needs_authority(receipt: dict[str, Any]) -> bool:
    action = receipt["action"]
    if action["category"] in AUTHORITY_CATEGORIES:
        return receipt["issuer_did"] != receipt["principal_did"]
    return action["category"] in HIGH_STAKES_CATEGORIES


def _resign_as_v02(v: dict[str, Any]) -> dict[str, Any]:
    seed = base64.b64decode(v["private_keys"]["issuer"])
    body = {k: val for k, val in v["receipt"].items() if k != "signature"}
    body["version"] = "arp/0.2"
    return sign_receipt(Ed25519PrivateKey.from_private_bytes(seed), body)


@pytest.mark.parametrize("path", V01_SCHEMA_FAILURES, ids=lambda p: p.stem)
def test_v01_schema_failures_fail_the_same_way_as_v02(path: Path) -> None:
    v = _load(path)
    if v["receipt"]["version"] != "arp/0.1":
        # The version is the fault, so there is nothing to carry over.
        assert "unsupported version" in validate_schema(v["receipt"]).detail
        return
    relabelled = copy.deepcopy(v["receipt"])
    relabelled["version"] = "arp/0.2"
    old, new = validate_schema(v["receipt"]), validate_schema(relabelled)
    assert not new.ok
    assert new.detail == old.detail


@pytest.mark.parametrize("path", V01_POSITIVES, ids=lambda p: p.stem)
def test_v01_positives_resigned_as_v02_differ_only_by_the_authority_rules(path: Path) -> None:
    v = _load(path)
    resigned = _resign_as_v02(v)
    expected = "authority" if _needs_authority(resigned) else "accepted"
    assert _stage(resigned, mode=v["verifier_mode"]) == expected


def test_the_v01_corpus_exercises_both_branches_of_the_comparison() -> None:
    assert len(V01_SCHEMA_FAILURES) >= 5 and len(V01_POSITIVES) >= 15
    assert {_needs_authority(_load(p)["receipt"]) for p in V01_POSITIVES} == {True, False}


# ---------------------------------------------------------------------------
# §3: a grant or a revocation is issued by its principal
# ---------------------------------------------------------------------------


def test_authority_categories() -> None:
    assert {"authority_granted", "authority_revoked"} == AUTHORITY_CATEGORIES


def test_grant_issued_by_another_key_is_refused_whoever_it_names() -> None:
    for sk, did in ((gen.AGENT_SK, gen.AGENT_DID), (gen.OTHER_SK, gen.OTHER_DID)):
        result = verify_receipt(gen.grant(sk=sk, issuer_did=did))
        assert (result.stage, result.detail) == (
            "authority",
            "an authority_granted receipt must be issued by its principal",
        )


def test_self_issued_grant_by_an_agent_that_is_its_own_principal_verifies() -> None:
    own = gen.grant(sk=gen.AGENT_SK, issuer_did=gen.AGENT_DID, principal_did=gen.AGENT_DID)
    assert _stage(own) == "accepted"


def test_grant_that_claims_the_principal_as_issuer_but_is_signed_by_the_agent() -> None:
    forged = gen.grant(sk=gen.AGENT_SK)  # issuer_did says principal, key is the agent's
    assert _stage(forged) == "signature"


# ---------------------------------------------------------------------------
# §4: a high-stakes action carries a valid grant
# ---------------------------------------------------------------------------


def test_high_stakes_categories_are_categories_the_schema_defines() -> None:
    assert {
        "purchase",
        "payment_sent",
        "payment_received",
        "commitment_entered",
    } == HIGH_STAKES_CATEGORIES
    action = json.loads((SCHEMA_ROOT / "0.1" / "action.schema.json").read_text())
    assert set(action["properties"]["category"]["enum"]) >= HIGH_STAKES_CATEGORIES
    assert set(action["properties"]["category"]["enum"]) >= AUTHORITY_CATEGORIES


def _act(category: str, *, granted_by: str | None, sk: Any = None, **kw: Any) -> dict[str, Any]:
    action: dict[str, Any] = {"counterparty_did": gen.COUNTERPARTY_DID}
    if granted_by is not None:
        action["granted_by_receipt_id"] = granted_by
    body = gen.receipt(PURCHASE_ID, category, f"did a {category}", **kw, **action)
    return sign_receipt(sk or gen.AGENT_SK, body)


@pytest.mark.parametrize("category", sorted(HIGH_STAKES_CATEGORIES))
def test_each_high_stakes_category_needs_a_held_valid_grant(category: str) -> None:
    grant = gen.grant(scope=(category,))
    other = gen.grant(scope=("message_sent",))
    assert _stage(_act(category, granted_by=None)) == "authority"
    assert _stage(_act(category, granted_by=None), grants=_index(grant)) == "authority"
    assert _stage(_act(category, granted_by=gen.GRANT_ID)) == "authority"
    assert _stage(_act(category, granted_by=gen.GRANT_ID), grants={}) == "authority"
    assert _stage(_act(category, granted_by=gen.GRANT_ID), grants=_index(other)) == "authority"
    assert _stage(_act(category, granted_by=gen.GRANT_ID), grants=_index(grant)) == "accepted"


def test_the_principal_acting_for_itself_is_not_exempt() -> None:
    """The rule is uniform: a principal that buys directly grants itself the
    authority in a receipt, like anyone else."""
    direct = _act("purchase", granted_by=None, sk=gen.PRINCIPAL_SK, issuer_did=gen.PRINCIPAL_DID)
    assert _stage(direct) == "authority"
    to_self = gen.grant(to=gen.PRINCIPAL_DID)
    with_grant = _act(
        "purchase", granted_by=gen.GRANT_ID, sk=gen.PRINCIPAL_SK, issuer_did=gen.PRINCIPAL_DID
    )
    assert _stage(with_grant, grants=_index(to_self)) == "accepted"


def test_other_categories_need_no_grant_and_an_unheld_reference_is_not_evaluated() -> None:
    assert _stage(_act("message_sent", granted_by=None)) == "accepted"
    assert _stage(_act("message_sent", granted_by=gen.GRANT_ID)) == "accepted"
    # Once the verifier holds grants, the reference is checked like any other.
    assert _stage(_act("message_sent", granted_by=gen.GRANT_ID), grants={}) == "authority"
    narrow = _index(gen.grant(scope=("purchase",)))
    assert _stage(_act("message_sent", granted_by=gen.GRANT_ID), grants=narrow) == "authority"


def _purchase_under(grant: Any, **held: Any) -> Any:
    return verify_receipt(gen.purchase(PURCHASE_ID), grants={gen.GRANT_ID: grant}, **held)


def _regrant(**payload: Any) -> dict[str, Any]:
    """The principal's grant with ``machine_payload`` members replaced
    (``None`` removes one), signed by the principal."""
    body = {k: v for k, v in gen.grant().items() if k != "signature"}
    body = copy.deepcopy(body)
    for key, value in payload.items():
        if value is None:
            del body["action"]["machine_payload"][key]
        else:
            body["action"]["machine_payload"][key] = value
    return sign_receipt(gen.PRINCIPAL_SK, body)


def test_grant_index_key_must_be_the_grants_receipt_id() -> None:
    other = gen.grant(receipt_id="e0e0e0e0-e0e0-4e0e-8e0e-e0e0e0e0e0e0")
    result = _purchase_under(other)
    assert (result.stage, "index key" in result.detail) == ("authority", True)


@pytest.mark.parametrize(
    "grant",
    [None, "grant", 7, [], {}, {"action": "x"}, {"receipt_id": gen.GRANT_ID, "action": {}}],
    ids=repr,
)
def test_malformed_grant_objects_are_refused_without_raising(grant: object) -> None:
    assert _purchase_under(grant).stage == "authority"


@pytest.mark.parametrize(
    "expires",
    [
        None,
        "",
        "never",
        20270101,
        "2027-01-01",
        "2027-01-01T00:00:00",  # no offset: names no instant
        "2027-02-30T00:00:00Z",  # no such date
        "2027-01-01T00:00:00Z\n",
        "2026-06-10T12:00:00Z",  # the action's own instant: expired at, not after
        "2026-06-10T11:59:59.999999Z",
    ],
    ids=repr,
)
def test_grant_must_name_an_expiry_after_the_action(expires: object) -> None:
    assert _purchase_under(_regrant(grant_expires_at=expires)).stage == "authority"


@pytest.mark.parametrize(
    "expires", ["2026-06-10T12:00:00.000001Z", "2026-06-10T07:00:01-05:00", "9999-12-31T23:59:59Z"]
)
def test_grant_that_expires_after_the_action_holds(expires: str) -> None:
    assert _purchase_under(_regrant(grant_expires_at=expires)).ok


@pytest.mark.parametrize(
    "scope", [None, [], "purchase", "*", {"purchase": True}, ["Purchase"], ["purchase "], [["*"]]]
)
def test_grant_scope_must_be_a_list_that_covers_the_category(scope: object) -> None:
    assert _purchase_under(_regrant(granted_scope=scope)).stage == "authority"


@pytest.mark.parametrize("grantee", [None, "", 7, ["x"], gen.OTHER_DID, gen.PRINCIPAL_DID])
def test_grantee_must_be_the_actions_issuer(grantee: object) -> None:
    assert _purchase_under(_regrant(granted_to_did=grantee)).stage == "authority"


def test_grant_without_a_payload_is_refused() -> None:
    body = {k: v for k, v in gen.grant().items() if k != "signature"}
    body = copy.deepcopy(body)
    del body["action"]["machine_payload"]
    assert _purchase_under(sign_receipt(gen.PRINCIPAL_SK, body)).stage == "authority"


def test_grant_is_authenticated_before_it_is_read() -> None:
    """Every member of an unsigned or altered grant is the attacker's to choose."""
    unsigned = {k: v for k, v in gen.grant().items() if k != "signature"}
    assert "signature" in _purchase_under(unsigned).detail
    resigned_by_agent = sign_receipt(gen.AGENT_SK, unsigned)
    assert "signature" in _purchase_under(resigned_by_agent).detail


# ---------------------------------------------------------------------------
# Revocation
# ---------------------------------------------------------------------------

REVOCATION_ID = "f0f0f0f0-f0f0-4f0f-8f0f-f0f0f0f0f0f0"
EARLIER = "2026-06-05T09:00:00Z"


def _revoked(*revocations: Any) -> bool:
    result = _purchase_under(gen.grant(), revocations=list(revocations))
    assert result.stage in ("accepted", "authority")
    return not result.ok


def test_principals_earlier_revocation_withdraws_the_grant() -> None:
    assert _revoked(gen.revocation(REVOCATION_ID, issued_at=EARLIER))
    assert _revoked("noise", None, {}, gen.revocation(REVOCATION_ID, issued_at=EARLIER))
    assert not _revoked()


@pytest.mark.parametrize("issued_at", ["2026-06-10T12:00:00Z", "2026-06-10T12:00:01Z"])
def test_revocation_at_or_after_the_action_does_not_reach_back(issued_at: str) -> None:
    assert not _revoked(gen.revocation(REVOCATION_ID, issued_at=issued_at))


def test_revocation_with_an_unreadable_date_counts_as_earlier() -> None:
    """A revocation the principal signed is not discarded for its timestamp."""
    assert _revoked(gen.revocation(REVOCATION_ID, issued_at="2026-06-31T00:00:00Z"))


def test_revocations_that_withdraw_nothing() -> None:
    another_grant = gen.revocation(
        REVOCATION_ID, issued_at=EARLIER, revokes="e0e0e0e0-e0e0-4e0e-8e0e-e0e0e0e0e0e0"
    )
    by_agent = gen.revocation(
        REVOCATION_ID, issued_at=EARLIER, sk=gen.AGENT_SK, issuer_did=gen.AGENT_DID
    )
    claims_principal = gen.revocation(REVOCATION_ID, issued_at=EARLIER, sk=gen.AGENT_SK)
    altered = gen.revocation(REVOCATION_ID, issued_at="2026-07-01T09:00:00Z")
    altered["issued_at"] = EARLIER
    not_a_revocation = gen.grant()
    for held in (another_grant, by_agent, claims_principal, altered, not_a_revocation):
        assert not _revoked(held)


@pytest.mark.parametrize(
    "revocations",
    ["text", b"bytes", {"a": 1}, iter([]), (r for r in [])],
    ids=["str", "bytes", "mapping", "iterator", "generator"],
)
def test_revocations_must_be_a_reusable_sequence(revocations: object) -> None:
    with pytest.raises(TypeError):
        verify_receipt(gen.purchase(PURCHASE_ID), revocations=revocations)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        verify_authority(gen.purchase(PURCHASE_ID), revocations=revocations)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Where the stage sits
# ---------------------------------------------------------------------------


def test_signature_is_checked_before_authority() -> None:
    tampered = gen.purchase(PURCHASE_ID, granted_by=None)
    tampered["action"]["human_summary"] = "something else"
    assert _stage(tampered) == "signature"


def test_authority_is_checked_before_the_hash_chain() -> None:
    body = {k: v for k, v in gen.purchase(PURCHASE_ID, granted_by=None).items() if k != "signature"}
    body["previous_receipt_hash"] = "sha256:" + "0" * 64
    assert _stage(sign_receipt(gen.AGENT_SK, body)) == "authority"


def test_a_v02_chain_links_like_a_v01_chain() -> None:
    first = sign_receipt(gen.AGENT_SK, gen.receipt(PURCHASE_ID, "message_sent", "first"))
    link = compute_chain_link(first)
    body = gen.receipt("d1d1d1d1-d1d1-4d1d-8d1d-d1d1d1d1d1d1", "message_sent", "second")
    body["previous_receipt_hash"] = link
    second = sign_receipt(gen.AGENT_SK, body)
    assert _stage(second, prior_receipts={link: first}) == "accepted"
    assert _stage(second) == "hash_chain"


def test_standalone_verify_authority_matches_the_pipeline_stage() -> None:
    for path in ALL_VECTORS:
        v = _load(path)
        if v["expected_outcome"] == "schema_fail":
            continue
        held = _held(v)
        alone, piped = verify_authority(v["receipt"], **held), verify_receipt(v["receipt"], **held)
        assert (alone.ok, alone.stage, alone.detail) == (piped.ok, piped.stage, piped.detail)


@pytest.mark.parametrize("receipt", [None, "x", 7, [], {}, {"version": "arp/0.2"}], ids=repr)
def test_verify_authority_gives_a_verdict_for_any_input(receipt: object) -> None:
    result = verify_authority(receipt)  # type: ignore[arg-type]
    assert result.stage in ("accepted", "authority")


# ---------------------------------------------------------------------------
# §4 item 2: the grant is a receipt, judged by its own version
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("version", ["arp/0.3", "arp/0.0", "nonsense", "arp/0.2 ", 2])
def test_grant_of_a_version_the_verifier_does_not_implement_authorizes_nothing(
    version: object,
) -> None:
    body = {k: v for k, v in gen.grant().items() if k != "signature"}
    body["version"] = version
    result = _purchase_under(sign_receipt(gen.PRINCIPAL_SK, body))
    assert (result.stage, "not a valid receipt" in result.detail) == ("authority", True)


@pytest.mark.parametrize("member", ["version", "issued_at", "principal_did", "signature"])
def test_grant_that_is_not_a_complete_receipt_authorizes_nothing(member: str) -> None:
    body = {k: v for k, v in gen.grant().items() if k not in ("signature", member)}
    grant = body if member == "signature" else sign_receipt(gen.PRINCIPAL_SK, body)
    result = _purchase_under(grant)
    assert (result.stage, "not a valid receipt" in result.detail) == ("authority", True)


@pytest.mark.parametrize("outcome", ["failed", "pending", "partial", "reversed"])
def test_grant_that_did_not_complete_authorizes_nothing(outcome: str) -> None:
    result = _purchase_under(gen.resigned(gen.grant(), outcome=outcome))
    assert (result.stage, "did not complete" in result.detail) == ("authority", True)


def test_a_purchase_dated_before_its_grant_is_not_rejected_for_that() -> None:
    """Spec §6: both dates are the issuers' own claims, and the two clocks
    differ, so the grant's issued_at is not compared with the action's."""
    early = gen.purchase(PURCHASE_ID, issued_at="2026-01-01T00:00:00Z")
    assert verify_receipt(early, grants={gen.GRANT_ID: gen.grant()}).ok


# ---------------------------------------------------------------------------
# §5: a co-sign request that carries grants
# ---------------------------------------------------------------------------


def _held_by_receiver(v: dict[str, Any]) -> dict[str, Any]:
    held: dict[str, Any] = {}
    if "held_grants" in v:
        held["grants"] = {g["receipt_id"]: g for g in v["held_grants"]}
    if "held_revocations" in v:
        held["revocations"] = v["held_revocations"]
    return held


@pytest.mark.parametrize("path", COSIGN_VECTORS, ids=lambda p: p.stem)
def test_cosign_request_vector(path: Path) -> None:
    v = _load(path)
    outcome, detail = check_cosign_request(v["request"], **_held_by_receiver(v))
    assert outcome == v["expected"], detail


def test_cosign_request_corpus_is_complete() -> None:
    expected = [_load(p)["expected"] for p in COSIGN_VECTORS]
    assert len(COSIGN_VECTORS) == 8
    assert set(expected) == {"accepted", "malformed_request", "invalid_receipt"}
    for path in COSIGN_VECTORS:
        v = _load(path)
        assert (v["id"], v["profile"], v["spec_ref"]) == (path.stem, "cosign-grants", "spec.md §5")


def test_cosign_schema_accepts_every_request_it_should() -> None:
    from jsonschema import Draft202012Validator

    schema = json.loads((SCHEMA_ROOT / "0.1" / "cosign.schema.json").read_text())
    request = Draft202012Validator(
        {"$schema": schema["$schema"], "$defs": schema["$defs"], "$ref": "#/$defs/request"}
    )
    for path in COSIGN_VECTORS:
        v = _load(path)
        # The schema cannot express "no two alike"; everything else it can.
        beyond_schema = path.stem == "cg-04-two-grants-one-receipt-id"
        assert request.is_valid(v["request"]) is (
            v["expected"] != "malformed_request" or beyond_schema
        ), path.stem
    bare = {"type": "arp.cosign.request/0.1", "receipt": {}}
    assert not request.is_valid({**bare, "grants": [{"receipt_id": 5}]})
    assert not request.is_valid({**bare, "grants": [{"receipt_id": ""}]})
    assert not request.is_valid({**bare, "grants": [{}]})


@pytest.mark.parametrize(
    "grants",
    [None, "x", 7, {"a": {}}, [None], ["x"], [{}], [{"receipt_id": 7}], [{"receipt_id": ""}]],
    ids=repr,
)
def test_carried_grants_problem(grants: object) -> None:
    assert carried_grants_problem({"grants": grants}) is not None
    purchase = gen.purchase(PURCHASE_ID)
    request = {"type": "arp.cosign.request/0.1", "receipt": purchase, "grants": grants}
    assert check_cosign_request(request, grants={gen.GRANT_ID: gen.grant()})[0] == (
        "malformed_request"
    )


def test_carried_grants_limits() -> None:
    assert carried_grants_problem({}) is None
    assert carried_grants_problem({"grants": []}) is None
    full = [{"receipt_id": str(i)} for i in range(MAX_CARRIED_GRANTS)]
    assert carried_grants_problem({"grants": full}) is None
    assert carried_grants_problem({"grants": [*full, {"receipt_id": "x"}]}) is not None
    assert carried_grants_problem({"grants": [full[0], dict(full[0])]}) is not None


@pytest.mark.parametrize("request_", [None, "x", [], {}, {"type": "arp.cosign.request/0.1"}])
def test_check_cosign_request_on_junk(request_: object) -> None:
    assert check_cosign_request(request_)[0] == "malformed_request"
