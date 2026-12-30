"""The opt-in local policy of ``verify_receipt`` and the preset
``verify_as_relying_party`` (``spec/arp/0.2/policy.md``)."""

from __future__ import annotations

import copy
import inspect
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from sm_arp import (
    POLICY_REASONS,
    Identity,
    VerifyResult,
    answer_cosign_request,
    build_action,
    chain_link,
    cosign_request,
    issue_receipt,
    verify_as_relying_party,
    verify_receipt,
)

VECTORS = sorted(
    (Path(__file__).resolve().parents[2] / "vectors" / "arp" / "0.2-policy").glob("*.json")
)
STAGE = {
    "accepted": "accepted",
    "verify_pass": "accepted",
    "schema_fail": "structure",
    "freshness_fail": "freshness",
    "authority_fail": "authority_chain",
    "policy_fail": "policy",
    "hash_chain_fail": "hash_chain",
}
PRINCIPAL = Identity.from_seed(b"P" * 32)
AGENT = Identity.from_seed(b"A" * 32)
SHOP = Identity.from_seed(b"S" * 32)
MALLORY = Identity.from_seed(b"M" * 32)
NOW = datetime(2026, 6, 10, 12, 0, tzinfo=UTC)


def _at(**delta: float) -> str:
    return (NOW + timedelta(**delta)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _grant(*, at: str = "2026-06-01T09:00:00Z", **payload: Any) -> dict[str, Any]:
    return issue_receipt(
        PRINCIPAL,
        principal_did=PRINCIPAL.did,
        issued_at=at,
        version="arp/0.2",
        action=build_action(
            category="authority_granted",
            human_summary="My agent may buy for me.",
            machine_payload={
                "granted_to_did": AGENT.did,
                "granted_scope": ["purchase", "message_sent"],
                "grant_expires_at": "2027-01-01T00:00:00Z",
                **payload,
            },
        ),
    )


def _act(
    grant: dict[str, Any] | None,
    *,
    at: str | None = None,
    category: str = "purchase",
    version: str = "arp/0.2",
    reverses: str | None = None,
    **kw: Any,
) -> dict[str, Any]:
    action = build_action(
        category=category,
        human_summary="Bought a paperback.",
        counterparty_did=SHOP.did,
        granted_by_receipt_id=grant["receipt_id"] if grant else None,
    )
    if reverses is not None:
        action["reversal_of_receipt_id"] = reverses
    return issue_receipt(
        AGENT,
        principal_did=PRINCIPAL.did,
        issued_at=at or _at(),
        version=version,
        action=action,
        **kw,
    )


def _full(grant: dict[str, Any], **changes: Any) -> dict[str, Any]:
    return {
        "now": NOW,
        "expected_categories": ["purchase"],
        "grants": {grant["receipt_id"]: grant},
        "revocations": [],
        "revocations_complete_as_of": NOW,
        "expect_genesis": True,
        **changes,
    }


# ── the vectors ───────────────────────────────────────────────────────


def _instant(text: str | None) -> datetime | None:
    return datetime.fromisoformat(text) if text else None


@pytest.mark.parametrize("path", VECTORS, ids=lambda p: p.stem)
def test_policy_vector(path: Path) -> None:
    v = json.loads(path.read_text())
    grants = {g["receipt_id"]: g for g in v["grants"]} if "grants" in v else None
    held: dict[str, Any] = {"grants": grants, "revocations": v.get("revocations")}
    plain = verify_receipt(v["receipt"], **held)
    assert plain.stage == STAGE[v["expected_outcome"]], plain.detail

    policy = dict(v["policy"])
    held |= {"now": _instant(v.get("verifier_now")), "prior": v.get("prior")}
    if "revocations_complete_as_of" in policy:
        policy["revocations_complete_as_of"] = _instant(policy["revocations_complete_as_of"])
    check = verify_as_relying_party if policy.pop("preset", None) else verify_receipt
    result = check(v["receipt"], **held, **policy)
    expected = v["expected_policy"]
    assert result.stage == STAGE[expected["outcome"]], result.detail
    assert result.ok is (expected["outcome"] == "accepted")
    assert result.policy_reason == expected.get("reason")


def test_the_vectors_are_present() -> None:
    assert len(VECTORS) == 22


def test_library_and_harness_name_the_same_reasons() -> None:
    from conformance.arp.policy import REASONS

    assert POLICY_REASONS == REASONS


# ── off by default ────────────────────────────────────────────────────


def test_every_new_argument_is_off_by_default() -> None:
    parameters = inspect.signature(verify_receipt).parameters
    assert {
        name: parameters[name].default
        for name in (
            "expected_categories",
            "require_grant_precedes_action",
            "require_revocation_evidence",
            "revocations_complete_as_of",
            "max_revocation_age_seconds",
        )
    } == {
        "expected_categories": None,
        "require_grant_precedes_action": False,
        "require_revocation_evidence": False,
        "revocations_complete_as_of": None,
        "max_revocation_age_seconds": None,
    }
    late = _grant(at=_at(days=1))
    assert verify_receipt(_act(late), grants={late["receipt_id"]: late}).ok


def test_policy_reason_is_none_for_every_other_result() -> None:
    assert VerifyResult.accepted().policy_reason is None
    assert verify_receipt({}).policy_reason is None


# ── mistakes by the caller raise ──────────────────────────────────────


@pytest.mark.parametrize(
    ("kwargs", "error"),
    [
        ({"expected_categories": []}, ValueError),
        ({"expected_categories": "purchase"}, TypeError),
        ({"expected_categories": ["purchse"]}, ValueError),
        ({"require_grant_precedes_action": True}, ValueError),  # without grants
        ({"require_grant_precedes_action": "yes", "grants": {}}, TypeError),
        ({"require_revocation_evidence": 1}, TypeError),
        ({"revocations_complete_as_of": NOW}, ValueError),  # without the switch
        ({"max_revocation_age_seconds": 5}, ValueError),
        (
            {
                "require_revocation_evidence": True,
                "revocations_complete_as_of": datetime(2026, 6, 10),
            },
            ValueError,
        ),
        (
            {"require_revocation_evidence": True, "revocations_complete_as_of": "2026-06-10"},
            ValueError,
        ),
        ({"require_revocation_evidence": True, "max_revocation_age_seconds": -1}, ValueError),
        ({"require_revocation_evidence": True, "max_revocation_age_seconds": 1.5}, ValueError),
        ({"require_revocation_evidence": True, "max_revocation_age_seconds": True}, ValueError),
    ],
)
def test_arguments_that_would_mislead_raise(kwargs: dict[str, Any], error: type[Exception]) -> None:
    with pytest.raises(error):
        verify_receipt(_act(_grant()), **kwargs)


@pytest.mark.parametrize(
    ("changes", "error"),
    [
        ({"prior": {"x": 1}}, ValueError),  # together with expect_genesis
        ({"expect_genesis": 1}, TypeError),
        ({"grants": [_grant()]}, TypeError),
        ({"now": datetime(2026, 6, 10)}, ValueError),
        ({"expected_categories": []}, ValueError),
        ({"max_skew_seconds": -1}, ValueError),
    ],
)
def test_preset_arguments_that_would_mislead_raise(
    changes: dict[str, Any], error: type[Exception]
) -> None:
    grant = _grant()
    with pytest.raises(error):
        verify_as_relying_party(_act(grant), **_full(grant, **changes))


# ── revocation evidence ───────────────────────────────────────────────


def test_evidence_is_asked_of_any_action_that_names_a_grant() -> None:
    grant = _grant()
    told = _act(grant, category="message_sent")
    result = verify_receipt(
        told, grants={grant["receipt_id"]: grant}, require_revocation_evidence=True
    )
    assert result.policy_reason == "revocation_evidence_missing"


def test_evidence_applies_to_an_arp_0_1_purchase_too() -> None:
    bare = _act(None, version="arp/0.1")
    assert verify_receipt(bare).ok
    assert (
        verify_receipt(bare, require_revocation_evidence=True).policy_reason
        == "revocation_evidence_missing"
    )


@pytest.mark.parametrize(("seconds", "ok"), [(-1, False), (0, True), (300, True), (301, False)])
def test_as_of_bounds(seconds: int, ok: bool) -> None:
    """From the action's own instant to ``now`` plus the window, both inclusive."""
    grant = _grant()
    as_of = NOW + timedelta(seconds=seconds)
    result = verify_as_relying_party(_act(grant), **_full(grant, revocations_complete_as_of=as_of))
    assert result.ok is ok
    if not ok:
        assert result.policy_reason == (
            "revocation_evidence_stale" if seconds < 0 else "revocation_evidence_future"
        )


def test_an_allowed_age_can_hide_a_revocation_dated_inside_it() -> None:
    """What ``max_revocation_age_seconds`` costs, as documented: the caller's set is an
    hour old and lacks a revocation the principal issued half an hour ago."""
    grant = _grant()
    result = verify_as_relying_party(
        _act(grant),
        **_full(
            grant,
            revocations_complete_as_of=NOW - timedelta(hours=1),
            max_revocation_age_seconds=3600,
        ),
    )
    assert result.ok


# ── the preset ────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "name",
    ["now", "expected_categories", "grants", "revocations", "revocations_complete_as_of"],
)
def test_preset_refuses_when_context_is_missing(name: str) -> None:
    grant = _grant()
    receipt = _act(grant)
    assert verify_as_relying_party(receipt, **_full(grant)).ok
    result = verify_as_relying_party(receipt, **_full(grant, **{name: None}))
    assert (result.ok, result.policy_reason) == (False, "missing_context")
    assert name in result.detail


def test_preset_with_nothing_supplied_refuses_and_never_raises() -> None:
    receipts: list[Any] = [_act(_grant()), {}, None, [], "x"]
    for receipt in receipts:
        result = verify_as_relying_party(receipt)
        assert (result.ok, result.policy_reason) == (False, "missing_context")


def test_preset_accepts_arp_0_2_only() -> None:
    grant = _grant()
    old = _act(grant, version="arp/0.1")
    assert verify_as_relying_party(old, **_full(grant)).stage == "structure"


def test_preset_checks_the_chain_both_ways() -> None:
    grant = _grant()
    first = _act(None, category="message_sent", at=_at(minutes=-5))
    second = _act(grant, previous_receipt_hash=chain_link(first))
    chained = _full(grant, expect_genesis=False, prior=first)
    assert verify_as_relying_party(second, **chained).ok
    assert verify_as_relying_party(second, **_full(grant)).stage == "hash_chain"
    assert verify_as_relying_party(_act(grant), **chained).stage == "hash_chain"


@pytest.mark.parametrize("prior", [{}, {"issuer_did": AGENT.did}, {"x": float("nan")}])
def test_preset_with_a_malformed_prior_refuses(prior: dict[str, Any]) -> None:
    grant = _grant()
    receipt = _act(grant, previous_receipt_hash="sha256:" + "0" * 64)
    result = verify_as_relying_party(receipt, **_full(grant, expect_genesis=False, prior=prior))
    assert (result.ok, result.stage) == (False, "hash_chain")


def test_preset_evaluates_a_dat_when_it_can() -> None:
    dat = {"grant_id": "dat:x", "limit": 5}
    from sm_arp import dat_digest

    grant = _grant(dat_grant_id="dat:x", dat_digest=dat_digest(dat))
    receipt = _act(grant)
    assert verify_as_relying_party(receipt, **_full(grant)).policy_reason == "missing_context"
    assert verify_receipt(receipt, grants={grant["receipt_id"]: grant}).ok

    def verdict(ok: bool) -> Any:
        return lambda _dat, _action: VerifyResult(ok, "accepted" if ok else "dat", "over budget")

    given = _full(grant, dats={"dat:x": dat})
    assert verify_as_relying_party(receipt, **given, dat_verifier=verdict(True)).ok
    assert not verify_as_relying_party(receipt, **given, dat_verifier=verdict(False)).ok


def test_preset_needs_the_original_of_a_reversal() -> None:
    grant = _grant()
    original = _act(grant, at=_at(minutes=-1))
    reversal = _act(grant, reverses=original["receipt_id"])
    assert verify_as_relying_party(reversal, **_full(grant)).policy_reason == "missing_context"
    held = {original["receipt_id"]: original}
    assert verify_as_relying_party(reversal, **_full(grant, originals=held)).ok


def test_preset_leaves_grant_precedence_to_the_caller() -> None:
    late = _grant(at=_at(minutes=1))
    receipt = _act(late)
    assert verify_as_relying_party(receipt, **_full(late)).ok
    result = verify_as_relying_party(receipt, **_full(late, require_grant_precedes_action=True))
    assert result.policy_reason == "grant_after_action"


def test_preset_refuses_what_the_stages_refuse() -> None:
    grant = _grant()
    good = _act(grant)
    tampered = copy.deepcopy(good)
    tampered["action"]["human_summary"] = "Bought nothing."
    assert verify_as_relying_party(tampered, **_full(grant)).stage == "signature"
    stale = _act(grant, at=_at(seconds=-301))
    assert verify_as_relying_party(stale, **_full(grant)).stage == "freshness"
    empty = _full(grant, grants={})
    assert verify_as_relying_party(good, **empty).stage == "authority_chain"
    extra = dict(good, workflow="x")
    assert verify_as_relying_party(extra, **_full(grant)).stage == "structure"


# ── co-signing passes the policy on ───────────────────────────────────


def test_a_carried_grant_is_held_to_grant_precedence() -> None:
    late = _grant(at=_at(days=1))
    request = cosign_request(_act(late), grants=[late])

    def answer(**policy: Any) -> dict[str, Any]:
        return answer_cosign_request(request, SHOP, confirm=lambda _r: True, **policy)

    assert answer()["status"] == "cosigned"
    refused = answer(require_grant_precedes_action=True)
    assert (refused["status"], refused["reason"]) == ("refused", "invalid_receipt")
