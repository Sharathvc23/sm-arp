"""§4.5 step 8 — a grant the principal revoked authorizes nothing afterwards.

REVOKED      a revocation issued before the action rejects it, at authority_chain
TIMING       a revocation at the same instant or later does not reach back
WHO          only the grant's principal revokes; anyone else's receipt is ignored
AUTHENTIC    a revocation whose signature fails revokes nothing
HOSTILE      junk in the revocation index never raises and never revokes
OPT-IN       without ``revocations`` the step is not evaluated
"""

from __future__ import annotations

import base64
from typing import Any

import pytest

from sm_arp import (
    Identity,
    VerifyResult,
    build_action,
    canonical_bytes,
    dat_grant_payload,
    issue_receipt,
    verify_authority_chain,
    verify_receipt,
)

PRINCIPAL = Identity.from_seed(b"p" * 32)
AGENT = Identity.from_seed(b"a" * 32)
STRANGER = Identity.from_seed(b"s" * 32)

GRANTED_AT = "2026-03-01T00:00:00Z"
BEFORE = "2026-03-02T00:00:00Z"
ACTED_AT = "2026-03-03T00:00:00Z"
AFTER = "2026-03-04T00:00:00Z"


def _grant(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    return issue_receipt(
        PRINCIPAL,
        principal_did=PRINCIPAL.did,
        issued_at=GRANTED_AT,
        action=build_action(
            category="authority_granted",
            human_summary="Granted data sharing.",
            machine_payload=payload
            or {
                "granted_to_did": AGENT.did,
                "granted_scope": ["data_shared"],
                "grant_expires_at": "2099-01-01T00:00:00Z",
            },
        ),
    )


def _action(grant: dict[str, Any], *, category: str = "data_shared") -> dict[str, Any]:
    return issue_receipt(
        AGENT,
        principal_did=PRINCIPAL.did,
        issued_at=ACTED_AT,
        action=build_action(
            category=category,
            human_summary="Shared the report.",
            granted_by_receipt_id=grant["receipt_id"],
        ),
    )


def _revocation(
    grant_id: object,
    *,
    issuer: Identity = PRINCIPAL,
    principal_did: str = PRINCIPAL.did,
    issued_at: str = BEFORE,
) -> dict[str, Any]:
    return issue_receipt(
        issuer,
        principal_did=principal_did,
        issued_at=issued_at,
        action=build_action(
            category="authority_revoked",
            human_summary="Revoked data sharing.",
            machine_payload={"revokes_receipt_id": grant_id},
        ),
    )


def _resign(receipt: dict[str, Any], issuer: Identity) -> dict[str, Any]:
    """Sign ``receipt`` as it now stands — for bodies ``issue_receipt`` refuses."""
    receipt["signature"] = base64.b64encode(
        issuer.sign(canonical_bytes(receipt, include_signature=False))
    ).decode("ascii")
    return receipt


def _both(action: dict[str, Any], grant: dict[str, Any], revocations: Any) -> VerifyResult:
    """The verdict of both entry points, which must agree."""
    grants = {grant["receipt_id"]: grant}
    full = verify_receipt(action, grants=grants, revocations=revocations)
    chain = verify_authority_chain(action, grants, revocations=revocations)
    assert (full.ok, full.stage) == (chain.ok, chain.stage)
    return chain


# ── REVOKED ───────────────────────────────────────────────────────────


def test_a_grant_revoked_before_the_action_authorizes_nothing() -> None:
    grant = _grant()
    action = _action(grant)
    revocation = _revocation(grant["receipt_id"])

    res = _both(action, grant, [revocation])

    assert (res.ok, res.stage) == (False, "authority_chain")
    assert grant["receipt_id"] in res.detail and revocation["receipt_id"] in res.detail
    assert "revoked" in res.detail


def test_the_revocation_index_may_be_a_mapping_of_receipts() -> None:
    """A caller that keeps revocations by id passes that mapping. Iterating it
    would yield the ids, which revoke nothing, so the values are read."""
    grant = _grant()
    revocation = _revocation(grant["receipt_id"])
    res = _both(_action(grant), grant, {revocation["receipt_id"]: revocation})
    assert (res.ok, res.stage) == (False, "authority_chain")


def test_the_revocation_is_reported_as_a_dependency() -> None:
    grant = _grant()
    revocation = _revocation(grant["receipt_id"])
    res = verify_receipt(
        _action(grant), grants={grant["receipt_id"]: grant}, revocations=[revocation]
    )
    assert [(d.role, d.receipt_id, d.classical_ok) for d in res.pq_dependencies] == [
        ("grant", grant["receipt_id"], True),
        ("revocation", revocation["receipt_id"], True),
    ]


def test_a_revocation_that_cannot_be_placed_in_time_still_revokes() -> None:
    """The principal signed a withdrawal of this grant. A timestamp the verifier
    cannot read is not a reason to assume the withdrawal came too late."""
    grant = _grant()
    revocation = _revocation(grant["receipt_id"])
    revocation["issued_at"] = "sometime in March"
    _resign(revocation, PRINCIPAL)

    res = _both(_action(grant), grant, [revocation])
    assert (res.ok, res.stage) == (False, "authority_chain")
    assert "unparseable" in res.detail


def test_a_revoked_grant_never_reaches_the_dat_verifier() -> None:
    dat = {
        "version": "dat/0.1",
        "grant_id": "dat:demo:reports",
        "grantor_did": PRINCIPAL.did,
        "grantee_did": AGENT.did,
        "not_after": "2099-01-01T00:00:00Z",
        "scope": {"action_categories": ["data_shared"]},
        "signature": "AA==",
    }
    grant = _grant(dat_grant_payload(dat))
    action = _action(grant)
    calls: list[str] = []

    def dat_verifier(_dat: dict[str, Any], _receipt: dict[str, Any]) -> VerifyResult:
        calls.append("called")
        return VerifyResult.accepted()

    grants = {grant["receipt_id"]: grant}
    kw: dict[str, Any] = {"dats": {dat["grant_id"]: dat}, "dat_verifier": dat_verifier}
    assert verify_authority_chain(action, grants, **kw).ok and calls == ["called"]

    revoked = verify_authority_chain(
        action, grants, revocations=[_revocation(grant["receipt_id"])], **kw
    )
    assert (revoked.ok, revoked.stage) == (False, "authority_chain")
    assert calls == ["called"], "the DAT verifier ran for a revoked grant"


# ── TIMING ────────────────────────────────────────────────────────────


@pytest.mark.parametrize("issued_at", [ACTED_AT, AFTER, "2026-03-03T01:00:00+01:00"])
def test_a_revocation_at_the_same_instant_or_later_does_not_reach_back(issued_at: str) -> None:
    """§4.5 step 8 says *before*. The third case is the action's own instant
    written with an offset: instants are compared, not strings."""
    grant = _grant()
    revocation = _revocation(grant["receipt_id"])
    revocation["issued_at"] = issued_at
    _resign(revocation, PRINCIPAL)
    assert _both(_action(grant), grant, [revocation]).ok


def test_an_earlier_instant_written_with_an_offset_revokes() -> None:
    grant = _grant()
    revocation = _revocation(grant["receipt_id"])
    revocation["issued_at"] = "2026-03-03T00:30:00+01:00"  # 2026-03-02T23:30:00Z
    _resign(revocation, PRINCIPAL)
    assert not _both(_action(grant), grant, [revocation]).ok


# ── WHO ───────────────────────────────────────────────────────────────


def test_only_the_grants_principal_revokes() -> None:
    grant = _grant()
    gid = grant["receipt_id"]
    ignored = [
        # The agent, or a stranger, signs a revocation in the principal's name.
        _revocation(gid, issuer=AGENT),
        _revocation(gid, issuer=STRANGER),
        # A stranger revokes "its own" grant that happens to carry this id.
        _revocation(gid, issuer=STRANGER, principal_did=STRANGER.did),
        # The principal signs, but names another principal.
        _revocation(gid, principal_did=STRANGER.did),
    ]
    assert _both(_action(grant), grant, ignored).ok
    # The same index plus the principal's own revocation rejects.
    assert not _both(_action(grant), grant, [*ignored, _revocation(gid)]).ok


def test_a_revocation_of_another_grant_is_ignored() -> None:
    grant, other = _grant(), _grant()
    assert _both(_action(grant), grant, [_revocation(other["receipt_id"])]).ok


def test_a_receipt_of_another_category_naming_the_grant_is_ignored() -> None:
    grant = _grant()
    lookalike = issue_receipt(
        PRINCIPAL,
        principal_did=PRINCIPAL.did,
        issued_at=BEFORE,
        action=build_action(
            category="other",
            human_summary="Thought about revoking.",
            machine_payload={
                "action_type_label": "note",
                "revokes_receipt_id": grant["receipt_id"],
            },
        ),
    )
    assert _both(_action(grant), grant, [lookalike]).ok


# ── AUTHENTIC ─────────────────────────────────────────────────────────


def test_a_revocation_whose_signature_fails_revokes_nothing() -> None:
    """Otherwise anyone could withdraw anyone's grant by writing the JSON."""
    grant = _grant()
    forged = _revocation(grant["receipt_id"], issuer=STRANGER, principal_did=STRANGER.did)
    forged["issuer_did"] = forged["principal_did"] = PRINCIPAL.did  # signature now fails
    tampered = _revocation(grant["receipt_id"])
    tampered["action"]["human_summary"] = "Edited after signing."
    unsigned = _revocation(grant["receipt_id"])
    del unsigned["signature"]

    res = _both(_action(grant), grant, [forged, tampered, unsigned])
    assert res.ok
    # An ignored revocation is not reported as something the verdict rests on.
    assert [d.role for d in res.pq_dependencies] == ["grant"]


# ── HOSTILE ───────────────────────────────────────────────────────────


def test_junk_in_the_revocation_index_never_raises_and_never_revokes() -> None:
    grant = _grant()
    gid = grant["receipt_id"]
    unhashable_target = _revocation(gid)
    unhashable_target["action"]["machine_payload"]["revokes_receipt_id"] = [gid]
    junk: list[Any] = [
        None,
        "authority_revoked",
        gid,
        42,
        [],
        {},
        {"action": "authority_revoked"},
        {"action": {"category": "authority_revoked"}},
        {"action": {"category": "authority_revoked", "machine_payload": gid}},
        {
            "issuer_did": PRINCIPAL.did,
            "principal_did": PRINCIPAL.did,
            "issued_at": BEFORE,
            "action": {
                "category": "authority_revoked",
                "machine_payload": {"revokes_receipt_id": gid},
            },
        },
        unhashable_target,
    ]
    assert _both(_action(grant), grant, junk).ok
    assert _both(_action(grant), grant, tuple(junk)).ok


# ── OPT-IN ────────────────────────────────────────────────────────────


def test_without_revocations_the_step_is_not_evaluated() -> None:
    grant = _grant()
    action = _action(grant)
    grants = {grant["receipt_id"]: grant}
    assert verify_receipt(action, grants=grants).ok
    assert verify_authority_chain(action, grants).ok
    assert _both(action, grant, []).ok
    assert _both(action, grant, {}).ok


def test_revocations_without_grants_is_a_programming_error() -> None:
    """It would look like a revocation check that never runs."""
    grant = _grant()
    with pytest.raises(ValueError, match="revocations has no effect without grants"):
        verify_receipt(_action(grant), revocations=[_revocation(grant["receipt_id"])])


def test_an_action_without_a_grant_reference_is_unaffected() -> None:
    """Standing authority: there is no grant to revoke."""
    standing = issue_receipt(
        AGENT,
        principal_did=PRINCIPAL.did,
        issued_at=ACTED_AT,
        action=build_action(category="data_shared", human_summary="Shared the report."),
    )
    grant = _grant()
    assert verify_receipt(standing, grants={}, revocations=[_revocation(grant["receipt_id"])]).ok


# ── DIRECT GRANT ──────────────────────────────────────────────────────
#
# ``verify_direct_grant`` asks whether a grant stands at a trusted instant, so a
# revocation counts when it came before that instant, not only before the action.


def _direct(
    action: dict[str, Any], grant: dict[str, Any], at: str, revocations: Any
) -> VerifyResult:
    from datetime import datetime

    from sm_arp import verify_direct_grant

    return verify_direct_grant(
        action, grant, at=datetime.fromisoformat(at.replace("Z", "+00:00")), revocations=revocations
    )


def test_a_direct_grant_revoked_before_the_action_is_refused() -> None:
    grant = _grant()
    action = _action(grant)
    assert _direct(action, grant, AFTER, None).ok
    assert _direct(action, grant, AFTER, []).ok
    verdict = _direct(action, grant, AFTER, [_revocation(grant["receipt_id"])])
    assert (verdict.ok, verdict.stage) == (False, "authority_chain"), verdict
    assert "revoked" in verdict.detail
    assert [d.role for d in verdict.pq_dependencies] == ["grant", "revocation"]


def test_a_direct_grant_revoked_after_the_action_but_before_now_is_refused() -> None:
    """The chain check would accept this action: the grant stood when it was taken.
    This check is about the trusted instant."""
    grant = _grant()
    action = _action(grant)
    late = _revocation(grant["receipt_id"], issued_at="2026-03-03T12:00:00Z")
    assert _both(action, grant, [late]).ok
    verdict = _direct(action, grant, AFTER, [late])
    assert (verdict.ok, verdict.stage) == (False, "authority_chain"), verdict


def test_a_revocation_dated_at_or_after_the_trusted_instant_does_not_count() -> None:
    grant = _grant()
    action = _action(grant)
    for stamp in (AFTER, "2026-03-05T00:00:00Z"):
        assert _direct(action, grant, AFTER, [_revocation(grant["receipt_id"], issued_at=stamp)]).ok


def test_only_the_principal_revokes_a_direct_grant() -> None:
    grant = _grant()
    action = _action(grant)
    strangers = _revocation(grant["receipt_id"], issuer=STRANGER, principal_did=STRANGER.did)
    posing = _revocation(grant["receipt_id"], issuer=STRANGER)
    other_grant = _revocation("00000000-0000-4000-8000-000000000000")
    assert _direct(action, grant, AFTER, [strangers, posing, other_grant]).ok


def test_junk_in_the_revocations_of_a_direct_grant_never_raises() -> None:
    grant = _grant()
    action = _action(grant)
    junk: list[Any] = [None, 7, "x", [], {}, {"action": 1}, {"action": {"category": []}}]
    assert _direct(action, grant, AFTER, junk).ok
    assert _direct(action, grant, AFTER, {"a": None, "b": {}}).ok
    assert not _direct(action, grant, AFTER, [*junk, _revocation(grant["receipt_id"])]).ok
