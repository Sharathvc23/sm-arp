"""``issue_receipt`` writes the §8 ``jurisdiction`` and §9 ``accessibility`` objects.

The receipt has always carried both (the schemas, the spec and the verifier know
them), but ``issue_receipt`` had no way to write them: a caller had to assemble
and sign the receipt by hand. These tests check that the two arguments land in
the signed body, that the verifier accepts the result, and that what the schemas
reject inside them is refused at issue, as for ``action``.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest

from conformance.arp import validate_schema
from sm_arp import Identity, build_action, issue_receipt, verify_receipt

ISSUER = Identity.from_seed(b"\x11" * 32)
RID = "4f1c2b8e-2a6d-4c3e-9b7a-1d2e3f405162"
AT = "2026-03-01T12:00:00Z"

JURISDICTION: dict[str, Any] = {
    "principal_residence": "US-CA",
    "action_locus": "DE-BY",
    "data_residency": ["DE", "IE"],
    "applicable_regimes": ["gdpr", "ccpa"],
    "consent_evidence_hash": "sha256:" + "ab" * 32,
}
ACCESSIBILITY: dict[str, Any] = {
    "summary_language": "en",
    "alt_summaries": [{"lang": "de", "summary": "Termin gebucht."}],
    "screen_reader_hints": {"aria_label": "Appointment booked", "priority": "notable"},
    "complexity_level": "simple",
    "requires_review": False,
}


def _issue(version: str = "arp/0.1", **kw: Any) -> dict[str, Any]:
    return issue_receipt(
        ISSUER,
        principal_did=ISSUER.did,
        action=build_action(category="appointment_booked", human_summary="Booked a visit."),
        receipt_id=RID,
        issued_at=AT,
        version=version,
        **kw,
    )


@pytest.mark.parametrize("version", ["arp/0.1", "arp/0.2"])
def test_both_objects_are_written_signed_and_verified(version: str) -> None:
    r = _issue(version, jurisdiction=JURISDICTION, accessibility=ACCESSIBILITY)
    assert r["jurisdiction"] == JURISDICTION
    assert r["accessibility"] == ACCESSIBILITY
    assert verify_receipt(r).ok
    assert validate_schema(r).ok  # the JSON Schemas, as the conformance harness applies them
    # The signature covers them: the same receipt with another locus does not verify.
    moved = copy.deepcopy(r)
    moved["jurisdiction"]["action_locus"] = "FR"
    assert not verify_receipt(moved).ok


def test_each_one_alone() -> None:
    only_j = _issue(jurisdiction={"action_locus": "US-MA"})
    assert only_j["jurisdiction"] == {"action_locus": "US-MA"} and "accessibility" not in only_j
    only_a = _issue(accessibility={"requires_review": True})
    assert only_a["accessibility"] == {"requires_review": True} and "jurisdiction" not in only_a
    assert verify_receipt(only_j).ok and verify_receipt(only_a).ok


def test_without_them_the_receipt_is_unchanged() -> None:
    plain = _issue()
    assert "jurisdiction" not in plain and "accessibility" not in plain
    assert _issue(jurisdiction=None, accessibility=None) == plain
    assert _issue(jurisdiction={}, accessibility={}) == plain  # empty objects are left out


def test_the_caller_s_objects_are_copied_not_shared() -> None:
    j = copy.deepcopy(JURISDICTION)
    r = _issue(jurisdiction=j)
    j["data_residency"].append("US")
    assert r["jurisdiction"]["data_residency"] == ["DE", "IE"]
    assert verify_receipt(r).ok


@pytest.mark.parametrize(
    ("kw", "problem"),
    [
        ({"jurisdiction": {"action_locus": "Bavaria"}}, "jurisdiction"),
        ({"jurisdiction": {"action_locus": "US-MA", "venue": "court"}}, "jurisdiction"),
        ({"jurisdiction": {"data_residency": ["DE", "DE"]}}, "jurisdiction"),
        ({"jurisdiction": {"consent_evidence_hash": "abc"}}, "jurisdiction"),
        ({"accessibility": {"complexity_level": "hard"}}, "accessibility"),
        ({"accessibility": {"alt_summaries": [{"lang": "de"}]}}, "accessibility"),
        ({"accessibility": {"screen_reader_hints": {"volume": 3}}}, "accessibility"),
    ],
)
def test_what_the_schemas_reject_is_refused_at_issue(kw: dict[str, Any], problem: str) -> None:
    with pytest.raises(ValueError, match="not a valid receipt"):
        _issue(**kw)


@pytest.mark.parametrize("name", ["jurisdiction", "accessibility"])
@pytest.mark.parametrize("value", ["US-MA", ["US"], 1])
def test_not_an_object_is_refused(name: str, value: Any) -> None:
    with pytest.raises(ValueError, match=f"{name} must be an object"):
        _issue(**{name: value})
