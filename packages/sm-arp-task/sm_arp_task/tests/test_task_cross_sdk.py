"""Cases a differential run of the Python and Node verifiers disagreed on, or
that both answered against the profile. Each one is pinned here on the Python
side; the shared corpus in ``interop/vectors.json`` pins both.
"""

from __future__ import annotations

import base64
import copy
from datetime import datetime
from typing import Any

import pytest
from sm_arp_task.task_acceptance import digest, issue_dispute, verify_exchange
from sm_arp_task.task_evaluator import verify_evaluations
from sm_arp_task.task_status import (
    _MONITOR_DOMAIN,
    MONITOR_FORMAT,
    TaskStatusLog,
    _canonical,
    _hash,
    _sign,
    audit_and_witness,
    verify_task_status,
)
from sm_arp_task.task_support import reason_code, rfc3339
from sm_arp_task.tests import test_task_evaluator as evaluator_case
from sm_arp_task.tests import test_task_status as status_case
from sm_arp_task.tests.test_task_acceptance import AT, PROVIDER, REQUESTER, fixture, resign

from sm_arp import build_action, chain_link, issue_receipt, verify_receipt

_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def respelled(signature: str) -> str:
    """The same 64 bytes in base64 that differs in the unused bits of its last digit."""
    other = signature[:-3] + _ALPHABET[_ALPHABET.index(signature[-3]) ^ 1] + "=="
    assert other != signature and base64.b64decode(other) == base64.b64decode(signature)
    return other


# ── A dispute stands whether or not anything was delivered (profile rule 8) ──


def test_dispute_before_any_delivery_is_disputed() -> None:
    b, opts = fixture()
    b["deliveries"], b["decisions"] = [], []
    undisputed = verify_exchange(b, expected_agreement=opts["expected_agreement"])
    assert undisputed.ok and undisputed.state == "agreed" and undisputed.reason == "no_delivery"
    b["disputes"] = [
        issue_dispute(
            PROVIDER,
            b["agreement"],
            target=chain_link(b["agreement"]),
            evidence_digests=[digest(b"never received the inputs")],
            issued_at=AT,
        )
    ]
    r = verify_exchange(b, expected_agreement=opts["expected_agreement"])
    assert r.ok and not r.accepted and r.state == "disputed" and r.reason == "no_delivery"
    assert r.delivery is None


# ── An instant is a UTC instant in years 0001-9999 ──────────────────────────


@pytest.mark.parametrize(
    "stamp",
    ["9999-12-31T23:59:59-01:00", "9999-12-31T23:59:59.5-00:01", "0001-01-01T00:00:00+00:01"],
)
def test_instant_outside_the_representable_range_is_no_time(stamp: str) -> None:
    with pytest.raises(ValueError, match="invalid_time"):
        rfc3339(stamp)
    r = issue_receipt(
        REQUESTER,
        principal_did=REQUESTER.did,
        version="arp/0.2",
        issued_at=AT,
        action=build_action(category="message_sent", human_summary="A note."),
    )
    assert verify_receipt(r, check_chain=False).ok
    r["issued_at"] = stamp
    resign(r, REQUESTER)
    result = verify_receipt(r, check_chain=False)
    assert not result.ok and result.stage == "structure"


def test_edges_of_the_range_are_still_times() -> None:
    assert rfc3339("9999-12-31T23:59:59Z").year == 9999
    assert rfc3339("9999-12-31T22:59:59-01:00").year == 9999
    assert rfc3339("0001-01-01T00:00:00Z").year == 1
    assert rfc3339("0001-01-01T01:00:00+01:00").year == 1


def test_revocation_with_an_unrepresentable_time_withdraws_authority() -> None:
    """A revocation whose time cannot be read counts as earlier than the action.
    Read as year 10000 it would have counted as later, and revoked nothing."""
    b, opts = fixture()
    grant = b["grants"][0]
    revocation = issue_receipt(
        REQUESTER,
        principal_did=REQUESTER.did,
        version="arp/0.2",
        issued_at=AT,
        action=build_action(
            category="authority_revoked",
            human_summary="Withdraw task authority.",
            machine_payload={"revokes_receipt_id": grant["receipt_id"]},
        ),
    )
    revocation["issued_at"] = "9999-12-31T23:59:59-01:00"
    resign(revocation, REQUESTER)
    r = verify_exchange(b, revocations=[revocation], **opts)
    assert not r.ok and r.reason == "receipt_authority_chain"


# ── Reasons are codes, never text from a parser underneath ──────────────────


def test_helper_codes_reach_the_verdict() -> None:
    b, opts = fixture()
    broken = copy.deepcopy(b)
    broken["deliveries"][0]["extensions"]["agencyreceipts.ai.task_acceptance"]["revision"] = 0
    resign(broken["deliveries"][0], PROVIDER)
    assert verify_exchange(broken, **opts).reason == "invalid_profile"

    broken = copy.deepcopy(b)
    broken["decisions"][0]["action"]["outcome"] = "failed"
    resign(broken["decisions"][0], REQUESTER)
    assert verify_exchange(broken, **opts).reason == "outcome_mismatch"


def test_free_text_is_not_a_reason() -> None:
    _, opts = fixture()
    assert verify_exchange(b"\xff\xfe", **opts).reason == "malformed_exchange"
    for raw in ("[{", "{" * 5, "", "nul"):
        # The decoder's own message names a line and column of the input.
        assert verify_exchange(raw, **opts).reason == "invalid_json"
    assert reason_code(ValueError("day is out of range for month"), "x") == "x"
    assert reason_code(ValueError("Invalid character 'O'"), "x") == "x"
    assert reason_code(KeyError("agreement"), "x") == "x"
    assert reason_code(ValueError("invalid_time"), "x") == "invalid_time"
    # A foreign authority verdict is upper case and is still a code.
    assert reason_code(ValueError("foreign_UNGROUNDED_PRINCIPAL"), "x") != "x"
    # A single word from a parser or feed is not automatically a trusted code.
    assert reason_code(ValueError("customerSecret"), "x") == "x"
    assert reason_code(ValueError("password"), "x") == "x"


# ── Detached signatures have one accepted spelling ──────────────────────────


def test_respelled_checkpoint_and_monitor_signatures_are_refused() -> None:
    bundle, opts = status_case.fixture()
    log = TaskStatusLog(status_case.LOG)
    log.register_bundle(bundle)
    proof = status_case.proof_for(log, opts["expected_agreement"])
    assert verify_task_status(bundle, proof, **opts).accepted_as_of is True

    altered = copy.deepcopy(proof)
    altered["checkpoint"]["signature"] = respelled(altered["checkpoint"]["signature"])
    r = verify_task_status(bundle, altered, **opts)
    assert not r.proof_valid and r.reason == "untrusted_checkpoint"

    altered = copy.deepcopy(proof)
    altered["monitors"][0]["signature"] = respelled(altered["monitors"][0]["signature"])
    r = verify_task_status(bundle, altered, **opts)
    assert not r.proof_valid and r.reason == "invalid_monitor"


def test_respelled_evaluator_signature_is_refused() -> None:
    bundle, policy, opts = evaluator_case.fixture()
    signed = evaluator_case.statement(bundle, policy)
    assert verify_evaluations(bundle, [signed], policy, **opts).assurance == "attested_pass"
    altered = {**signed, "signature": respelled(signed["signature"])}
    r = verify_evaluations(bundle, [altered], policy, **opts)
    assert not r.ok and r.assurance == "invalid" and r.reason == "invalid_evaluation_signature"


# ── The log is not its own monitor ──────────────────────────────────────────


def test_log_key_listed_as_a_monitor_does_not_count() -> None:
    bundle, opts = status_case.fixture()
    log = TaskStatusLog(status_case.LOG)
    log.register_bundle(bundle)
    proof = log.prove(opts["expected_agreement"], observed_at=status_case.AS_OF)
    # The replay function refuses to sign as the log, so the log signs the
    # attestation it would need directly.
    with pytest.raises(ValueError, match=r"^monitor_is_log$"):
        audit_and_witness(
            log.events(),
            proof["checkpoint"],
            trusted_log_did=status_case.LOG.did,
            monitor=status_case.LOG,
        )
    proof["monitors"].append(
        _sign(
            {
                "format": MONITOR_FORMAT,
                "checkpoint_digest": _hash(_canonical(proof["checkpoint"])),
                "monitor_did": status_case.LOG.did,
            },
            status_case.LOG,
            _MONITOR_DOMAIN,
        )
    )
    careless = {**opts, "trusted_monitors": [status_case.LOG.did]}
    r = verify_task_status(bundle, proof, **careless)
    assert r.proof_valid and r.accepted_as_of is None
    assert r.coverage == "operator_only" and r.monitors == 0


# ── Evaluator claims ────────────────────────────────────────────────────────


def test_signed_fail_stands_without_its_evidence() -> None:
    bundle, policy, opts = evaluator_case.fixture()
    failed = evaluator_case.statement(
        bundle, policy, result="fail", evidence_digests=[digest(b"a log the caller does not hold")]
    )
    r = verify_evaluations(bundle, [failed], policy, **opts)
    assert r.ok and r.assurance == "attested_fail"
    assert r.criteria == {"check-1": "attested_fail"}


def test_wrong_evidence_bytes_are_invalid_even_beside_missing_evidence() -> None:
    bundle, policy, opts = evaluator_case.fixture()
    held, absent = digest(b"report"), digest(b"not supplied")
    claim = evaluator_case.statement(bundle, policy, evidence_digests=sorted([held, absent]))
    r = verify_evaluations(bundle, [claim], policy, evidence={held: b"other bytes"}, **opts)
    assert not r.ok and r.assurance == "invalid" and r.reason == "evidence_digest_mismatch"
    r = verify_evaluations(bundle, [claim], policy, evidence={held: b"report"}, **opts)
    assert r.ok and r.assurance == "unknown" and r.criteria["check-1"] == "evidence_unavailable"


@pytest.mark.parametrize("raw", [b"\xff\xfe", "[{", "[" * 100 + "]" * 100])
def test_evaluator_reasons_are_codes(raw: Any) -> None:
    bundle, policy, opts = evaluator_case.fixture()
    r = verify_evaluations(bundle, raw, policy, **opts)
    assert not r.ok and r.reason in {"malformed_evaluation", "invalid_json", "json_limit"}
    bad = copy.deepcopy(policy)
    bad["rules"]["check-1"]["evaluators"] = ["did:key:zNOT-A-KEY"]
    r = verify_evaluations(bundle, [], bad, **opts)
    assert not r.ok and r.reason == "invalid_did"


def test_checked_at_type_is_still_reported() -> None:
    bundle, policy, opts = evaluator_case.fixture()
    r = verify_evaluations(
        bundle, [], policy, **{**opts, "checked_at": datetime(2026, 12, 11, 1, 1)}
    )
    assert not r.ok and r.reason == "invalid_check_time"
