"""Opt-in task acceptance checks; base receipt validity never implies acceptance."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from importlib.resources import files
from typing import Any, cast

import jcs
from jsonschema import Draft202012Validator

from sm_arp.bounded_json import loads, snapshot
from sm_arp.identity import Signer
from sm_arp.receipts import (
    build_action,
    chain_link,
    issue_receipt,
    verify_freshness,
    verify_receipt,
)
from sm_arp.vrp import is_corroborated

from .interop.agent_receipts import GrantResolver, KeyBindings, reference, verify_external
from .task_support import reason_code, rfc3339

PROFILE = "task-acceptance/0.1"
EXTENSION = "agencyreceipts.ai.task_acceptance"
BUNDLE = "arp.task-exchange/0.1"
POLICY = "artifact-and-criteria/0.1"
CATEGORIES = {
    "agreement": "commitment_entered",
    "delivery": "commitment_fulfilled",
    "decision": "attestation_issued",
    "dispute": "attestation_issued",
}
_SCHEMA = json.loads(files("sm_arp_task").joinpath("schemas/task-acceptance-0.1.json").read_text())
_PAYLOAD = Draft202012Validator(_SCHEMA)


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def criteria_digest(criteria: list[dict[str, Any]]) -> str:
    return digest(cast(bytes, jcs.canonicalize(snapshot(criteria))))


def artifact(artifact_id: str, data: bytes, media_type: str) -> dict[str, Any]:
    return {"id": artifact_id, "digest": digest(data), "size": len(data), "media_type": media_type}


def payload(receipt: Mapping[str, Any]) -> dict[str, Any]:
    """Read a structurally checked profile payload; this does not verify a signature."""
    obj = snapshot(receipt)
    ext = obj.get("extensions", {})
    value = ext.get(EXTENSION) if isinstance(ext, dict) else None
    if not isinstance(value, dict) or not _PAYLOAD.is_valid(value):
        raise ValueError("invalid_profile")
    action = obj.get("action", {})
    if not isinstance(action, dict) or action.get("category") != CATEGORIES[value["kind"]]:
        raise ValueError("category_mismatch")
    if action.get("outcome") not in (
        ("completed", "partial") if value["kind"] == "delivery" else ("completed",)
    ):
        raise ValueError("outcome_mismatch")
    return cast(dict[str, Any], value)


def _issue(
    issuer: Signer,
    principal_did: str,
    counterparty_did: str,
    value: dict[str, Any],
    summary: str,
    *,
    grant_id: str | None = None,
    previous_receipt_hash: str | None = None,
    issued_at: str | None = None,
) -> dict[str, Any]:
    value = snapshot(value)
    if not _PAYLOAD.is_valid(value):
        raise ValueError("invalid_profile")
    if issuer.did != principal_did and not grant_id:
        raise ValueError("delegated_signer_requires_grant")
    return issue_receipt(
        issuer,
        principal_did=principal_did,
        version="arp/0.2",
        action=build_action(
            category=CATEGORIES[value["kind"]],
            human_summary=summary,
            counterparty_did=counterparty_did,
            granted_by_receipt_id=grant_id,
        ),
        extensions={EXTENSION: value},
        previous_receipt_hash=previous_receipt_hash,
        issued_at=issued_at,
    )


def create_agreement(
    issuer: Signer,
    *,
    principal_did: str,
    provider_did: str,
    provider_principal_did: str,
    task_id: str,
    task_digest: str,
    criteria: list[dict[str, Any]],
    grant_id: str,
    decision_did: str | None = None,
    deadline: str | None = None,
    previous_receipt_hash: str | None = None,
    issued_at: str | None = None,
) -> dict[str, Any]:
    if provider_did == issuer.did:
        raise ValueError("parties_must_differ")
    value = {
        "profile": PROFILE,
        "kind": "agreement",
        "task_id": task_id,
        "task_digest": task_digest,
        "requester_did": issuer.did,
        "requester_principal_did": principal_did,
        "provider_did": provider_did,
        "provider_principal_did": provider_principal_did,
        "decision_did": decision_did or issuer.did,
        "criteria": snapshot(criteria),
        "criteria_digest": criteria_digest(criteria),
        "policy": POLICY,
    }
    if deadline is not None:
        value["deadline"] = deadline
    if len({c["id"] for c in criteria}) != len(criteria):
        raise ValueError("duplicate_criterion")
    return _issue(
        issuer,
        principal_did,
        provider_did,
        value,
        "Agreed task acceptance criteria.",
        grant_id=grant_id,
        previous_receipt_hash=previous_receipt_hash,
        issued_at=issued_at,
    )


def record_delivery(
    issuer: Signer,
    agreement: dict[str, Any],
    *,
    artifacts: list[dict[str, Any]],
    external_receipts: list[dict[str, str]] | None = None,
    revision: int = 1,
    previous_delivery: str | None = None,
    grant_id: str | None = None,
    previous_receipt_hash: str | None = None,
    issued_at: str | None = None,
) -> dict[str, Any]:
    a = payload(agreement)
    if a["kind"] != "agreement" or issuer.did != a["provider_did"]:
        raise ValueError("wrong_provider")
    value = {
        "profile": PROFILE,
        "kind": "delivery",
        "task_id": a["task_id"],
        "agreement": chain_link(agreement),
        "criteria_digest": a["criteria_digest"],
        "revision": revision,
        "artifacts": snapshot(artifacts),
    }
    if previous_delivery is not None:
        value["previous_delivery"] = previous_delivery
    if external_receipts:
        value["external_receipts"] = snapshot(external_receipts)
    return _issue(
        issuer,
        a["provider_principal_did"],
        a["requester_did"],
        value,
        "Delivered task artifacts.",
        grant_id=grant_id,
        previous_receipt_hash=previous_receipt_hash,
        issued_at=issued_at,
    )


def issue_decision(
    issuer: Signer,
    agreement: dict[str, Any],
    delivery: dict[str, Any],
    *,
    decision: str,
    results: list[dict[str, Any]],
    accepted_artifacts: list[str],
    grant_id: str | None = None,
    previous_receipt_hash: str | None = None,
    issued_at: str | None = None,
) -> dict[str, Any]:
    a, d = payload(agreement), payload(delivery)
    if a["kind"] != "agreement" or issuer.did != a["decision_did"]:
        raise ValueError("wrong_decision_signer")
    if d["kind"] != "delivery" or d["agreement"] != chain_link(agreement):
        raise ValueError("wrong_agreement")
    value = {
        "profile": PROFILE,
        "kind": "decision",
        "task_id": a["task_id"],
        "agreement": chain_link(agreement),
        "delivery": chain_link(delivery),
        "decision": decision,
        "results": snapshot(results),
        "accepted_artifacts": snapshot(accepted_artifacts),
    }
    return _issue(
        issuer,
        a["requester_principal_did"],
        a["provider_did"],
        value,
        "Recorded a task acceptance decision.",
        grant_id=grant_id,
        previous_receipt_hash=previous_receipt_hash,
        issued_at=issued_at,
    )


def issue_dispute(
    issuer: Signer,
    agreement: dict[str, Any],
    *,
    target: str,
    evidence_digests: list[str],
    grant_id: str | None = None,
    previous_receipt_hash: str | None = None,
    issued_at: str | None = None,
) -> dict[str, Any]:
    a = payload(agreement)
    if issuer.did == a["requester_did"]:
        principal, other = a["requester_principal_did"], a["provider_did"]
    elif issuer.did == a["provider_did"]:
        principal, other = a["provider_principal_did"], a["requester_did"]
    else:
        raise ValueError("not_a_party")
    return _issue(
        issuer,
        principal,
        other,
        {
            "profile": PROFILE,
            "kind": "dispute",
            "task_id": a["task_id"],
            "agreement": chain_link(agreement),
            "target": target,
            "evidence_digests": snapshot(evidence_digests),
        },
        "Disputed a task exchange record.",
        grant_id=grant_id,
        previous_receipt_hash=previous_receipt_hash,
        issued_at=issued_at,
    )


def export_bundle(
    agreement: dict[str, Any],
    *,
    deliveries: Sequence[dict[str, Any]] = (),
    decisions: Sequence[dict[str, Any]] = (),
    disputes: Sequence[dict[str, Any]] = (),
    grants: Sequence[dict[str, Any]] = (),
    foreign_receipts: Sequence[dict[str, Any]] = (),
) -> dict[str, Any]:
    return cast(
        dict[str, Any],
        snapshot(
            {
                "format": BUNDLE,
                "agreement": agreement,
                "deliveries": list(deliveries),
                "decisions": list(decisions),
                "disputes": list(disputes),
                "grants": list(grants),
                **({"foreign_receipts": list(foreign_receipts)} if foreign_receipts else {}),
            },
            allow_floats=True,
        ),
    )


@dataclass(frozen=True)
class ExchangeResult:
    ok: bool
    accepted: bool
    state: str
    reason: str
    checks: dict[str, str] = field(default_factory=dict)
    agreement: str | None = None
    delivery: str | None = None


class _Invalid(ValueError):
    pass


def _need(condition: bool, reason: str) -> None:
    if not condition:
        raise _Invalid(reason)


def verify_exchange(
    bundle: Any,
    *,
    expected_agreement: str | None = None,
    expected_delivery: str | None = None,
    artifacts: Mapping[str, bytes] | None = None,
    grants: Mapping[str, dict[str, Any]] | None = None,
    revocations: Sequence[dict[str, Any]] = (),
    now: datetime | None = None,
    foreign_keys: KeyBindings | None = None,
    foreign_grant_resolver: GrantResolver | None = None,
    require_foreign_authority: bool = False,
    **verification: Any,
) -> ExchangeResult:
    """Verify supplied evidence only; no network, key enrollment, or validator execution."""
    checks = {
        "signatures": "not_checked",
        "authority": "not_checked",
        "artifacts": "not_checked",
        "criteria": "not_checked",
        "policy": "not_checked",
        "revocations": "held_only",
        "time": "live_window" if now is not None else "issuer_asserted",
    }
    try:
        _need(isinstance(require_foreign_authority, bool), "invalid_foreign_policy")
        allowed = {"pq_policy", "pq_key_resolver", "pq_binding_store"}
        _need(not (verification.keys() - allowed), "unsupported_verification_option")
        b = (
            loads(bundle, allow_floats=True)
            if isinstance(bundle, str | bytes)
            else snapshot(bundle, allow_floats=True)
        )
        _need(isinstance(b, dict), "invalid_bundle")
        _need(
            set(b) - {"foreign_receipts"}
            == {"format", "agreement", "deliveries", "decisions", "disputes", "grants"},
            "invalid_bundle",
        )
        _need(b["format"] == BUNDLE, "unsupported_bundle")
        for key in ("deliveries", "decisions", "disputes", "grants"):
            _need(isinstance(b[key], list) and len(b[key]) <= 64, "bundle_limit")
        foreign = b.get("foreign_receipts", [])
        _need(isinstance(foreign, list) and len(foreign) <= 64, "bundle_limit")
        foreign_index: dict[str, Any] = {}
        for entry in foreign:
            ref = reference(entry)
            _need(ref["digest"] not in foreign_index, "duplicate_foreign_receipt")
            foreign_index[ref["digest"]] = entry
        used_foreign: set[str] = set()
        foreign_authority: list[str] = []
        held = dict(grants or {})
        seen_grants: set[str] = set()
        for grant in b["grants"]:
            _need(
                isinstance(grant, dict) and isinstance(grant.get("receipt_id"), str),
                "invalid_grant",
            )
            rid = grant["receipt_id"]
            _need(rid not in seen_grants, "duplicate_grant")
            seen_grants.add(rid)
            held.setdefault(rid, grant)
            selected_grant = held[rid]
            _need(
                verify_receipt(selected_grant, **verification).ok
                and selected_grant["action"]["category"] == "authority_granted"
                and selected_grant["action"]["outcome"] == "completed"
                and selected_grant["issuer_did"] == selected_grant["principal_did"],
                "invalid_grant",
            )
        options = {
            "grants": held,
            "revocations": list(revocations),
            "accept_versions": ("arp/0.2",),
            "mode": "strict",
            **verification,
        }
        a_receipt = b["agreement"]
        records = [a_receipt, *b["deliveries"], *b["decisions"], *b["disputes"]]
        ids: dict[tuple[str, str], str] = {}
        for r in records:
            payload(r)
            result = verify_receipt(r, **options)
            _need(result.ok, f"receipt_{result.stage}")
            _need(
                r["issuer_did"] == r["principal_did"]
                or bool(r["action"].get("granted_by_receipt_id")),
                "missing_grant",
            )
            gid = r["action"].get("granted_by_receipt_id")
            if gid:
                grant = held[gid]
                _need(
                    rfc3339(grant["issued_at"])
                    <= rfc3339(r["issued_at"])
                    < rfc3339(grant["action"]["machine_payload"]["grant_expires_at"]),
                    "grant_time_order",
                )
            record_key = (r["issuer_did"], r["receipt_id"])
            h = chain_link(r)
            _need(record_key not in ids or ids[record_key] == h, "receipt_conflict")
            ids[record_key] = h
        checks.update(signatures="verified", authority="valid_at_claimed_time")
        a = payload(a_receipt)
        _need(a["kind"] == "agreement", "wrong_agreement_kind")
        ah = chain_link(a_receipt)
        _need(
            a["requester_did"] == a_receipt["issuer_did"]
            and a["requester_principal_did"] == a_receipt["principal_did"]
            and a["provider_did"] == a_receipt["action"].get("counterparty_did")
            and a["provider_did"] != a["requester_did"],
            "agreement_parties",
        )
        _need(a["policy"] == POLICY, "unsupported_policy")
        criteria = {c["id"]: c for c in a["criteria"]}
        _need(len(criteria) == len(a["criteria"]), "duplicate_criterion")
        _need(criteria_digest(a["criteria"]) == a["criteria_digest"], "criteria_mismatch")
        _need(is_corroborated(a_receipt), "agreement_unconfirmed")
        deadline = rfc3339(a["deadline"]) if "deadline" in a else None
        by_revision: dict[int, tuple[dict[str, Any], dict[str, Any]]] = {}
        by_hash: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
        for r in b["deliveries"]:
            d = payload(r)
            _need(
                d["kind"] == "delivery"
                and d["agreement"] == ah
                and d["task_id"] == a["task_id"]
                and d["criteria_digest"] == a["criteria_digest"],
                "delivery_binding",
            )
            _need(
                r["issuer_did"] == a["provider_did"]
                and r["principal_did"] == a["provider_principal_did"]
                and r["action"].get("counterparty_did") == a["requester_did"],
                "delivery_parties",
            )
            _need(rfc3339(r["issued_at"]) >= rfc3339(a_receipt["issued_at"]), "delivery_time_order")
            if deadline is not None:
                _need(rfc3339(r["issued_at"]) <= deadline, "delivery_deadline")
            _need(
                len({f["id"] for f in d["artifacts"]}) == len(d["artifacts"]), "duplicate_artifact"
            )
            h, rev = chain_link(r), d["revision"]
            _need(
                rev not in by_revision or chain_link(by_revision[rev][0]) == h, "delivery_conflict"
            )
            by_revision[rev], by_hash[h] = (r, d), (r, d)
            for ref in d.get("external_receipts", []):
                _need(ref["digest"] in foreign_index, "foreign_evidence_missing")
                external = verify_external(
                    foreign_index[ref["digest"]],
                    keys=foreign_keys or {},
                    expected=ref,
                    grant_resolver=foreign_grant_resolver,
                    require_authority=require_foreign_authority,
                )
                _need(external.ok, "foreign_" + external.reason)
                used_foreign.add(ref["digest"])
                foreign_authority.append(external.authority)
        _need(used_foreign == foreign_index.keys(), "unreferenced_foreign_receipt")
        _need(not require_foreign_authority or bool(used_foreign), "foreign_evidence_required")
        if used_foreign:
            checks["foreign"] = "schema_and_signatures_verified"
            checks["foreign_authority"] = (
                "valid_at_claimed_time"
                if all(x == "valid_at_claimed_time" for x in foreign_authority)
                else "not_fully_checked"
            )
        previous: str | None = None
        for rev in sorted(by_revision):
            r, d = by_revision[rev]
            _need(rev == 1 + sorted(by_revision).index(rev), "revision_gap")
            _need(d.get("previous_delivery") == previous, "revision_link")
            previous = chain_link(r)
        decisions: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
        for r in b["decisions"]:
            d = payload(r)
            _need(
                d["kind"] == "decision"
                and d["agreement"] == ah
                and d["task_id"] == a["task_id"]
                and d["delivery"] in by_hash,
                "decision_binding",
            )
            _need(
                r["issuer_did"] == a["decision_did"]
                and r["principal_did"] == a["requester_principal_did"]
                and r["action"].get("counterparty_did") == a["provider_did"],
                "decision_parties",
            )
            _need(
                rfc3339(r["issued_at"]) >= rfc3339(by_hash[d["delivery"]][0]["issued_at"]),
                "decision_time_order",
            )
            linked = by_hash[d["delivery"]][1]
            art_ids = {f["id"] for f in linked["artifacts"]}
            art_hashes = {f["digest"] for f in linked["artifacts"]}
            accepted = set(d["accepted_artifacts"])
            _need(
                len(accepted) == len(d["accepted_artifacts"]) and accepted <= art_ids,
                "invalid_accepted_artifacts",
            )
            results = {v["criterion_id"]: v for v in d["results"]}
            _need(
                len(results) == len(d["results"]) and results.keys() == criteria.keys(),
                "criterion_results_mismatch",
            )
            for result in results.values():
                _need(set(result["evidence_digests"]) <= art_hashes, "unknown_result_evidence")
                _need(
                    result["status"] != "pass" or bool(result["evidence_digests"]),
                    "missing_result_evidence",
                )
            if d["decision"] == "accepted":
                _need(
                    accepted == art_ids
                    and all(
                        not c["required"] or results[k]["status"] == "pass"
                        for k, c in criteria.items()
                    ),
                    "acceptance_contradiction",
                )
            elif d["decision"] == "partially_accepted":
                _need(bool(accepted), "empty_partial_acceptance")
            else:
                _need(not accepted, "rejection_contradiction")
            key = d["delivery"]
            _need(
                key not in decisions or chain_link(decisions[key][0]) == chain_link(r),
                "decision_conflict",
            )
            decisions[key] = (r, d)
        targets = {ah, *by_hash, *(chain_link(r) for r, _ in decisions.values())}
        target_times = {chain_link(r): rfc3339(r["issued_at"]) for r in records}
        for r in b["disputes"]:
            d = payload(r)
            _need(
                d["kind"] == "dispute"
                and d["agreement"] == ah
                and d["task_id"] == a["task_id"]
                and d["target"] in targets,
                "dispute_binding",
            )
            _need(rfc3339(r["issued_at"]) >= target_times[d["target"]], "dispute_time_order")
            parties = {
                a["requester_did"]: (a["requester_principal_did"], a["provider_did"]),
                a["provider_did"]: (a["provider_principal_did"], a["requester_did"]),
            }
            _need(
                parties.get(r["issuer_did"])
                == (r["principal_did"], r["action"].get("counterparty_did")),
                "dispute_parties",
            )
        if expected_agreement != ah:
            checks["policy"] = "unresolved"
            return ExchangeResult(True, False, "untrusted", "agreement_not_pinned", checks, ah)
        if not by_hash:
            if now is not None:
                _need(verify_freshness(a_receipt, now=now).ok, "receipt_freshness")
            # Rule 8: a supplied dispute makes the exchange disputed, delivered or not.
            state = "disputed" if b["disputes"] else "agreed"
            return ExchangeResult(True, False, state, "no_delivery", checks, ah)
        # A held delivery pin prevents a supplied subset silently selecting an older revision.
        if expected_delivery is None or expected_delivery not in by_hash:
            checks["policy"] = "unresolved"
            return ExchangeResult(True, False, "untrusted", "delivery_not_pinned", checks, ah)
        _, selected = by_hash[expected_delivery]
        checks["artifacts"] = "verified"
        for f in selected["artifacts"]:
            data = (artifacts or {}).get(f["digest"])
            if data is None:
                checks["artifacts"] = "missing"
                break
            if not isinstance(data, bytes) or len(data) != f["size"] or digest(data) != f["digest"]:
                checks["artifacts"] = "mismatch"
                break
        chosen = decisions.get(expected_delivery)
        if now is not None:
            live_record = chosen[0] if chosen else by_hash[expected_delivery][0]
            _need(verify_freshness(live_record, now=now).ok, "receipt_freshness")
            checks["time"] = "live_decision_window" if chosen else "live_delivery_window"
        state = chosen[1]["decision"] if chosen else "delivered"
        checks["criteria"] = "attested" if chosen else "not_checked"
        if b["disputes"]:
            state = "disputed"
        is_accepted = state == "accepted" and checks["artifacts"] == "verified"
        checks["policy"] = "satisfied" if is_accepted else "unsatisfied"
        return ExchangeResult(True, is_accepted, state, "verified", checks, ah, expected_delivery)
    except (
        _Invalid,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        OverflowError,
        RecursionError,
    ) as exc:
        # Keep errors stable and free of receipt contents: a code this module or
        # a helper raises is reported, free text from a parser underneath is not.
        reason = reason_code(exc, "malformed_exchange")
        return ExchangeResult(False, False, "invalid", reason, checks)
