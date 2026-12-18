"""Rebuild public test vectors with deliberately public fixture signing seeds."""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
from typing import Any

from sm_arp_task.interop.agent_receipts import canonical as foreign_canonical
from sm_arp_task.interop.agent_receipts import reference
from sm_arp_task.task_acceptance import EXTENSION

from sm_arp import Identity, canonical_bytes, chain_link

ROOT = Path(__file__).resolve().parents[1]
VECTORS: list[dict[str, Any]] = []
REQUESTER, PROVIDER, FOREIGN = (Identity.from_seed(c * 32) for c in (b"r", b"p", b"f"))


def add(
    name: str, operation: str, value: Any, context: dict[str, Any], expected: dict[str, Any]
) -> None:
    VECTORS.append(
        {
            "id": name,
            "request": {"operation": operation, "input": value, "context": context},
            "expected": {"result": expected},
        }
    )


def resign(r: dict[str, Any], signer: Identity) -> None:
    r["signature"] = base64.b64encode(
        signer.sign(canonical_bytes(r, include_signature=False))
    ).decode()


def foreign_sign(r: dict[str, Any]) -> None:
    r["proof"]["proofValue"] = "u" + base64.urlsafe_b64encode(
        FOREIGN.sign(foreign_canonical(r, include_proof=False))
    ).decode().rstrip("=")


def cross_sdk(base: dict[str, Any]) -> None:
    """Cases two implementations answered differently, or both against the profile."""
    agreement = base["bundle"]["agreement"]
    at = agreement["issued_at"]

    def fresh() -> tuple[dict[str, Any], dict[str, Any]]:
        return copy.deepcopy(base["bundle"]), copy.deepcopy(base["context"])

    # Profile rule 8: a supplied dispute makes the exchange disputed, delivered or not.
    b, c = fresh()
    b["deliveries"], b["decisions"] = [], []
    pinned = {"expected_agreement": c["expected_agreement"]}
    add(
        "cross-sdk/agreed-no-delivery",
        "task.verify",
        copy.deepcopy(b),
        pinned,
        {"ok": True, "accepted": False, "state": "agreed"},
    )
    dispute = {
        "version": "arp/0.2",
        "receipt_id": "00000000-0000-4000-8000-000000000002",
        "issuer_did": PROVIDER.did,
        "principal_did": PROVIDER.did,
        "issued_at": at,
        "action": {
            "category": "attestation_issued",
            "human_summary": "Disputed a task exchange record.",
            "outcome": "completed",
            "counterparty_did": REQUESTER.did,
        },
        "extensions": {
            EXTENSION: {
                "profile": "task-acceptance/0.1",
                "kind": "dispute",
                "task_id": agreement["extensions"][EXTENSION]["task_id"],
                "agreement": c["expected_agreement"],
                "target": c["expected_agreement"],
                "evidence_digests": [c["expected_agreement"]],
            }
        },
    }
    resign(dispute, PROVIDER)
    b["disputes"] = [dispute]
    add(
        "cross-sdk/dispute-before-delivery",
        "task.verify",
        b,
        pinned,
        {"ok": True, "accepted": False, "state": "disputed"},
    )

    # A post-quantum member is judged by presence. An implementation with no
    # post-quantum backend must refuse it; one with a backend refuses these as
    # malformed.
    for name, member in [("null", None), ("zero", 0), ("false", False), ("empty-string", "")]:
        b, c = fresh()
        b["deliveries"][0]["extensions"]["stellarminds.ai.hybrid_signatures"] = member
        resign(b["deliveries"][0], PROVIDER)
        add("cross-sdk/pq-member-" + name, "task.verify", b, c, {"ok": False, "accepted": False})

    # A carried grant no record relies on is a well-formed receipt whatever its
    # expiry text says. The same text on a grant a record relies on authorizes nothing.
    def spare_grant(expiry: str) -> dict[str, Any]:
        grant = {
            "version": "arp/0.2",
            "receipt_id": "00000000-0000-4000-8000-000000000003",
            "issuer_did": PROVIDER.did,
            "principal_did": PROVIDER.did,
            "issued_at": at,
            "action": {
                "category": "authority_granted",
                "human_summary": "A grant no record names.",
                "outcome": "completed",
                "machine_payload": {
                    "granted_to_did": REQUESTER.did,
                    "granted_scope": ["message_sent"],
                    "grant_expires_at": expiry,
                },
            },
        }
        resign(grant, PROVIDER)
        return grant

    for name, expiry in [("no-such-date", "2027-02-29T00:00:00Z"), ("not-a-time", "soon")]:
        b, c = fresh()
        b["grants"].append(spare_grant(expiry))
        add("cross-sdk/unused-grant-" + name, "task.verify", b, c, {"ok": True, "accepted": True})
        b, c = fresh()
        b["grants"][0]["action"]["machine_payload"]["grant_expires_at"] = expiry
        resign(b["grants"][0], REQUESTER)
        add("cross-sdk/relied-grant-" + name, "task.verify", b, c, {"ok": False, "accepted": False})

    # An instant is a UTC instant in years 0001-9999. Written with an offset that
    # carries it past either end, it is no time: on a grant it authorizes nothing,
    # and on a revocation it counts as earlier than the action.
    for name, stamp in [
        ("past-year-9999", "9999-12-31T23:59:59-01:00"),
        ("before-year-1", "0001-01-01T00:00:00+01:00"),
    ]:
        b, c = fresh()
        b["grants"][0]["action"]["machine_payload"]["grant_expires_at"] = stamp
        resign(b["grants"][0], REQUESTER)
        add("cross-sdk/grant-expiry-" + name, "task.verify", b, c, {"ok": False, "accepted": False})
        b, c = fresh()
        revocation = {
            "version": "arp/0.2",
            "receipt_id": "00000000-0000-4000-8000-000000000004",
            "issuer_did": REQUESTER.did,
            "principal_did": REQUESTER.did,
            "issued_at": stamp,
            "action": {
                "category": "authority_revoked",
                "human_summary": "Revoke task grant.",
                "outcome": "completed",
                "machine_payload": {"revokes_receipt_id": b["grants"][0]["receipt_id"]},
            },
        }
        resign(revocation, REQUESTER)
        c["revocations"] = [revocation]
        add("cross-sdk/revocation-" + name, "task.verify", b, c, {"ok": False, "accepted": False})

    # JCS leaves U+2028, U+2029 and U+0085 unescaped, so a reply may carry them
    # raw. A harness that splits replies on anything but a line feed miscounts here.
    add(
        "canonical/line-separators",
        "canonicalize",
        {"text": "a\u2028b\u2029c\u0085d"},
        {},
        {"canonical": '{"text":"a\u2028b\u2029c\u0085d"}'},
    )
    # `receipt.hash` takes a receipt object. Anything else is a bad request, not
    # the hash of whatever was sent.
    for name, value in [("array", []), ("string", ""), ("number", 0), ("null", None)]:
        VECTORS.append(
            {
                "id": "hash/not-a-receipt-" + name,
                "request": {"operation": "receipt.hash", "input": value, "context": {}},
                "expected": {"error": "invalid_request"},
            }
        )


def main() -> None:
    VECTORS.clear()
    for path in sorted((ROOT / "vectors/task-acceptance/0.1").glob("*.json")):
        v = json.loads(path.read_text())
        add("task/" + v["id"], "task.verify", v["bundle"], v["context"], v["expected"])
    base = json.loads((ROOT / "vectors/task-acceptance/0.1/accepted.json").read_text())
    for mutation in [
        "no-pins",
        "no-delivery-pin",
        "wrong-artifact",
        "stale",
        "future",
        "unknown-option",
        "duplicate-grant",
        "unconfirmed",
        "decision-missing",
        "partial",
        "rejected",
        "bad-provider",
        "wrong-principal",
        "wrong-criteria",
        "revision-gap",
        "bad-previous",
        "duplicate-artifact",
        "duplicate-result",
        "missing-result",
        "unknown-evidence",
        "empty-pass",
        "contradictory-accept",
        "unknown-policy",
        "unknown-profile",
        "bad-calendar",
        "newline-id",
        "wrong-task",
        "grant-substitution",
        "grant-expiry",
        "grant-scope",
        "grant-beneficiary",
        "grant-principal",
        "grant-pending",
        "required-foreign-missing",
        "noncanonical-signature",
        "unsafe-number",
    ]:
        b, c = copy.deepcopy(base["bundle"]), copy.deepcopy(base["context"])
        expected: dict[str, Any] = {"ok": False, "accepted": False}
        d, decision, grant = b["deliveries"][0], b["decisions"][0], b["grants"][0]
        p, q = d["extensions"][EXTENSION], decision["extensions"][EXTENSION]
        if mutation == "no-pins":
            c = {}
            expected = {"ok": True, "accepted": False, "state": "untrusted"}
        elif mutation == "no-delivery-pin":
            c.pop("expected_delivery")
            expected = {"ok": True, "accepted": False, "state": "untrusted"}
        elif mutation == "wrong-artifact":
            c["artifacts"] = dict.fromkeys(c["artifacts"], "d3Jvbmc=")
            expected = {"ok": True, "accepted": False, "checks": {"artifacts": "mismatch"}}
        elif mutation in ("stale", "future"):
            c["now"] = "2026-12-12T00:00:00Z" if mutation == "stale" else "2026-12-10T00:00:00Z"
        elif mutation == "unknown-option":
            c["mode"] = "tolerant"
        elif mutation == "duplicate-grant":
            b["grants"].append(copy.deepcopy(grant))
        elif mutation == "unconfirmed":
            b["agreement"].pop("evidence")
        elif mutation == "decision-missing":
            b["decisions"] = []
            expected = {"ok": True, "accepted": False, "state": "delivered"}
        elif mutation in ("partial", "rejected"):
            q["decision"] = "partially_accepted" if mutation == "partial" else "rejected"
            if mutation == "rejected":
                q["accepted_artifacts"] = []
            resign(decision, REQUESTER)
            expected = {"ok": True, "accepted": False, "state": q["decision"]}
        elif mutation == "bad-provider":
            d["issuer_did"] = REQUESTER.did
            resign(d, REQUESTER)
        elif mutation == "wrong-principal":
            d["principal_did"] = REQUESTER.did
            resign(d, PROVIDER)
        elif mutation == "wrong-criteria":
            p["criteria_digest"] = "sha256:" + "0" * 64
            resign(d, PROVIDER)
        elif mutation == "revision-gap":
            p["revision"] = 2
            resign(d, PROVIDER)
        elif mutation == "bad-previous":
            p["previous_delivery"] = "sha256:" + "0" * 64
            resign(d, PROVIDER)
        elif mutation == "duplicate-artifact":
            p["artifacts"].append(copy.deepcopy(p["artifacts"][0]))
            resign(d, PROVIDER)
        elif mutation == "duplicate-result":
            q["results"].append(copy.deepcopy(q["results"][0]))
            resign(decision, REQUESTER)
        elif mutation == "missing-result":
            q["results"][0]["criterion_id"] = "not-agreed"
            resign(decision, REQUESTER)
        elif mutation == "unknown-evidence":
            q["results"][0]["evidence_digests"] = ["sha256:" + "0" * 64]
            resign(decision, REQUESTER)
        elif mutation == "empty-pass":
            q["results"][0]["evidence_digests"] = []
            resign(decision, REQUESTER)
        elif mutation == "contradictory-accept":
            q["results"][0]["status"] = "fail"
            resign(decision, REQUESTER)
        elif mutation == "unknown-policy":
            b["agreement"]["extensions"][EXTENSION]["policy"] = "accept-anything/1"
        elif mutation == "unknown-profile":
            p["profile"] = "task-acceptance/999"
            resign(d, PROVIDER)
        elif mutation == "bad-calendar":
            decision["issued_at"] = "2026-02-30T00:00:00Z"
            resign(decision, REQUESTER)
        elif mutation == "newline-id":
            d["receipt_id"] += "\n"
            resign(d, PROVIDER)
        elif mutation == "wrong-task":
            p["task_id"] = "another-task"
            resign(d, PROVIDER)
        elif mutation.startswith("grant-"):
            mp = grant["action"]["machine_payload"]
            if mutation == "grant-substitution":
                c["grants"] = {grant["receipt_id"]: {}}
            elif mutation == "grant-expiry":
                mp["grant_expires_at"] = b["agreement"]["issued_at"]
            elif mutation == "grant-scope":
                mp["granted_scope"] = ["data_shared"]
            elif mutation == "grant-beneficiary":
                mp["granted_to_did"] = PROVIDER.did
            elif mutation == "grant-principal":
                grant["issuer_did"] = PROVIDER.did
            elif mutation == "grant-pending":
                grant["action"]["outcome"] = "pending"
            resign(grant, PROVIDER if mutation == "grant-principal" else REQUESTER)
        elif mutation == "required-foreign-missing":
            c["require_foreign_authority"] = True
        elif mutation == "noncanonical-signature":
            signature = d["signature"]
            alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
            d["signature"] = signature[:-3] + alphabet[alphabet.index(signature[-3]) + 1] + "=="
        elif mutation == "unsafe-number":
            p["artifacts"][0]["size"] = 9007199254740992
        add(
            "task/" + mutation,
            "task.verify",
            json.dumps(b) if mutation == "unsafe-number" else b,
            c,
            expected,
        )
    for name, value in [
        ("duplicate", '{"format":1,"format":2}'),
        ("deep", "[" * 26 + "0" + "]" * 26),
        ("surrogate", '"\\ud800"'),
        ("nan", '{"n":NaN}'),
        ("trailing", "{}{}"),
    ]:
        add("json/" + name, "task.verify", value, {}, {"ok": False, "accepted": False})
    for value in [
        {"z": "é", "a": "\n", "😀": 1, "\ufffd": 2},
        {"n": 1.0, "small": 1e-7},
        {"__proto__": {"admin": True}},
    ]:
        # Expected JCS strings are explicitly fixed, not obtained from either verifier.
        expected_strings = [
            '{"a":"\\n","z":"é","😀":1,"�":2}',
            '{"n":1,"small":1e-7}',
            '{"__proto__":{"admin":true}}',
        ]
        index = sum(v["id"].startswith("canonical/") for v in VECTORS)
        add(f"canonical/{index}", "canonicalize", value, {}, {"canonical": expected_strings[index]})
    add(
        "hash/detached-witness",
        "receipt.hash",
        base["bundle"]["agreement"],
        {},
        {"digest": base["context"]["expected_agreement"]},
    )
    fv = json.loads((ROOT / "vectors/agent-receipts/0.7.0/upstream-python.json").read_text())
    fr = fv["receipt"]
    keys = [
        {
            "issuer": fr["issuer"]["id"],
            "method": fr["proof"]["verificationMethod"],
            "key": fv["public_key"],
        }
    ]
    add(
        "foreign/upstream-python",
        "foreign.verify",
        fr,
        {"foreign_keys": keys},
        {"ok": True, "signature": "verified", "authority": "not_checked", "chain": "not_checked"},
    )
    for mutation in [
        "fractional-revocation-payload",
        "lowercase-future-revocation",
        "honor-revocation",
        "future-revocation",
        "forged-revocation",
        "fractional-grant-payload",
    ]:
        b, c = copy.deepcopy(base["bundle"]), copy.deepcopy(base["context"])
        if mutation == "fractional-grant-payload":
            b["grants"][0]["action"]["machine_payload"]["note_weight"] = 0.5
            resign(b["grants"][0], REQUESTER)
        else:
            rev = {
                "version": "arp/0.2",
                "receipt_id": "00000000-0000-4000-8000-000000000001",
                "issuer_did": REQUESTER.did,
                "principal_did": REQUESTER.did,
                "issued_at": "2026-12-10T00:00:00Z",
                "action": {
                    "category": "authority_revoked",
                    "human_summary": "Revoke task grant.",
                    "outcome": "completed",
                    "machine_payload": {"revokes_receipt_id": b["grants"][0]["receipt_id"]},
                },
            }
            if mutation == "fractional-revocation-payload":
                rev["action"]["machine_payload"]["note_weight"] = 0.5
            elif mutation == "lowercase-future-revocation":
                rev["issued_at"] = "2026-12-12t00:00:00z"
            elif mutation == "future-revocation":
                rev["issued_at"] = "2026-12-12T00:00:00Z"
            resign(rev, PROVIDER if mutation == "forged-revocation" else REQUESTER)
            c["revocations"] = [rev]
        accepted = mutation in (
            "future-revocation",
            "forged-revocation",
            "fractional-grant-payload",
        )
        add("second-pass/" + mutation, "task.verify", b, c, {"ok": accepted, "accepted": accepted})
    for mutation in [
        "grant-in-future",
        "decision-in-past",
        "delivery-in-past",
        "expiry-lowercase",
        "null-foreign-policy",
        "microsecond-expiry",
    ]:
        b, c = copy.deepcopy(base["bundle"]), copy.deepcopy(base["context"])
        if mutation == "grant-in-future":
            b["grants"][0]["issued_at"] = "2026-12-12T00:00:00Z"
            resign(b["grants"][0], REQUESTER)
        elif mutation == "decision-in-past":
            b["decisions"][0]["issued_at"] = "2026-12-10T00:00:00Z"
            resign(b["decisions"][0], REQUESTER)
        elif mutation == "delivery-in-past":
            d = b["deliveries"][0]
            d["issued_at"] = "2026-12-10T00:00:00Z"
            resign(d, PROVIDER)
            c["expected_delivery"] = chain_link(d)
            b["decisions"][0]["extensions"][EXTENSION]["delivery"] = chain_link(d)
            resign(b["decisions"][0], REQUESTER)
        elif mutation in ("expiry-lowercase", "microsecond-expiry"):
            b["grants"][0]["action"]["machine_payload"]["grant_expires_at"] = (
                "2027-01-01t00:00:00z"
                if mutation == "expiry-lowercase"
                else "2026-12-11T00:00:00.000001Z"
            )
            resign(b["grants"][0], REQUESTER)
        elif mutation == "null-foreign-policy":
            c["require_foreign_authority"] = None
        add(
            "second-pass/" + mutation,
            "task.verify",
            b,
            c,
            {"ok": mutation == "microsecond-expiry", "accepted": mutation == "microsecond-expiry"},
        )
    for mutation in ["invalid-offset", "null-authority", "null-skew"]:
        r, c = copy.deepcopy(fr), {"foreign_keys": keys}
        if mutation == "invalid-offset":
            r["issuanceDate"] = "2026-12-11T00:00:00+01:60"
            foreign_sign(r)
        elif mutation == "null-authority":
            c["require_authority"] = None
        elif mutation == "null-skew":
            c["clock_skew_ms"] = None
        add("second-pass/" + mutation, "foreign.verify", r, c, {"ok": False})
    for mutation in [
        "accepted",
        "delivered",
        "missing-key",
        "proof-substitution",
        "missing-evidence",
    ]:
        b, c = copy.deepcopy(base["bundle"]), copy.deepcopy(base["context"])
        b["foreign_receipts"] = [copy.deepcopy(fr)]
        d = b["deliveries"][0]
        d["extensions"][EXTENSION]["external_receipts"] = [reference(fr)]
        resign(d, PROVIDER)
        b["decisions"][0]["extensions"][EXTENSION]["delivery"] = chain_link(d)
        resign(b["decisions"][0], REQUESTER)
        c["expected_delivery"] = chain_link(d)
        c["foreign_keys"] = keys
        if mutation == "delivered":
            b["decisions"] = []
        elif mutation == "missing-key":
            c.pop("foreign_keys")
        elif mutation == "proof-substitution":
            b["foreign_receipts"][0]["proof"]["created"] = "2026-12-12T00:00:00Z"
        elif mutation == "missing-evidence":
            b.pop("foreign_receipts")
        expected = {"ok": mutation in ("accepted", "delivered"), "accepted": mutation == "accepted"}
        if mutation in ("accepted", "delivered"):
            expected["state"] = mutation
        add("linked-foreign/" + mutation, "task.verify", b, c, expected)
    for mutation in [
        "version",
        "context",
        "body",
        "signature",
        "key",
        "method",
        "timestamp",
        "bad-date",
        "newline-id",
        "required-authority",
    ]:
        r = copy.deepcopy(fr)
        c = {"foreign_keys": copy.deepcopy(keys)}
        if mutation == "version":
            r["version"] = "0.6.0"
        elif mutation == "context":
            r["@context"].append("https://evil.example/context")
        elif mutation == "body":
            r["credentialSubject"]["outcome"]["status"] = "failure"
        elif mutation == "signature":
            r["proof"]["proofValue"] = "u" + "A" * 86
        elif mutation == "key":
            c["foreign_keys"] = []
        elif mutation == "method":
            r["proof"]["verificationMethod"] += "-other"
        elif mutation == "timestamp":
            r["credentialSubject"]["action"]["trusted_timestamp"] = "AAAA"
            foreign_sign(r)
        elif mutation == "bad-date":
            r["issuanceDate"] = "2026-02-30T00:00:00Z"
            foreign_sign(r)
        elif mutation == "newline-id":
            r["id"] += "\n"
            foreign_sign(r)
        elif mutation == "required-authority":
            c["require_authority"] = True
        add("foreign/" + mutation, "foreign.verify", r, c, {"ok": False})
    for mutation in [
        "valid",
        "wrong-subject",
        "scope",
        "expired",
        "future",
        "unknown",
        "revoked",
        "skew-boundary",
        "start-inclusive",
        "end-exclusive",
        "malformed",
    ]:
        r = copy.deepcopy(fr)
        s = r["credentialSubject"]
        s["action"]["risk_level"] = "high"
        s["authorization"] = {
            "grant_ref": "grant-1",
            "scopes": ["read"],
            "granted_at": r["issuanceDate"],
        }
        foreign_sign(r)
        g = {
            "subject": s["principal"]["id"],
            "issuer": "https://auth.example",
            "scopes": ["read"],
            "valid_from": "2026-12-10T00:00:00Z",
            "expires_at": "2026-12-12T00:00:00Z",
            "revocation": "not_revoked",
        }
        c = {
            "foreign_keys": keys,
            "foreign_grants": [
                {"reference": "grant-1", "principal": s["principal"]["id"], "grant": g}
            ],
        }
        if mutation == "wrong-subject":
            g["subject"] = "other"
        elif mutation == "scope":
            g["scopes"] = ["write"]
        elif mutation in ("expired", "end-exclusive"):
            g["expires_at"] = r["issuanceDate"]
        elif mutation == "future":
            g["valid_from"] = "2026-12-11T00:00:01Z"
        elif mutation == "unknown":
            g["revocation"] = "unknown"
        elif mutation == "revoked":
            g["revocation"], g["revoked_at"] = "revoked", r["issuanceDate"]
        elif mutation in ("start-inclusive", "skew-boundary"):
            g["valid_from"] = r["issuanceDate"]
            if mutation == "skew-boundary":
                c["clock_skew_ms"] = 1
        elif mutation == "malformed":
            g.pop("valid_from")
        add(
            "foreign/grant-" + mutation,
            "foreign.verify",
            r,
            c,
            {"ok": mutation in ("valid", "start-inclusive")},
        )
    cross_sdk(base)
    (ROOT / "interop/vectors.json").write_text(
        json.dumps(
            {"contract": "arp.interop-runner/0.1", "vectors": VECTORS}, indent=2, ensure_ascii=False
        )
        + "\n"
    )


if __name__ == "__main__":
    main()
