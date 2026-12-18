"""Generate deterministic Python-signed evaluator cases for both SDKs."""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
from typing import Any

import jcs
from sm_arp_task.task_acceptance import digest
from sm_arp_task.task_evaluator import (
    POLICY_FORMAT,
    evaluator_policy_digest,
    issue_evaluation,
    verify_evaluations,
)

from sm_arp import Identity

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "vectors/task-acceptance/0.1/accepted.json"
OUTPUT = ROOT / "vectors/task-evaluation/0.1/python-signed.json"
EVALUATOR = Identity.from_seed(b"e" * 32)
OTHER = Identity.from_seed(b"x" * 32)
AS_OF = "2026-12-11T01:00:00Z"


def respelled(signature: str) -> str:
    """The same 64 bytes in base64 with a non-zero unused bit: a second spelling."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    return signature[:-3] + alphabet[alphabet.index(signature[-3]) ^ 1] + "=="


def generate() -> dict[str, Any]:
    base = json.loads(SOURCE.read_text())
    bundle = base["bundle"]
    artifact_digest = next(iter(base["context"]["artifacts"]))
    policy = {
        "format": POLICY_FORMAT,
        "rules": {
            "check-1": {
                "evaluators": [EVALUATOR.did],
                "implementation_digest": digest(b"human-review implementation"),
                "input_digest": digest(b"review instructions"),
                "environment_digest": digest(b"review setting"),
            }
        },
    }
    agreement, delivery = bundle["agreement"], bundle["deliveries"][0]

    def signed(result: str, evidence: list[str], observed_at: str = AS_OF) -> dict[str, Any]:
        return issue_evaluation(
            EVALUATOR,
            agreement,
            delivery,
            policy,
            criterion_id="check-1",
            result=result,
            evidence_digests=evidence,
            observed_at=observed_at,
        )

    passed = signed("pass", [artifact_digest])
    failed = signed("fail", [])
    unchecked = signed("not_checked", [])
    missing = signed("pass", [digest(b"external report")])
    future = signed("pass", [artifact_digest], "2026-12-11T02:00:00Z")

    def changed(field: str, value: Any, *, signer: Identity | None = EVALUATOR) -> dict[str, Any]:
        altered = copy.deepcopy(passed)
        altered[field] = value
        if signer is not None:
            body = {key: item for key, item in altered.items() if key != "signature"}
            altered["signature"] = base64.b64encode(
                signer.sign(b"ARP task evaluation 0.1\x00" + jcs.canonicalize(body))
            ).decode()
        return altered

    cases = [
        {"id": "pass", "evaluations": [passed]},
        {"id": "absent", "evaluations": []},
        {"id": "fail", "evaluations": [failed]},
        {"id": "not-checked", "evaluations": [unchecked]},
        {"id": "missing-evidence", "evaluations": [missing]},
        {"id": "tampered-result", "evaluations": [changed("result", "fail", signer=None)]},
        {"id": "wrong-agreement", "evaluations": [changed("agreement", digest(b"other"))]},
        {"id": "wrong-delivery", "evaluations": [changed("delivery", digest(b"other"))]},
        {
            "id": "wrong-criterion-digest",
            "evaluations": [changed("description_digest", digest(b"other"))],
        },
        {"id": "wrong-artifact", "evaluations": [changed("artifact_digests", [digest(b"other")])]},
        {
            "id": "wrong-implementation",
            "evaluations": [changed("implementation_digest", digest(b"other"))],
        },
        {
            "id": "untrusted-evaluator",
            "evaluations": [changed("evaluator_did", OTHER.did, signer=OTHER)],
        },
        {"id": "stale", "evaluations": [passed], "max_age_seconds": 30},
        {"id": "future", "evaluations": [future]},
        {"id": "conflicting", "evaluations": [passed, failed]},
        {"id": "duplicate", "evaluations": [passed, passed]},
        {
            "id": "wrong-evidence-bytes",
            "evaluations": [passed],
            "evidence": {artifact_digest: "d3Jvbmc="},
        },
        {
            "id": "wrong-policy-pin",
            "evaluations": [passed],
            "trusted_policy_digest": digest(b"other policy"),
        },
        # Cases two SDKs once answered differently.
        {
            "id": "fail-without-held-evidence",
            "evaluations": [signed("fail", [digest(b"evaluator log the caller does not hold")])],
        },
        {
            "id": "wrong-evidence-beside-missing",
            "evaluations": [signed("pass", sorted([artifact_digest, digest(b"external report")]))],
            "evidence": {artifact_digest: "d3Jvbmc="},
        },
        {
            "id": "respelled-signature",
            "evaluations": [{**passed, "signature": respelled(passed["signature"])}],
        },
        {
            "id": "at-future-bound",
            "evaluations": [changed("observed_at", "2026-12-11T01:06:00Z")],
        },
        {
            "id": "future-by-half-millisecond",
            "evaluations": [changed("observed_at", "2026-12-11T01:06:00.0005Z")],
        },
        {
            "id": "time-past-year-9999",
            "evaluations": [changed("observed_at", "9999-12-31T23:59:59-01:00")],
        },
    ]
    from base64 import b64decode
    from datetime import datetime

    context = base["context"]
    artifact_bytes = {key: b64decode(value) for key, value in context["artifacts"].items()}
    policy_hash = evaluator_policy_digest(policy, agreement)
    checked_at = datetime.fromisoformat("2026-12-11T01:01:00+00:00")
    for case in cases:
        result = verify_evaluations(
            bundle,
            case["evaluations"],
            policy,
            trusted_policy_digest=case.get("trusted_policy_digest", policy_hash),
            expected_agreement=context["expected_agreement"],
            expected_delivery=context["expected_delivery"],
            artifacts=artifact_bytes,
            evidence={key: b64decode(value) for key, value in case.get("evidence", {}).items()},
            checked_at=checked_at,
            max_age_seconds=case.get("max_age_seconds", 120),
        )
        case["expected"] = {
            "ok": result.ok,
            "assurance": result.assurance,
            "reason": result.reason,
            "criteria": result.criteria,
        }
    return {
        "format": "arp.task-evaluation-vectors/0.1",
        "bundle_ref": "task-acceptance/0.1/accepted",
        "policy": policy,
        "trusted_policy_digest": policy_hash,
        "context": context,
        "checked_at": "2026-12-11T01:01:00Z",
        "max_age_seconds": 120,
        "cases": cases,
    }


if __name__ == "__main__":
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(generate(), indent=2, ensure_ascii=False) + "\n")
