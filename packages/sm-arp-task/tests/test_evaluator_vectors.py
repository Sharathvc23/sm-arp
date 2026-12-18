"""Frozen evaluator cases are reproducible and still match Python verification."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from pathlib import Path

from sm_arp_task.task_evaluator import verify_evaluations

from interop.generate_evaluator_vectors import generate

ROOT = Path(__file__).resolve().parents[3]


def test_python_signed_evaluator_vectors() -> None:
    vector = json.loads((ROOT / "vectors/task-evaluation/0.1/python-signed.json").read_text())
    assert vector == generate()
    bundle = json.loads((ROOT / "vectors/task-acceptance/0.1/accepted.json").read_text())["bundle"]
    context = vector["context"]
    artifacts = {key: base64.b64decode(value) for key, value in context["artifacts"].items()}
    checked_at = datetime(2026, 12, 11, 1, 1, tzinfo=UTC)
    for case in vector["cases"]:
        result = verify_evaluations(
            bundle,
            case["evaluations"],
            vector["policy"],
            trusted_policy_digest=case.get(
                "trusted_policy_digest", vector["trusted_policy_digest"]
            ),
            expected_agreement=context["expected_agreement"],
            expected_delivery=context["expected_delivery"],
            artifacts=artifacts,
            evidence={
                key: base64.b64decode(value) for key, value in case.get("evidence", {}).items()
            },
            checked_at=checked_at,
            max_age_seconds=case.get("max_age_seconds", vector["max_age_seconds"]),
        )
        assert {
            "ok": result.ok,
            "assurance": result.assurance,
            "reason": result.reason,
            "criteria": result.criteria,
        } == case["expected"], case["id"]
