"""Generate deterministic Python-signed task-status cases for both SDKs."""

from __future__ import annotations

import base64
import copy
import json
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import patch

from sm_arp import Identity, chain_link
from sm_arp.task_acceptance import digest, issue_dispute
from sm_arp.task_status import (
    TaskStatusLog,
    audit_and_witness,
    inclusion_proof,
    merkle_root,
    verify_task_status,
)

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "vectors/task-acceptance/0.1/accepted.json"
OUTPUT = ROOT / "vectors/task-status/0.1/python-signed.json"
LOG = Identity.from_seed(b"l" * 32)
MONITOR = Identity.from_seed(b"m" * 32)
OTHER = Identity.from_seed(b"x" * 32)
PROVIDER = Identity.from_seed(b"p" * 32)
AS_OF = "2026-12-11T01:00:00Z"
CHECKED_AT = datetime(2026, 12, 11, 1, 1, tzinfo=UTC)


def generate() -> dict[str, Any]:
    source = json.loads(SOURCE.read_text())
    bundle, context = source["bundle"], source["context"]
    agreement = context["expected_agreement"]
    log = TaskStatusLog(LOG)
    log.register_bundle(bundle)
    historical = log.prove(agreement, observed_at=AS_OF)
    historical_events = log.events()
    historical["monitors"].append(
        audit_and_witness(
            historical_events, historical["checkpoint"], trusted_log_did=LOG.did, monitor=MONITOR
        )
    )

    with patch(
        "sm_arp.receipts.new_receipt_id",
        return_value="99999999-9999-4999-8999-999999999999",
    ):
        dispute = issue_dispute(
            PROVIDER,
            bundle["agreement"],
            target=chain_link(bundle["decisions"][0]),
            evidence_digests=[digest(b"dispute evidence")],
            issued_at=AS_OF,
        )
    disputed = copy.deepcopy(bundle)
    disputed["disputes"].append(dispute)
    log.register_bundle(disputed)
    current = log.prove(agreement, observed_at=AS_OF)
    current_events = log.events()
    current["monitors"].append(
        audit_and_witness(
            current_events,
            current["checkpoint"],
            trusted_log_did=LOG.did,
            monitor=MONITOR,
            previous_checkpoint=historical["checkpoint"],
        )
    )
    rewritten_log = TaskStatusLog(LOG)
    rewritten_log.register_bundle(disputed)
    rewritten_checkpoint = rewritten_log.checkpoint(observed_at=AS_OF)

    def altered(proof: dict[str, Any], path: tuple[str, ...], value: Any) -> dict[str, Any]:
        result = copy.deepcopy(proof)
        target = result
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
        return result

    cases: list[dict[str, Any]] = [
        {"id": "accepted", "proof": historical},
        {"id": "operator-only", "proof": altered(historical, ("monitors",), [])},
        {"id": "wrong-log", "proof": historical, "trusted_log_did": OTHER.did},
        {
            "id": "bad-checkpoint-signature",
            "proof": altered(historical, ("checkpoint", "signature"), "AAAA"),
        },
        {"id": "stale", "proof": historical, "max_checkpoint_age_seconds": 30},
        {
            "id": "future",
            "proof": log.prove(agreement, observed_at="2026-12-11T02:00:00Z"),
            "bundle": disputed,
        },
        {"id": "bad-map-index", "proof": altered(historical, ("map_index",), 1)},
        {
            "id": "bad-event-path",
            "proof": altered(current, ("event_path",), []),
            "bundle": disputed,
        },
        {
            "id": "bad-map-path",
            "proof": altered(current, ("map_path",), [digest(b"other")]),
            "bundle": disputed,
        },
        {
            "id": "wrong-view-bundle",
            "proof": altered(historical, ("view", "bundle_digest"), digest(b"other")),
        },
        {
            "id": "bad-monitor-digest",
            "proof": altered(
                historical,
                ("monitors",),
                [{**historical["monitors"][0], "checkpoint_digest": digest(b"other")}],
            ),
        },
        {
            "id": "duplicate-monitor",
            "proof": altered(historical, ("monitors",), historical["monitors"] * 2),
        },
        {"id": "untrusted-monitor", "proof": historical, "trusted_monitors": [OTHER.did]},
        {"id": "monitor-threshold", "proof": historical, "min_monitors": 2},
        {"id": "disputed", "proof": current, "bundle": disputed},
        {"id": "old-bundle-current-proof", "proof": current},
        {"id": "historical-still-accepted", "proof": historical},
    ]
    artifacts = {key: base64.b64decode(value) for key, value in context["artifacts"].items()}
    for case in cases:
        result = verify_task_status(
            case.get("bundle", bundle),
            case["proof"],
            expected_agreement=agreement,
            expected_delivery=context["expected_delivery"],
            artifacts=artifacts,
            trusted_log_did=case.get("trusted_log_did", LOG.did),
            trusted_monitors=case.get("trusted_monitors", [MONITOR.did]),
            min_monitors=case.get("min_monitors", 1),
            checked_at=CHECKED_AT,
            max_checkpoint_age_seconds=case.get("max_checkpoint_age_seconds", 120),
        )
        case["expected"] = {
            key: value for key, value in asdict(result).items() if key != "exchange"
        }
        case["expected_exchange"] = {
            "ok": result.exchange.ok,
            "accepted": result.exchange.accepted,
            "state": result.exchange.state,
            "reason": result.exchange.reason,
        }

    merkle_cases = []
    for size in (1, 2, 3, 4, 7, 17):
        values = [f"status event {i}".encode() for i in range(size)]
        root = "sha256:" + merkle_root(values).hex()
        for index, value in enumerate(values):
            merkle_cases.append(
                {
                    "size": size,
                    "index": index,
                    "value": base64.b64encode(value).decode(),
                    "root": root,
                    "path": inclusion_proof(values, index),
                }
            )

    return {
        "format": "arp.task-status-vectors/0.1",
        "bundle_ref": "task-acceptance/0.1/accepted",
        "context": context,
        "log_id": LOG.did,
        "monitor_id": MONITOR.did,
        "checked_at": "2026-12-11T01:01:00Z",
        "max_checkpoint_age_seconds": 120,
        "historical_events": historical_events,
        "historical_checkpoint": historical["checkpoint"],
        "historical_monitor": historical["monitors"][0],
        "current_events": current_events,
        "current_checkpoint": current["checkpoint"],
        "current_monitor": current["monitors"][0],
        "rewritten_events": rewritten_log.events(),
        "rewritten_checkpoint": rewritten_checkpoint,
        "cases": cases,
        "merkle_cases": merkle_cases,
    }


if __name__ == "__main__":
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(generate(), indent=2, ensure_ascii=False) + "\n")
