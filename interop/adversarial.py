"""Deterministic signed-body mutation corpus; no verifier is used as an oracle."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

from check import run

ROOT = Path(__file__).resolve().parents[1]


def mutations() -> list[dict[str, Any]]:
    source = json.loads((ROOT / "vectors/task-acceptance/0.1/accepted.json").read_text())
    vectors = []
    for role in ["agreement", "delivery", "decision", "grant"]:
        for field in [
            "version",
            "receipt_id",
            "issuer_did",
            "principal_did",
            "issued_at",
            "signature",
            "action",
            "extensions",
        ]:
            for replacement in [None, False, 0, -1, "", [], {"unexpected": True}]:
                b = copy.deepcopy(source["bundle"])
                r = (
                    b["agreement"]
                    if role == "agreement"
                    else b[
                        {
                            "delivery": "deliveries",
                            "decision": "decisions",
                            "grant": "grants",
                        }[role]
                    ][0]
                )
                r[field] = replacement
                vectors.append(
                    {
                        "id": f"{role}/{field}/{len(vectors)}",
                        "request": {
                            "operation": "task.verify",
                            "input": b,
                            "context": source["context"],
                        },
                        "expected": {"result": {"ok": False, "accepted": False}},
                    }
                )
    return vectors


if __name__ == "__main__":
    command = sys.argv[1:]
    if command[:1] == ["--"]:
        command = command[1:]
    if not command:
        raise SystemExit("provide a runner command after --")
    result = run(command, mutations())
    print(json.dumps(result, indent=2))
    raise SystemExit(1 if result["failed"] else 0)
