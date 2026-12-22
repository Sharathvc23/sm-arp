from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from sm_arp_task import TaskLog
from sm_arp_task.bounded_json import loads
from sm_arp_task.task_acceptance import payload
from sm_arp_task.tests.test_task_acceptance import AT, REQUESTER, fixture

from sm_arp import AppendRefused, chain_link


def test_durable_decision_retries(tmp_path: Path) -> None:
    b, opts = fixture()
    decision = payload(b["decisions"][0])
    b["decisions"] = []
    log = TaskLog(tmp_path / "decisions.sqlite")
    args = {
        "delivery": opts["expected_delivery"],
        "decision": "accepted",
        "results": decision["results"],
        "accepted_artifacts": decision["accepted_artifacts"],
        "verification": opts,
        "issued_at": AT,
    }

    def invoke(_: int) -> dict[str, Any]:
        return log.decide(REQUESTER, b, **args)

    with ThreadPoolExecutor(max_workers=4) as pool:
        records = list(pool.map(invoke, range(8)))
    assert len({chain_link(r) for r in records}) == 1
    reopened = TaskLog(log.path)
    assert reopened.decide(REQUESTER, b, **args) == records[0]
    args["decision"] = "rejected"
    args["accepted_artifacts"] = []
    with pytest.raises(AppendRefused, match="retry changes"):
        reopened.decide(REQUESTER, b, **args)
    assert (
        reopened.decision_for(opts["expected_agreement"], opts["expected_delivery"]) == records[0]
    )


def test_durable_decision_requires_pins(tmp_path: Path) -> None:
    b, opts = fixture()
    d = payload(b["decisions"][0])
    with pytest.raises(ValueError, match="held_pins"):
        TaskLog(tmp_path / "d.sqlite").decide(
            REQUESTER,
            b,
            delivery=opts["expected_delivery"],
            decision="accepted",
            results=d["results"],
            accepted_artifacts=d["accepted_artifacts"],
            verification={},
        )


def test_portable_numbers() -> None:
    assert loads('{"integer":1.0,"exponent":1e0}') == {"integer": 1, "exponent": 1}
    for raw in ["1.1", "9007199254740992", "9007199254740992.0", "1e400"]:
        with pytest.raises(ValueError):
            loads(raw)
