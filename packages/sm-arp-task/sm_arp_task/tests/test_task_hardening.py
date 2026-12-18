from typing import Any

import pytest
from sm_arp_task import TaskLog
from sm_arp_task.bounded_json import MAX_BYTES, snapshot
from sm_arp_task.task_support import rfc3339
from sm_arp_task.tests.test_task_acceptance import AT, REQUESTER, fixture

from sm_arp import AppendRefused


@pytest.mark.parametrize(
    "stamp",
    [
        "2026-12-11T00:00:00+01:60",
        "2026-12-11T00:00:00+24:00",
        "2026-02-30T00:00:00Z",
        "2026-12-11T24:00:00Z",
        "2026-12-11T00:00:60Z",
        "2026-12-11 00:00:00Z",
        "2026-12-11t00:00:00z",
        "2026-12-11T00:00:00Z\n",
    ],
)
def test_invalid_time_domains(stamp: str) -> None:
    with pytest.raises(ValueError):
        rfc3339(stamp)


def test_foreign_lowercase_is_explicit() -> None:
    assert rfc3339("2026-12-11t00:00:00z", allow_lowercase=True) == rfc3339(AT)
    assert rfc3339("2026-12-11T00:00:00.000001Z").microsecond == 1


def test_oversized_objects_rejected_before_serialization(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("oversized input reached allocation-heavy serialization")

    monkeypatch.setattr("sm_arp_task.bounded_json.json.dumps", forbidden)
    for value in [{"a": "x" * 600000, "b": "y" * 600000}, {"k" * (MAX_BYTES + 1): 1}]:
        with pytest.raises(ValueError, match="json_limit"):
            snapshot(value)


def test_decide_does_not_replace_supplied_conflicting_decision(tmp_path: Any) -> None:
    b, opts = fixture()
    with pytest.raises(AppendRefused, match="already carries"):
        TaskLog(tmp_path / "task.sqlite").decide(
            REQUESTER,
            b,
            delivery=opts["expected_delivery"],
            decision="rejected",
            results=[{"criterion_id": "check-1", "status": "fail", "evidence_digests": []}],
            accepted_artifacts=[],
            verification=opts,
            issued_at=AT,
        )
