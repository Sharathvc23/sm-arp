from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
from sm_arp_task.task_acceptance import verify_exchange

VECTORS = sorted((Path(__file__).parents[4] / "vectors/task-acceptance/0.1").glob("*.json"))


@pytest.mark.parametrize("path", VECTORS, ids=lambda p: p.stem)
def test_frozen_exchange_vector(path: Path) -> None:
    vector = json.loads(path.read_text())
    context = vector["context"]
    context["artifacts"] = {k: base64.b64decode(v) for k, v in context["artifacts"].items()}
    result = verify_exchange(vector["bundle"], **context)
    for key, value in vector["expected"].items():
        assert getattr(result, key) == value, (path.name, result)
