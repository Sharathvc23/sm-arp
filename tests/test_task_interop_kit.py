from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from interop.check import compare, run

ROOT = Path(__file__).resolve().parents[1]


def test_python_black_box_contract() -> None:
    corpus = json.loads((ROOT / "interop/vectors.json").read_text())
    assert len({v["id"] for v in corpus["vectors"]}) == len(corpus["vectors"])
    schema = Draft202012Validator(json.loads((ROOT / "interop/runner.schema.json").read_text()))
    for vector in corpus["vectors"]:
        schema.validate(vector["request"])
    result = run([sys.executable, "-m", "conformance.task_runner"], corpus["vectors"])
    assert result["failed"] == 0, result["failures"]


def test_harness_does_not_accept_boolean_integer_coercion() -> None:
    with pytest.raises(AssertionError):
        compare({"ok": True}, {"ok": 1})
    with pytest.raises(AssertionError):
        compare({"ok": False}, {"error": "failure"})


@pytest.mark.parametrize(
    "raw",
    [
        '{"operation":"task.verify","input":{},"operation":"canonicalize"}\n',
        '{"operation":"network.fetch","input":"https://example.com"}\n',
        '{"operation":"canonicalize","input":{},"context":null}\n',
        '{"operation":"canonicalize","input":{},"unknown":true}\n',
    ],
)
def test_runner_rejects_invalid_requests(raw: str) -> None:
    output = subprocess.run(
        [sys.executable, "-m", "conformance.task_runner"],
        input=raw,
        text=True,
        capture_output=True,
        check=True,
    )
    assert json.loads(output.stdout) == {"error": "invalid_request"}


def test_runner_size_limit() -> None:
    output = subprocess.run(
        [sys.executable, "-m", "conformance.task_runner"],
        input="x" * 1048577,
        text=True,
        capture_output=True,
        check=True,
    )
    assert json.loads(output.stdout) == {"error": "request_limit"}
