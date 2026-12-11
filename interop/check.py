"""Black-box conformance harness; uses only the Python standard library."""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def compare(expected: Any, actual: Any, path: str = "result") -> None:
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            raise AssertionError(f"{path}: expected an object")
        for key, value in expected.items():
            if key not in actual:
                raise AssertionError(f"{path}.{key}: missing")
            compare(value, actual[key], f"{path}.{key}")
    elif type(actual) is not type(expected) or actual != expected:
        raise AssertionError(f"{path}: expected {expected!r}, got {actual!r}")


def run(command: list[str], vectors: list[dict[str, Any]]) -> dict[str, Any]:
    data = "".join(json.dumps(v["request"], separators=(",", ":")) + "\n" for v in vectors)
    result = subprocess.run(
        command, input=data, text=True, capture_output=True, timeout=60, check=True
    )
    # One reply per line feed. str.splitlines would also break on U+2028, U+2029,
    # U+0085 and form feed, which a runner may print unescaped inside a reply.
    lines = result.stdout.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if len(lines) != len(vectors):
        raise AssertionError(f"expected {len(vectors)} replies, got {len(lines)}")
    failures = []
    for v, line in zip(vectors, lines, strict=True):
        try:
            if len(line) > 1048576:
                raise AssertionError("reply exceeds byte limit")
            compare(v["expected"], json.loads(line))
        except (AssertionError, ValueError) as exc:
            failures.append({"id": v["id"], "error": str(exc)})
    return {
        "contract": "arp.interop-runner/0.1",
        "passed": len(vectors) - len(failures),
        "failed": len(failures),
        "failures": failures,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--vectors", type=Path, default=ROOT / "interop/vectors.json")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("provide a runner command after --")
    result = run(command, json.loads(args.vectors.read_text())["vectors"])
    print(json.dumps(result, indent=2))
    raise SystemExit(1 if result["failed"] else 0)


if __name__ == "__main__":
    main()
