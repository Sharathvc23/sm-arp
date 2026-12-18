"""The installed task command must require caller-held evidence to accept work."""

from __future__ import annotations

import base64
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
VECTOR = ROOT / "vectors/task-acceptance/0.1/accepted.json"


def _run(tmp_path: Path, *extra: str, with_artifact: bool = True) -> tuple[int, dict[str, Any]]:
    vector = json.loads(VECTOR.read_text())
    bundle = tmp_path / "bundle.json"
    bundle.write_text(json.dumps(vector["bundle"]))
    context = vector["context"]
    artifact_digest, encoded = next(iter(context["artifacts"].items()))
    artifact = tmp_path / "artifact.txt"
    artifact.write_bytes(base64.b64decode(encoded))
    args = [
        sys.executable,
        "-m",
        "sm_arp_task.task_cli",
        "verify",
        str(bundle),
        "--agreement",
        context["expected_agreement"],
        "--delivery",
        context["expected_delivery"],
    ]
    if with_artifact:
        args.extend(["--artifact", f"{artifact_digest}={artifact}"])
    args.extend(extra)
    result = subprocess.run(args, cwd=ROOT, text=True, capture_output=True, check=False)
    assert result.stdout, result.stderr
    return result.returncode, json.loads(result.stdout)


def test_accepts_only_with_pins_and_matching_bytes(tmp_path: Path) -> None:
    code, result = _run(tmp_path)
    assert code == 0
    assert result["ok"] and result["accepted"]
    assert result["checks"]["criteria"] == "attested"
    assert result["checks"]["revocations"] == "held_only"
    assert result["checks"]["time"] == "issuer_asserted"
    assert result["signature_policy"] == "classical"


def test_wrong_agreement_pin_is_untrusted(tmp_path: Path) -> None:
    code, result = _run(tmp_path, "--agreement", "sha256:" + "0" * 64)
    assert code == 2
    assert result["state"] == "untrusted"
    assert result["reason"] == "agreement_not_pinned"


def test_missing_artifact_does_not_accept(tmp_path: Path) -> None:
    code, result = _run(tmp_path, with_artifact=False)
    assert code == 1
    assert result["ok"] and not result["accepted"]
    assert result["checks"]["artifacts"] == "missing"


def test_wrong_artifact_bytes_do_not_accept(tmp_path: Path) -> None:
    vector = json.loads(VECTOR.read_text())
    digest = next(iter(vector["context"]["artifacts"]))
    artifact = tmp_path / "wrong.txt"
    artifact.write_bytes(b"other bytes")
    code, result = _run(tmp_path, "--artifact", f"{digest}={artifact}", with_artifact=False)
    assert code == 1
    assert result["checks"]["artifacts"] == "mismatch"


def test_live_time_is_explicit(tmp_path: Path) -> None:
    code, result = _run(tmp_path, "--now", "2028-01-01T00:00:00Z")
    assert code == 2
    assert not result["ok"]
    assert result["reason"] == "receipt_freshness"
