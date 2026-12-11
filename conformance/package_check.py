"""Verify the built wheel in an isolated environment outside the source tree."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("wheel", type=Path)
    args = parser.parse_args()
    manifest = json.loads((ROOT / "release/manifest.json").read_text())
    with zipfile.ZipFile(args.wheel) as archive:
        names = archive.namelist()
        if any(
            n.startswith(("sm_arp/tests/", "nanda/", "conformance/", "arp_cli/")) for n in names
        ):
            raise SystemExit("wheel contains development or unrelated packages")
        for path, expected in manifest["files"].items():
            if path.startswith("sm_arp/"):
                actual = "sha256:" + hashlib.sha256(archive.read(path)).hexdigest()
                if actual != expected:
                    raise SystemExit(f"wheel content differs: {path}")
        if "sm_arp/py.typed" not in names:
            raise SystemExit("wheel is missing the typing marker")
    with tempfile.TemporaryDirectory(prefix="sm-arp-wheel-") as folder:
        temp = Path(folder)
        subprocess.run([sys.executable, "-m", "venv", str(temp / "env")], check=True)
        python = temp / "env/bin/python"
        subprocess.run(
            [
                str(python),
                "-m",
                "pip",
                "install",
                "--quiet",
                "--disable-pip-version-check",
                str(args.wheel.resolve()),
            ],
            cwd=temp,
            check=True,
        )
        vectors = [
            json.loads(p.read_text())
            for p in sorted((ROOT / "vectors/task-acceptance/0.1").glob("*.json"))
        ]
        (temp / "vectors.json").write_text(json.dumps(vectors))
        script = """import base64, json
from datetime import UTC, datetime, timedelta
from importlib.resources import files
from pathlib import Path
import sm_arp
from sm_arp.task_evaluator import evaluator_policy_digest, issue_evaluation, verify_evaluations
from sm_arp.task_status import TaskStatusLog, audit_and_witness, verify_task_status
cap = json.loads(files("sm_arp").joinpath("schemas/capabilities.json").read_text())
assert sm_arp.__version__ == cap["packages"]["python"]["version"]
assert callable(sm_arp.TaskLog.decide)
vectors = json.load(open("vectors.json"))
for v in vectors:
    c = v["context"]
    c["artifacts"] = {k:base64.b64decode(x) for k,x in c.get("artifacts",{}).items()}
    r = sm_arp.verify_exchange(v["bundle"], **c)
    for k, expected in v["expected"].items():
        assert getattr(r,k) == expected, (v["id"],r)
accepted = next(v for v in vectors if v["id"] == "accepted")
log_key = sm_arp.Identity.from_seed(b"l" * 32)
monitor_key = sm_arp.Identity.from_seed(b"m" * 32)
log = TaskStatusLog(log_key)
log.register_bundle(accepted["bundle"])
proof = log.prove(accepted["context"]["expected_agreement"])
durable = sm_arp.SqliteTaskStatusLog("status.sqlite", log_key)
assert durable.register_bundle(accepted["bundle"]) == 0
status_proof = durable.prove(
    accepted["context"]["expected_agreement"], observed_at=proof["checkpoint"]["observed_at"]
)
assert status_proof == proof
assert sm_arp.SqliteTaskStatusLog("status.sqlite", log_key).bundle_at(0) == accepted["bundle"]
deadline = (datetime.now(UTC) + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
ack = durable.register_with_ack(accepted["bundle"], inclusion_deadline=deadline)
assert sm_arp.verify_registration(ack, trusted_log_did=log_key.did)
monitor = sm_arp.TaskStatusMonitor(
    "monitor.sqlite", signer=monitor_key, trusted_log_did=log_key.did
)
attestation = monitor.sync(
    sm_arp.SqliteTaskStatusFeed("status.sqlite", trusted_log_did=log_key.did)
)
assert attestation == audit_and_witness(
    log.events(), proof["checkpoint"], trusted_log_did=log_key.did, monitor=monitor_key
)
publication = sm_arp.publish_status_evidence(monitor, "private-publications")
assert publication == {"created":1,"total":1,"conflicts_created":0,"conflicts_total":0}
published = next(Path("private-publications").glob("*.json"))
assert sm_arp.verify_status_publication(
    published.read_bytes(), trusted_log_did=log_key.did, trusted_monitor_did=monitor_key.did
)
proof["monitors"].append(attestation)
status = verify_task_status(
    accepted["bundle"], proof, **accepted["context"],
    trusted_log_did=log_key.did, trusted_monitors=[monitor_key.did]
)
assert status.proof_valid and status.accepted_as_of is True, status
evaluator = sm_arp.Identity.from_seed(b"e" * 32)
policy = {"format":"arp.task-evaluator-policy/0.1","rules":{"check-1":{
    "evaluators":[evaluator.did],
    "implementation_digest":sm_arp.digest(b"implementation"),
    "input_digest":sm_arp.digest(b"input"),
    "environment_digest":sm_arp.digest(b"environment")
}}}
evaluation = issue_evaluation(
    evaluator, accepted["bundle"]["agreement"], accepted["bundle"]["deliveries"][0],
    policy, criterion_id="check-1", result="pass",
    evidence_digests=list(accepted["context"]["artifacts"]),
    observed_at="2026-12-11T01:00:00Z"
)
assurance = verify_evaluations(
    accepted["bundle"], [evaluation], policy, **accepted["context"],
    trusted_policy_digest=evaluator_policy_digest(policy, accepted["bundle"]["agreement"])
)
assert assurance.ok and assurance.assurance == "attested_pass", assurance
print("Installed wheel verified task vectors, durable status monitor and evaluator attestation.")
"""
        subprocess.run([str(python), "-I", "-c", script], cwd=temp, check=True)
        subprocess.run(
            [str(temp / "env/bin/arp-task"), "verify", "--help"],
            cwd=temp,
            stdout=subprocess.DEVNULL,
            check=True,
        )
        subprocess.run(
            [str(temp / "env/bin/arp-status"), "--help"],
            cwd=temp,
            stdout=subprocess.DEVNULL,
            check=True,
        )
        accepted = json.loads((ROOT / "vectors/task-acceptance/0.1/accepted.json").read_text())
        (temp / "exchange.json").write_text(json.dumps(accepted["bundle"]))
        context = accepted["context"]
        digest, encoded = next(iter(context["artifacts"].items()))
        (temp / "artifact.bin").write_bytes(base64.b64decode(encoded))
        command = subprocess.run(
            [
                str(temp / "env/bin/arp-task"),
                "verify",
                "exchange.json",
                "--agreement",
                context["expected_agreement"],
                "--delivery",
                context["expected_delivery"],
                "--artifact",
                f"{digest}=artifact.bin",
            ],
            cwd=temp,
            text=True,
            capture_output=True,
            check=True,
        )
        assert json.loads(command.stdout)["accepted"]


if __name__ == "__main__":
    main()
