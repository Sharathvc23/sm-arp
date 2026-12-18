"""Verify built wheels in isolated environments outside the source tree.

``core`` takes the ``sm-arp`` wheel: it must hold only the receipt core, ship the
inventoried sources unchanged and verify a receipt when installed alone.
``task`` takes the ``sm-arp`` and ``sm-arp-task`` wheels: the task wheel must
hold only the task profiles and depend on ``sm-arp``, and the two installed
together must verify the task vectors, status monitor and evaluator.
"""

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

from conformance.release_manifest import MANIFESTS, ROOT

CORE_FORBIDDEN = ("sm_arp/tests/", "sm_arp/task_", "sm_arp/interop/", "sm_arp/schemas/")
TASK_PREFIX = "packages/sm-arp-task/"


def _requires(archive: zipfile.ZipFile) -> list[str]:
    metadata = next(n for n in archive.namelist() if n.endswith(".dist-info/METADATA"))
    lines = archive.read(metadata).decode().splitlines()
    return [line.split(":", 1)[1].strip() for line in lines if line.startswith("Requires-Dist:")]


def _check_hashes(archive: zipfile.ZipFile, manifest: dict[str, str], source_prefix: str) -> None:
    """Every inventoried source file under ``source_prefix`` ships unchanged."""
    for path, expected in manifest.items():
        if not path.startswith(source_prefix):
            continue
        member = path.removeprefix(TASK_PREFIX)
        actual = "sha256:" + hashlib.sha256(archive.read(member)).hexdigest()
        if actual != expected:
            raise SystemExit(f"wheel content differs: {path}")


def _venv(temp: Path, name: str, *wheels: Path) -> Path:
    subprocess.run([sys.executable, "-m", "venv", str(temp / name)], check=True)
    python = temp / name / "bin/python"
    subprocess.run(
        [str(python), "-m", "pip", "install", "--quiet", "--disable-pip-version-check"]
        + [str(w.resolve()) for w in wheels],
        cwd=temp,
        check=True,
    )
    return python


CORE_ONLY = """import importlib.util, sys
import sm_arp
assert "sm_arp_task" not in sys.modules
assert not any(m.startswith("sm_arp.task_") for m in sys.modules)
assert importlib.util.find_spec("sm_arp_task") is None
assert importlib.util.find_spec("jsonschema") is None
alice = sm_arp.Identity.from_seed(b"a" * 32)
receipt = sm_arp.issue_receipt(
    alice, principal_did=alice.did,
    action=sm_arp.build_action(category="message_sent", human_summary="Sent the weekly report."),
)
assert sm_arp.verify_receipt(receipt).ok
print("Installed sm-arp alone verified a receipt without the task package or jsonschema.")
"""


def _one(wheels: list[Path], prefix: str) -> Path:
    found = [w for w in wheels if w.name.startswith(prefix)]
    if len(found) != 1:
        raise SystemExit(f"expected exactly one {prefix}*.whl")
    return found[0]


def check_core(core_wheel: Path) -> None:
    manifest = json.loads(MANIFESTS["sm-arp"].read_text())["files"]
    with zipfile.ZipFile(core_wheel) as archive:
        names = archive.namelist()
        if any(n.startswith(("nanda/", "conformance/", "arp_cli/", "sm_arp_task/")) for n in names):
            raise SystemExit("sm-arp wheel contains development or unrelated packages")
        if any(n.startswith(CORE_FORBIDDEN) or n == "sm_arp/bounded_json.py" for n in names):
            raise SystemExit("sm-arp wheel contains task-profile code")
        if "sm_arp/py.typed" not in names:
            raise SystemExit("sm-arp wheel is missing the typing marker")
        if any(r.startswith("jsonschema") and "extra ==" not in r for r in _requires(archive)):
            raise SystemExit("sm-arp must not require jsonschema outside an extra")
        _check_hashes(archive, manifest, "sm_arp/")
    with tempfile.TemporaryDirectory(prefix="sm-arp-wheel-") as folder:
        temp = Path(folder)
        core_python = _venv(temp, "core", core_wheel)
        subprocess.run([str(core_python), "-I", "-c", CORE_ONLY], cwd=temp, check=True)


def check_task(core_wheel: Path, task_wheel: Path) -> None:
    manifest = json.loads(MANIFESTS["sm-arp-task"].read_text())["files"]
    with zipfile.ZipFile(task_wheel) as archive:
        names = archive.namelist()
        if any(n.startswith(("sm_arp/", "sm_arp_task/tests/")) for n in names):
            raise SystemExit("sm-arp-task wheel contains sm_arp or its own tests")
        if "sm_arp_task/py.typed" not in names:
            raise SystemExit("sm-arp-task wheel is missing the typing marker")
        if not any(
            r.startswith("sm-arp") and not r.startswith("sm-arp-task") for r in _requires(archive)
        ):
            raise SystemExit("sm-arp-task must depend on sm-arp")
        _check_hashes(archive, manifest, TASK_PREFIX + "sm_arp_task/")
    with tempfile.TemporaryDirectory(prefix="sm-arp-task-wheel-") as folder:
        temp = Path(folder)
        python = _venv(temp, "env", core_wheel, task_wheel)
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
import sm_arp_task
from sm_arp_task.task_evaluator import evaluator_policy_digest, issue_evaluation, verify_evaluations
from sm_arp_task.task_status import TaskStatusLog, audit_and_witness, verify_task_status
cap = json.loads(files("sm_arp_task").joinpath("schemas/capabilities.json").read_text())
assert sm_arp_task.__version__ == cap["packages"]["python"]["version"]
assert callable(sm_arp_task.TaskLog.decide)
assert not hasattr(sm_arp, "TaskLog")
vectors = json.load(open("vectors.json"))
for v in vectors:
    c = v["context"]
    c["artifacts"] = {k:base64.b64decode(x) for k,x in c.get("artifacts",{}).items()}
    r = sm_arp_task.verify_exchange(v["bundle"], **c)
    for k, expected in v["expected"].items():
        assert getattr(r,k) == expected, (v["id"],r)
accepted = next(v for v in vectors if v["id"] == "accepted")
log_key = sm_arp.Identity.from_seed(b"l" * 32)
monitor_key = sm_arp.Identity.from_seed(b"m" * 32)
log = TaskStatusLog(log_key)
log.register_bundle(accepted["bundle"])
proof = log.prove(accepted["context"]["expected_agreement"])
durable = sm_arp_task.SqliteTaskStatusLog("status.sqlite", log_key)
assert durable.register_bundle(accepted["bundle"]) == 0
status_proof = durable.prove(
    accepted["context"]["expected_agreement"], observed_at=proof["checkpoint"]["observed_at"]
)
assert status_proof == proof
assert sm_arp_task.SqliteTaskStatusLog("status.sqlite", log_key).bundle_at(0) == accepted["bundle"]
deadline = (datetime.now(UTC) + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
ack = durable.register_with_ack(accepted["bundle"], inclusion_deadline=deadline)
assert sm_arp_task.verify_registration(ack, trusted_log_did=log_key.did)
monitor = sm_arp_task.TaskStatusMonitor(
    "monitor.sqlite", signer=monitor_key, trusted_log_did=log_key.did
)
attestation = monitor.sync(
    sm_arp_task.SqliteTaskStatusFeed("status.sqlite", trusted_log_did=log_key.did)
)
assert attestation == audit_and_witness(
    log.events(), proof["checkpoint"], trusted_log_did=log_key.did, monitor=monitor_key
)
publication = sm_arp_task.publish_status_evidence(monitor, "private-publications")
assert publication == {"created":1,"total":1,"conflicts_created":0,"conflicts_total":0}
published = next(Path("private-publications").glob("*.json"))
assert sm_arp_task.verify_status_publication(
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
    "implementation_digest":sm_arp_task.digest(b"implementation"),
    "input_digest":sm_arp_task.digest(b"input"),
    "environment_digest":sm_arp_task.digest(b"environment")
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
print("Installed wheels verified task vectors, durable status monitor and evaluator attestation.")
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


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("package", choices=["core", "task"])
    parser.add_argument("wheels", type=Path, nargs="+")
    args = parser.parse_args()
    if args.package == "core":
        if len(args.wheels) != 1:
            raise SystemExit("core takes the sm_arp wheel only")
        check_core(_one(args.wheels, "sm_arp-"))
    else:
        if len(args.wheels) != 2:
            raise SystemExit("task takes the sm_arp and sm_arp_task wheels")
        check_task(_one(args.wheels, "sm_arp-"), _one(args.wheels, "sm_arp_task-"))


if __name__ == "__main__":
    main()
