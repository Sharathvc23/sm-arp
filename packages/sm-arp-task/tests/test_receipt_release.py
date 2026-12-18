import json
from pathlib import Path

import sm_arp_task

from conformance.release_manifest import MANIFESTS, inventory


def test_release_inventories_match_sources() -> None:
    for package, path in MANIFESTS.items():
        assert json.loads(path.read_text()) == inventory(package), package


def test_each_package_releases_under_its_own_tag() -> None:
    assert inventory("sm-arp")["tag"] == "v" + inventory("sm-arp")["packages"]["python"]["version"]
    task = inventory("sm-arp-task")
    assert task["tag"] == "task-v" + task["packages"]["python"]["version"]
    assert task["requires"]["python"] == inventory("sm-arp")["packages"]["python"]
    core_files = set(inventory("sm-arp")["files"])
    assert not any("sm_arp_task" in f or "typescript-task" in f for f in core_files)


def test_capabilities_do_not_claim_unimplemented_assurances() -> None:
    root = Path(__file__).resolve().parents[3]
    cap = json.loads(
        (root / "packages/sm-arp-task/sm_arp_task/schemas/capabilities.json").read_text()
    )
    assert cap["packages"]["python"]["name"] == "sm-arp-task"
    assert cap["packages"]["python"]["version"] == sm_arp_task.__version__
    assert cap["signature_verification"]["typescript"]["pq_required"] == "rejected"
    assert cap["implementation_independence"]["external_verifier_conformance"] == "not_established"
    assert "real_world_completion" in cap["acceptance"]["does_not_prove"]
    assert cap["foreign"]["unverified_features"] == ["chain", "custody"]
