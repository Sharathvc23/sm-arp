import json
from pathlib import Path

import sm_arp
from conformance.release_manifest import MANIFEST, inventory


def test_release_inventory_matches_sources() -> None:
    assert json.loads(MANIFEST.read_text()) == inventory()


def test_capabilities_do_not_claim_unimplemented_assurances() -> None:
    root = Path(__file__).resolve().parents[1]
    cap = json.loads((root / "sm_arp/schemas/capabilities.json").read_text())
    assert cap["packages"]["python"]["version"] == sm_arp.__version__
    assert cap["signature_verification"]["typescript"]["pq_required"] == "rejected"
    assert cap["implementation_independence"]["external_verifier_conformance"] == "not_established"
    assert "real_world_completion" in cap["acceptance"]["does_not_prove"]
    assert cap["foreign"]["unverified_features"] == ["chain", "custody"]
