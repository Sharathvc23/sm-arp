"""The local-policy vectors (``vectors/arp/0.2-policy/``) through the harness.

Each vector has two documented verdicts: ``expected_outcome`` without a policy, which
must be what ``arp/0.1`` and ``arp/0.2`` say, and ``expected_policy`` with it
(``spec/arp/0.2/policy.md`` §6). Like ``policy.py`` this file does not import
``sm_arp``.
"""

from __future__ import annotations

import ast
import json
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from conformance.arp import _policy_vector_gen as gen
from conformance.arp import compute_chain_link, verify_receipt
from conformance.arp.policy import REASONS, verify_with_policy

ROOT = Path(__file__).resolve().parent.parent.parent
ALL_VECTORS = sorted((ROOT / "vectors" / "arp" / "0.2-policy").glob("*.json"))
STAGE = {
    "accepted": "accepted",
    "verify_pass": "accepted",
    "schema_fail": "schema",
    "freshness_fail": "freshness",
    "authority_fail": "authority",
    "policy_fail": "policy",
    "hash_chain_fail": "hash_chain",
}


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text())  # type: ignore[no-any-return]


def _held(v: dict[str, Any]) -> dict[str, Any]:
    now = v.get("verifier_now")
    return {
        "now": datetime.fromisoformat(now) if now else None,
        "grants": {g["receipt_id"]: g for g in v["grants"]} if "grants" in v else None,
        "revocations": v.get("revocations"),
        "prior": v.get("prior"),
    }


@pytest.mark.parametrize("path", ALL_VECTORS, ids=lambda p: p.stem)
def test_verdict_under_the_policy(path: Path) -> None:
    v = _load(path)
    expected = v["expected_policy"]
    result = verify_with_policy(v["receipt"], v["policy"], **_held(v))
    assert result.stage == STAGE[expected["outcome"]], result.detail
    assert result.ok is (expected["outcome"] == "accepted")
    if result.stage == "policy":
        assert result.detail.partition(":")[0] == expected["reason"]


@pytest.mark.parametrize("path", ALL_VECTORS, ids=lambda p: p.stem)
def test_verdict_without_a_policy(path: Path) -> None:
    """No policy, no change: what the specification says is what it said."""
    v = _load(path)
    held = _held(v)
    prior = held["prior"]
    result = verify_receipt(
        v["receipt"],
        grants=held["grants"],
        revocations=held["revocations"],
        prior_receipts={compute_chain_link(prior): prior} if prior else {},
    )
    assert result.stage == STAGE[v["expected_outcome"]], result.detail


def test_corpus_is_complete() -> None:
    vectors = [_load(p) for p in ALL_VECTORS]
    assert [v["id"][:5] for v in vectors] == [f"pl-{n:02d}" for n in range(1, 23)]
    assert {v["profile"] for v in vectors} == {"local-policy"}
    assert all(v["id"] == p.stem for v, p in zip(vectors, ALL_VECTORS, strict=True))
    # Every reason a policy can refuse with has a vector, and every switch has a
    # vector that passes and one that does not.
    assert {v["expected_policy"].get("reason") for v in vectors} == {None, *REASONS}
    for member in (
        "preset",
        "expected_categories",
        "accept_versions",
        "require_grant_precedes_action",
        "require_revocation_evidence",
        "max_revocation_age_seconds",
    ):
        verdicts = {
            v["expected_policy"]["outcome"] == "accepted" for v in vectors if member in v["policy"]
        }
        assert True in verdicts, member
        assert False in verdicts or member == "max_revocation_age_seconds", member


def test_generator_reproduces_the_committed_corpus(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "vectors" / "arp" / "0.2-policy"
    monkeypatch.setattr(gen, "OUTPUT_DIR", out)
    assert gen.main() == 0
    capsys.readouterr()
    assert [p.name for p in sorted(out.glob("*.json"))] == [p.name for p in ALL_VECTORS]
    for path in ALL_VECTORS:
        assert (out / path.name).read_bytes() == path.read_bytes(), path.name


def test_a_mistake_in_a_vectors_policy_is_an_error() -> None:
    v = _load(ALL_VECTORS[0])
    for policy in (
        {"require_grant_preceeds_action": True},
        {"preset": "lenient"},
        {"revocations_complete_as_of": "yesterday"},
    ):
        with pytest.raises(ValueError):
            verify_with_policy(v["receipt"], policy, **_held(v))


def test_the_policy_harness_imports_no_implementation() -> None:
    for name in ("policy.py", "_policy_vector_gen.py", "test_arp_policy.py"):
        tree = ast.parse((ROOT / "conformance" / "arp" / name).read_text())
        for node in ast.walk(tree):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else []
            if isinstance(node, ast.ImportFrom) and node.module:
                names.append(node.module)
            assert not any(n.split(".")[0] == "sm_arp" for n in names), name
