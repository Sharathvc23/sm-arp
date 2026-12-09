"""The CLI and ``arp/0.2`` (``spec/arp/0.2/spec.md``): issuing with
``--arp-version``, verifying a receipt next to the grant it names, and the
``arp/0.2`` vector corpus."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from arp_cli.cli import app
from tests.cli.conftest import REPO_ROOT, did_for_seed, strip_ansi

HUMAN_SEED = "tests-cli-v02-human-32-bytes!!!!"
AGENT_SEED = "tests-cli-v02-agent-32-bytes!!!!"
V02_DIR = REPO_ROOT / "vectors" / "arp" / "0.2"
V02_IDS = sorted(p.stem for p in V02_DIR.glob("*.json"))
GRANT_ID = "a0a0a0a0-a0a0-4a0a-8a0a-a0a0a0a0a0a0"


def _issue(runner, tmp_path: Path, name: str, *args: str) -> tuple[int, str, Path]:
    out = tmp_path / f"{name}.json"
    result = runner.invoke(app, [*args, "--arp-version", "arp/0.2", "--out", str(out)])
    return result.exit_code, strip_ansi(result.output), out


def _grant(runner, tmp_path: Path, *, key: str = HUMAN_SEED, scope: str = "purchase") -> Path:
    code, output, out = _issue(
        runner,
        tmp_path,
        "grant",
        "grant",
        "--issuer-key",
        key,
        "--principal",
        did_for_seed(runner, HUMAN_SEED),
        "--to",
        did_for_seed(runner, AGENT_SEED),
        "--scope",
        scope,
        "--expires",
        "2099-01-01T00:00:00Z",
        "--id",
        GRANT_ID,
    )
    assert code == 0, output
    return out


def _purchase(runner, tmp_path: Path, *extra: str) -> tuple[int, str, Path]:
    return _issue(
        runner,
        tmp_path,
        "purchase",
        "issue",
        "purchase",
        "--issuer-key",
        AGENT_SEED,
        "--principal",
        did_for_seed(runner, HUMAN_SEED),
        "--summary",
        "Bought a paperback.",
        *extra,
    )


def _verify(runner, tmp_path: Path, *files: Path) -> tuple[int, str]:
    trace = tmp_path / "trace.json"
    trace.write_text(json.dumps([json.loads(f.read_text()) for f in files]))
    result = runner.invoke(app, ["verify", str(trace)])
    return result.exit_code, strip_ansi(result.output)


def test_issue_writes_the_version_asked_for(runner, tmp_path):
    grant = _grant(runner, tmp_path)
    assert json.loads(grant.read_text())["version"] == "arp/0.2"
    code, output, purchase = _purchase(runner, tmp_path, "--granted-by", GRANT_ID)
    assert code == 0, output
    assert json.loads(purchase.read_text())["version"] == "arp/0.2"


def test_default_version_is_still_0_1(runner, tmp_path):
    out = tmp_path / "r.json"
    args = ["issue", "purchase", "--issuer-key", AGENT_SEED, "--principal"]
    args += [
        did_for_seed(runner, HUMAN_SEED),
        "--summary",
        "Bought a paperback.",
        "--out",
        str(out),
    ]
    assert runner.invoke(app, args).exit_code == 0
    assert json.loads(out.read_text())["version"] == "arp/0.1"
    assert runner.invoke(app, ["verify", str(out)]).exit_code == 0  # 0.1: no grant needed


def test_purchase_verifies_next_to_its_grant_and_not_alone(runner, tmp_path):
    grant = _grant(runner, tmp_path)
    _, _, purchase = _purchase(runner, tmp_path, "--granted-by", GRANT_ID)

    code, output = _verify(runner, tmp_path, grant, purchase)
    assert code == 0, output

    code, output = _verify(runner, tmp_path, purchase)
    assert code == 1
    assert "authority" in output and GRANT_ID in output


def test_purchase_outside_the_grants_scope_is_rejected(runner, tmp_path):
    grant = _grant(runner, tmp_path, scope="message_sent")
    _, _, purchase = _purchase(runner, tmp_path, "--granted-by", GRANT_ID)
    code, output = _verify(runner, tmp_path, grant, purchase)
    assert code == 1 and "scope" in output


def test_revocation_in_the_file_is_applied(runner, tmp_path):
    grant = _grant(runner, tmp_path)
    _, _, purchase = _purchase(
        runner, tmp_path, "--granted-by", GRANT_ID, "--issued-at", "2026-06-10T12:00:00Z"
    )
    code, output, revocation = _issue(
        runner,
        tmp_path,
        "revocation",
        "revoke",
        "--issuer-key",
        HUMAN_SEED,
        "--principal",
        did_for_seed(runner, HUMAN_SEED),
        "--revokes",
        GRANT_ID,
        "--issued-at",
        "2026-06-05T09:00:00Z",
    )
    assert code == 0, output
    code, output = _verify(runner, tmp_path, grant, revocation, purchase)
    assert code == 1 and "revoked" in output


def test_issue_refuses_a_0_2_receipt_no_verifier_would_accept(runner, tmp_path):
    code, output, out = _purchase(runner, tmp_path)
    assert code == 2 and "--granted-by" in output and not out.exists()

    code, output, out = _issue(
        runner,
        tmp_path,
        "bad-grant",
        "grant",
        "--issuer-key",
        AGENT_SEED,
        "--principal",
        did_for_seed(runner, HUMAN_SEED),
        "--to",
        did_for_seed(runner, AGENT_SEED),
        "--scope",
        "purchase",
        "--expires",
        "2099-01-01T00:00:00Z",
    )
    assert code == 2 and "issued by its principal" in output and not out.exists()

    code, output, out = _issue(
        runner,
        tmp_path,
        "bad-revocation",
        "revoke",
        "--issuer-key",
        AGENT_SEED,
        "--principal",
        did_for_seed(runner, HUMAN_SEED),
        "--revokes",
        GRANT_ID,
    )
    assert code == 2 and "issued by its principal" in output and not out.exists()


def test_unknown_arp_version_is_refused(runner, tmp_path):
    out = tmp_path / "r.json"
    args = ["issue", "message_sent", "--issuer-key", AGENT_SEED, "--principal"]
    args += [did_for_seed(runner, HUMAN_SEED), "--summary", "hello", "--out", str(out)]
    result = runner.invoke(app, [*args, "--arp-version", "arp/0.3"])
    assert result.exit_code == 2 and "arp/0.3" in strip_ansi(result.output)
    assert not out.exists()


@pytest.mark.parametrize("vector_id", V02_IDS)
def test_vectors_run_on_the_0_2_corpus(runner, vector_id):
    result = runner.invoke(app, ["vectors", "run", vector_id, "--corpus", "0.2"])
    assert result.exit_code == 0, strip_ansi(result.output)


@pytest.mark.parametrize("path", sorted(V02_DIR.glob("*.json")), ids=lambda p: p.stem)
def test_verify_a_0_2_vector_file_uses_what_the_vector_says_is_held(runner, path):
    expected = json.loads(path.read_text())["expected_outcome"]
    result = runner.invoke(app, ["verify", str(path)])
    assert result.exit_code == (0 if expected == "verify_pass" else 1), strip_ansi(result.output)


def test_vectors_list_knows_both_corpora(runner):
    old = strip_ansi(runner.invoke(app, ["vectors", "list"]).output)
    new = strip_ansi(runner.invoke(app, ["vectors", "list", "--corpus", "0.2"]).output)
    assert "34 vector(s)." in old and "32 vector(s)." in new
    assert "AUTHORITY_FAIL" in new and "AUTHORITY_FAIL" not in old
    unknown = runner.invoke(app, ["vectors", "list", "--corpus", "9.9"])
    assert unknown.exit_code == 2
    assert runner.invoke(app, ["vectors", "run", "01-message-sent"]).exit_code == 2  # 0.2 only
