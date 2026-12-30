"""``arp walk-authority`` and ``arp render`` say what ``arp verify`` says about authority.

Each refused case is one that ``walk-authority`` used to accept, or that ``render``
described wrongly.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from arp_cli.cli import app
from sm_arp import Identity, build_action, issue_receipt
from tests.cli.conftest import REPO_ROOT, strip_ansi

HUMAN, AGENT, HELPER, STRANGER = (Identity.from_seed(bytes([n]) * 32) for n in range(61, 65))
GRANT = "a0a0a0a0-a0a0-4a0a-8a0a-a0a0a0a0a0a0"
SECOND = "b0b0b0b0-b0b0-4b0b-8b0b-b0b0b0b0b0b0"


def _grant(
    by: Identity = HUMAN,
    to: Identity = AGENT,
    *,
    scope: tuple[str, ...] = ("purchase",),
    expires: str = "2099-01-01T00:00:00Z",
    rid: str = GRANT,
    parent: str | None = None,
    version: str = "arp/0.2",
) -> dict[str, Any]:
    return issue_receipt(
        by,
        principal_did=HUMAN.did,
        receipt_id=rid,
        issued_at="2026-06-01T00:00:00Z",
        version=version,
        action=build_action(
            category="authority_granted",
            human_summary="You may act for me.",
            granted_by_receipt_id=parent,
            machine_payload={
                "granted_to_did": to.did,
                "granted_scope": list(scope),
                "grant_expires_at": expires,
            },
        ),
    )


def _buy(by: Identity = AGENT, grant: str | None = GRANT, version: str = "arp/0.2") -> Any:
    return issue_receipt(
        by,
        principal_did=HUMAN.did,
        issued_at="2026-06-10T07:00:00Z",
        version=version,
        action=build_action(
            category="purchase", human_summary="Bought a book.", granted_by_receipt_id=grant
        ),
    )


def _revoke(at: str) -> dict[str, Any]:
    return issue_receipt(
        HUMAN,
        principal_did=HUMAN.did,
        issued_at=at,
        version="arp/0.2",
        action=build_action(
            category="authority_revoked",
            human_summary="Stop.",
            machine_payload={"revokes_receipt_id": GRANT},
        ),
    )


def _tampered() -> dict[str, Any]:
    grant = copy.deepcopy(_grant(scope=("message_sent",)))
    grant["action"]["machine_payload"]["granted_scope"] = ["purchase"]
    return grant


def _run(runner: Any, tmp_path: Path, command: str, trace: Any, *args: str) -> tuple[int, str]:
    path = tmp_path / "trace.json"
    path.write_text(json.dumps(trace))
    result = runner.invoke(app, [command, str(path), *args])
    assert result.exception is None or isinstance(result.exception, SystemExit), result.exception
    return result.exit_code, strip_ansi(result.output)


AUTHORIZED = {
    "plain": [_grant(), _buy()],
    "revoked afterwards": [_grant(), _revoke("2026-06-11T00:00:00Z"), _buy()],
    "expiry with an offset": [_grant(expires="2026-06-10T06:00:00-05:00"), _buy()],
}
REFUSED = {
    "tampered": [_tampered(), _buy()],
    "revoked": [_grant(), _revoke("2026-06-02T00:00:00Z"), _buy()],
    "made to another agent": [_grant(to=STRANGER), _buy()],
    # 06:30 UTC, before the action at 07:00 UTC, though the text sorts after it.
    "expired, with an offset": [_grant(expires="2026-06-10T12:00:00+05:30"), _buy()],
    "out of scope": [_grant(scope=("message_sent",)), _buy()],
}


@pytest.mark.parametrize("name", AUTHORIZED)
def test_an_authorized_purchase_is_accepted_by_all_three(runner, tmp_path, name):
    trace = AUTHORIZED[name]
    assert _run(runner, tmp_path, "verify", trace)[0] == 0
    code, text = _run(runner, tmp_path, "walk-authority", trace)
    assert code == 0, text
    assert "chain length = 2" in text
    code, text = _run(runner, tmp_path, "render", trace)
    assert code == 0
    assert text.count("VERIFIED") == len(trace)
    assert "UNVERIFIED" not in text and "under authority granted at" in text


@pytest.mark.parametrize("name", REFUSED)
def test_an_unauthorized_purchase_is_refused_by_all_three(runner, tmp_path, name):
    trace = REFUSED[name]
    assert _run(runner, tmp_path, "verify", trace)[0] == 1
    code, text = _run(runner, tmp_path, "walk-authority", trace)
    assert code == 1, text
    assert "chain length" not in text
    text = _run(runner, tmp_path, "render", trace)[1]
    assert "NOT AUTHORIZED" in text and "none is held" not in text
    assert "✓ Bought a book." not in text and "under authority granted at" not in text


def test_render_reads_the_grants_beside_a_single_receipt(runner, tmp_path):
    held = {"receipt": _buy(), "grants": [_grant()]}
    assert "UNVERIFIED" not in _run(runner, tmp_path, "render", held)[1]
    assert "UNVERIFIED" in _run(runner, tmp_path, "render", _buy())[1]


def test_render_checks_a_reversal_against_its_original(runner, tmp_path):
    original = _buy(version="arp/0.1", grant=None)
    reversal = issue_receipt(
        STRANGER,
        principal_did=HUMAN.did,
        action={
            **build_action(category="purchase", human_summary="Undone.", outcome="reversed"),
            "reversal_of_receipt_id": original["receipt_id"],
        },
    )
    assert _run(runner, tmp_path, "verify", [original, reversal])[0] == 1
    assert "UNVERIFIED" in _run(runner, tmp_path, "render", [original, reversal])[1]


def _delegated(scope: tuple[str, ...], root_by: Identity = HUMAN) -> list[dict[str, Any]]:
    v = "arp/0.1"
    return [
        _grant(root_by, scope=scope, version=v),
        _grant(AGENT, HELPER, rid=SECOND, parent=GRANT, version=v),
        _buy(HELPER, SECOND, v),
    ]


def test_a_delegates_grant_is_followed_and_named(runner, tmp_path):
    code, text = _run(runner, tmp_path, "walk-authority", _delegated(("authority_granted",)))
    assert code == 0, text
    assert "chain length = 3" in text and f"issued by the delegate {AGENT.did}" in text


@pytest.mark.parametrize(
    "trace",
    [
        _delegated(("purchase",)),  # the delegate may buy, not grant
        _delegated(("authority_granted",), root_by=AGENT),  # nobody but the agent granted
        [_grant(AGENT, version="arp/0.1"), _buy(version="arp/0.1")],
        [_buy(grant=None, version="arp/0.1")],  # no grant is not a root of authority
        [_buy()],  # the grant is not in the file
    ],
)
def test_walk_has_to_end_at_the_principal(runner, tmp_path, trace):
    code, text = _run(runner, tmp_path, "walk-authority", trace)
    assert code == 1, text
    assert "chain length" not in text


def test_grants_that_name_each_other_end_the_walk(runner, tmp_path):
    scope = ("authority_granted", "purchase")
    trace = [
        _grant(AGENT, AGENT, scope=scope, rid=GRANT, parent=SECOND, version="arp/0.1"),
        _grant(AGENT, AGENT, scope=scope, rid=SECOND, parent=GRANT, version="arp/0.1"),
        _buy(grant=GRANT, version="arp/0.1"),
    ]
    code, text = _run(runner, tmp_path, "walk-authority", trace)
    assert code == 1 and "in a circle" in text


@pytest.mark.parametrize("trace", [[], [None], [_grant(), 5], [{"receipt_id": "x"}]])
def test_walk_reports_a_file_it_cannot_walk(runner, tmp_path, trace):
    assert _run(runner, tmp_path, "walk-authority", trace)[0] in (1, 2)


def test_walk_reports_an_unknown_start(runner, tmp_path):
    assert _run(runner, tmp_path, "walk-authority", [_grant()], "--start", SECOND)[0] == 2


def test_the_documented_command_runs_from_a_checkout():
    """README and nanda/README.md: there is no installed ``arp`` script."""
    done = subprocess.run(
        [sys.executable, "-m", "arp_cli", "verify", "nanda/nanda_interaction_trace.json"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0, done.stderr
    assert "RuntimeWarning" not in done.stderr
    for doc in ("README.md", "nanda/README.md"):
        text = (REPO_ROOT / doc).read_text()
        assert "python -m arp_cli" in text
        assert "pip install 'sm-arp[cli]'" not in text
