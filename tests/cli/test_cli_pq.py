"""``arp verify`` and ``arp render`` tell the truth about post-quantum signatures.

Spec: ``spec/arp/0.1/pq-signatures.md`` §5.4: a ``not-checked`` signature is never
displayed as verified. Needs the ``pq`` extra to build hybrid receipts.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from arp_cli import render as _render
from arp_cli.cli import app
from sm_arp import Identity, build_action, issue_receipt
from sm_arp.tests.pq_support import flip_pq_signature, forge, pq_signer, pub_of, require_pq

from .conftest import strip_ansi


@pytest.fixture(autouse=True)
def needs_pq() -> None:
    require_pq()


def _issue(issuer: Identity, pq: Any, **kw: Any) -> dict[str, Any]:
    return issue_receipt(
        issuer,
        principal_did=issuer.did,
        action=build_action(category="message_sent", human_summary="Sent it."),
        issued_at="2026-12-01T10:00:00Z",
        pq_signer=pq,
        **kw,
    )


def _write(tmp_path: Path, receipt: dict[str, Any], name: str = "r.json") -> str:
    path = tmp_path / name
    path.write_text(json.dumps(receipt))
    return str(path)


def test_an_unchecked_signature_is_not_reported_as_verified(runner, tmp_path: Path) -> None:
    issuer, pq = Identity.generate(), pq_signer()
    small = _write(tmp_path, _issue(issuer, pq, include_pq_pub=False))
    result = runner.invoke(app, ["verify", small])
    text = strip_ansi(result.output)
    assert result.exit_code == 0, text
    assert "post-quantum signature present, NOT checked: key-unavailable" in text
    assert "verified" not in text.split("NOT checked")[-1]
    assert "NOT checked." in text


def test_policy_and_trusted_keys(runner, tmp_path: Path) -> None:
    issuer, pq = Identity.generate(), pq_signer()
    path = _write(tmp_path, _issue(issuer, pq))

    inline = strip_ansi(runner.invoke(app, ["verify", path]).output)
    assert "key NOT trusted (no --pq-key for this issuer)" in inline
    assert "post-quantum: signature verified" not in inline

    refused = runner.invoke(app, ["verify", path, "--pq-policy", "pq-required"])
    assert refused.exit_code == 1
    assert "key-untrusted" in strip_ansi(refused.output) or "pq_signature" in strip_ansi(
        refused.output
    )

    key = f"{issuer.did}={pub_of(pq)}"
    trusted = runner.invoke(app, ["verify", path, "--pq-policy", "pq-required", "--pq-key", key])
    text = strip_ansi(trusted.output)
    assert trusted.exit_code == 0, text
    assert "key from resolver" in text and "All 1 receipt(s) verified" in text

    # The key is trusted for the issuer it is given for, not for another.
    other = f"{Identity.generate().did}={pub_of(pq)}"
    elsewhere = runner.invoke(
        app, ["verify", path, "--pq-policy", "pq-required", "--pq-key", other]
    )
    assert elsewhere.exit_code == 1

    classical = runner.invoke(app, ["verify", path, "--pq-policy", "classical"])
    assert classical.exit_code == 0
    assert "NOT checked: policy-classical" in strip_ansi(classical.output)


def test_a_wrong_signature_fails_and_bad_options_are_errors(runner, tmp_path: Path) -> None:
    issuer, pq = Identity.generate(), pq_signer()
    bad = _write(tmp_path, forge(_issue(issuer, pq), issuer, flip_pq_signature))
    result = runner.invoke(app, ["verify", bad])
    assert result.exit_code == 1 and "pq_signature" in strip_ansi(result.output)

    good = _write(tmp_path, _issue(issuer, pq), "good.json")
    assert runner.invoke(app, ["verify", good, "--pq-policy", "PQ-REQUIRED"]).exit_code == 2
    assert runner.invoke(app, ["verify", good, "--pq-key", "no-equals-sign"]).exit_code == 2
    assert runner.invoke(app, ["verify", good, "--pq-key", f"{issuer.did}=zzz"]).exit_code == 2


def test_render_marks_an_unchecked_signature() -> None:
    issuer, pq = Identity.generate(), pq_signer()
    label, _, detail = _render._verify_status(_issue(issuer, pq, include_pq_pub=False))
    assert label == "VERIFIED (Ed25519 only)"
    assert "NOT checked" in detail
    # Only the receipt vouches for its key: not a verified post-quantum signature.
    label, _, detail = _render._verify_status(_issue(issuer, pq))
    assert label == "VERIFIED (Ed25519 only)" and "NOT trusted" in detail


def _resolver_for(issuer: Identity, pq: Any) -> Any:
    def resolve(issuer_did: str, alg: str, kid: str) -> bytes | None:
        return pq.public_key_bytes() if issuer_did == issuer.did else None

    return resolve


def test_render_with_a_trusted_key_is_verified() -> None:
    issuer, pq = Identity.generate(), pq_signer()
    receipt = _issue(issuer, pq)
    label = _render._verify_status(receipt, pq_key_resolver=_resolver_for(issuer, pq))[0]
    assert label == "VERIFIED"


# An Ed25519 forger who replaced the ML-DSA entry with one under their own key
# gets the same output as the genuine receipt only if the CLI calls an inline
# key "verified". It must not.
def test_verify_does_not_call_a_key_only_the_receipt_vouches_for_verified(
    runner, tmp_path: Path
) -> None:
    issuer, pq = Identity.generate(), pq_signer()
    path = _write(tmp_path, _issue(issuer, pq))
    result = runner.invoke(app, ["verify", path])
    text = strip_ansi(result.output)
    assert result.exit_code == 0, text
    assert "key NOT trusted" in text
    assert "post-quantum signature verified on" not in text
    assert "All 1 receipt(s) verified" not in text
    assert "under a key that is NOT trusted" in text


def test_render_never_shows_a_bad_ml_dsa_signature_with_the_outcome_glyph(
    runner, tmp_path: Path
) -> None:
    issuer, pq = Identity.generate(), pq_signer()
    receipt = forge(_issue(issuer, pq), issuer, flip_pq_signature)
    label, _, _ = _render._verify_status(receipt)
    assert label == "PQ SIGNATURE FAILED"
    text = strip_ansi(_render.render_receipt(receipt))
    assert "✓" not in text
    assert "do not rely on these contents" in text
    out = strip_ansi(runner.invoke(app, ["render", _write(tmp_path, receipt)]).output)
    assert "PQ SIGNATURE FAILED" in out and "✓" not in out
    trace = strip_ansi(_render.render_trace([receipt]))
    assert "PQ SIGNATURE FAILED" in trace and "✓" not in trace


def test_render_takes_the_same_pq_policy_option_as_verify(runner, tmp_path: Path) -> None:
    issuer, pq = Identity.generate(), pq_signer()
    receipt = _issue(issuer, pq)
    path = _write(tmp_path, receipt)

    required = strip_ansi(runner.invoke(app, ["render", path, "--pq-policy", "pq-required"]).output)
    assert "PQ REQUIRED, NOT MET" in required and "✓" not in required

    key = f"{issuer.did}={pub_of(pq)}"
    trusted = runner.invoke(app, ["render", path, "--pq-policy", "pq-required", "--pq-key", key])
    text = strip_ansi(trusted.output)
    assert trusted.exit_code == 0, text
    assert "VERIFIED" in text and "✓" in text and "Ed25519 only" not in text

    classical = strip_ansi(runner.invoke(app, ["render", path, "--pq-policy", "classical"]).output)
    assert "NOT checked: policy-classical" in classical

    plain = issue_receipt(
        issuer,
        principal_did=issuer.did,
        action=build_action(category="message_sent", human_summary="Sent it."),
        issued_at="2026-12-01T10:00:00Z",
    )
    trace = strip_ansi(
        runner.invoke(
            app, ["render", _write(tmp_path, [plain], "t.json"), "--pq-policy", "pq-required"]
        ).output
    )
    assert "PQ REQUIRED, NOT MET" in trace

    assert runner.invoke(app, ["render", path, "--pq-policy", "PQ-REQUIRED"]).exit_code == 2
    assert runner.invoke(app, ["render", path, "--pq-key", "no-equals-sign"]).exit_code == 2
