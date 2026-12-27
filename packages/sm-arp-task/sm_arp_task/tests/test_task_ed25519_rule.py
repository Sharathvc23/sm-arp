"""Evaluator and status signatures are verified by the Ed25519 rule of spec §6.3,
as receipts are and as the Node SDK verifies them: an R of small order is
refused even where the equation holds. The shared vectors pin the same cases
for both SDKs (``zero-nonce-*`` in ``vectors/task-evaluation`` and
``vectors/task-status``)."""

from __future__ import annotations

import base64
import hashlib

import pytest
from cryptography.exceptions import InvalidSignature
from sm_arp_task import task_evaluator, task_status, task_support

from sm_arp import Identity
from sm_arp import identity as core_identity
from sm_arp.identity import pubkey_from_did

ORDER = 2**252 + 27742317777372353535851937790883648493
SEED = b"z" * 32
SIGNER = Identity.from_seed(SEED)
#: A point of order 8 (spec vector 48).
ORDER_8 = bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")


def zero_nonce(message: bytes) -> bytes:
    """R = the identity point, S = k*a: what a signer whose nonce is 0 writes."""
    h = bytearray(hashlib.sha512(SEED).digest()[:32])
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    public = pubkey_from_did(SIGNER.did).public_bytes_raw()
    r_point = bytes([1]) + bytes(31)
    k = int.from_bytes(hashlib.sha512(r_point + public + message).digest(), "little")
    return r_point + ((k % ORDER) * int.from_bytes(h, "little") % ORDER).to_bytes(32, "little")


def _evaluation(signature: bytes) -> dict[str, str]:
    body = {"evaluator_did": SIGNER.did, "criterion_id": "c", "result": "pass"}
    return {**body, "signature": base64.b64encode(signature).decode()}


def _evaluation_bytes() -> bytes:
    body = {"evaluator_did": SIGNER.did, "criterion_id": "c", "result": "pass"}
    return task_evaluator._DOMAIN + task_evaluator._canonical(body)


def test_an_honest_signature_verifies() -> None:
    message = _evaluation_bytes()
    assert task_evaluator._verified_signature(_evaluation(SIGNER.sign(message)))
    task_support.verify_ed25519(pubkey_from_did(SIGNER.did), SIGNER.sign(message), message)


def test_the_plain_check_would_accept_a_zero_nonce_signature() -> None:
    """The case this guards: the equation holds, so OpenSSL accepts it."""
    message = _evaluation_bytes()
    pubkey_from_did(SIGNER.did).verify(zero_nonce(message), message)  # no exception


@pytest.mark.parametrize(
    "forge",
    [
        zero_nonce,
        lambda m: ORDER_8 + bytes(32),
        lambda m: (
            lambda s: s[:32] + (int.from_bytes(s[32:], "little") + ORDER).to_bytes(32, "little")
        )(SIGNER.sign(m)),
    ],
    ids=["R-identity", "R-order-8", "S-plus-L"],
)
def test_signatures_outside_the_rule_are_refused(forge: object) -> None:
    message = _evaluation_bytes()
    signature = forge(message)  # type: ignore[operator]
    with pytest.raises(InvalidSignature):
        task_support.verify_ed25519(pubkey_from_did(SIGNER.did), signature, message)
    assert not task_evaluator._verified_signature(_evaluation(signature))


def test_status_signatures_use_the_rule() -> None:
    domain = task_status._CHECKPOINT_DOMAIN
    body = {"log_id": SIGNER.did, "tree_size": 1}
    message = task_status._signed_body(body, domain)
    honest = {**body, "signature": base64.b64encode(SIGNER.sign(message)).decode()}
    forged = {**body, "signature": base64.b64encode(zero_nonce(message)).decode()}
    assert task_status._verify_signed(honest, SIGNER.did, domain)
    assert not task_status._verify_signed(forged, SIGNER.did, domain)


def test_against_sm_arp_0_9_0_the_plain_check_is_used(monkeypatch: pytest.MonkeyPatch) -> None:
    """sm-arp 0.9.0, which this package accepts, has no verify_ed25519: the
    package still imports and verifies there, with the plain check."""
    monkeypatch.delattr(core_identity, "verify_ed25519")
    message = _evaluation_bytes()
    key = pubkey_from_did(SIGNER.did)
    task_support.verify_ed25519(key, SIGNER.sign(message), message)
    task_support.verify_ed25519(key, zero_nonce(message), message)  # accepted there, as before
    with pytest.raises(InvalidSignature):
        task_support.verify_ed25519(key, SIGNER.sign(message + b"x"), message)
