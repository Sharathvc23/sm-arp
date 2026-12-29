"""An identifier matches its format as a whole, and ``issued_at`` names an instant.

Spec: ``spec.md`` §3.1, §3.3. Needs no ``pq`` extra.

WAYS TO GET A SECOND RECEIPT UNDER THE SAME NAME (each has a test)
  1. an identifier followed by a line feed, which ``$`` in a Python pattern
     still matches       -> ``test_identifier_with_trailing_text_is_rejected``
  2. the same, in tolerant mode, which is about unknown categories and members
     and not about what an id is             -> same test, ``mode`` parameter
  3. a timestamp of the right shape that names no moment
                         -> ``test_issued_at_that_names_no_instant_is_rejected``
Vectors ``32``, ``33`` and ``34`` carry one receipt of each kind.
"""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
from typing import Any

import pytest

from sm_arp import Identity, build_action, canonical_bytes, issue_receipt, verify_receipt
from sm_arp.receipts import _parse_rfc3339

_VECTORS = Path(__file__).resolve().parents[2] / "vectors" / "arp" / "0.1"
_HASH = "sha256:" + "ab" * 32
_UUID_A = "22222222-2222-4222-8222-222222222222"
_UUID_B = "33333333-3333-4333-8333-333333333333"

# (holder, member): the identifiers of §3.3.
_IDENTIFIERS = [
    ("receipt", "receipt_id"),
    ("receipt", "issuer_did"),
    ("receipt", "principal_did"),
    ("receipt", "issued_at"),
    ("receipt", "previous_receipt_hash"),
    ("action", "counterparty_did"),
    ("action", "reversal_of_receipt_id"),
    ("action", "granted_by_receipt_id"),
]


def _sign(body: dict[str, Any], issuer: Identity) -> dict[str, Any]:
    """Sign ``body`` as it stands, bypassing ``issue_receipt``'s input checks."""
    body = copy.deepcopy(body)
    body.pop("signature", None)
    body["signature"] = base64.b64encode(
        issuer.sign(canonical_bytes(body, include_signature=False))
    ).decode()
    return body


@pytest.fixture(scope="module")
def issuer() -> Identity:
    return Identity.generate()


@pytest.fixture
def full(issuer: Identity) -> dict[str, Any]:
    """A signed receipt that carries every identifier, optional ones included."""
    receipt = issue_receipt(
        issuer,
        principal_did=issuer.did,
        action=build_action(category="message_sent", human_summary="Sent the figures."),
    )
    receipt["previous_receipt_hash"] = _HASH
    receipt["action"]["counterparty_did"] = Identity.generate().did
    receipt["action"]["reversal_of_receipt_id"] = _UUID_A
    receipt["action"]["granted_by_receipt_id"] = _UUID_B
    return _sign(receipt, issuer)


def _holder(receipt: dict[str, Any], holder: str) -> dict[str, Any]:
    owner: dict[str, Any] = receipt if holder == "receipt" else receipt["action"]
    return owner


@pytest.mark.parametrize("mode", ["strict", "tolerant"])
def test_the_full_receipt_verifies(full: dict[str, Any], mode: str) -> None:
    """The control: with nothing appended, the receipt the tests below start from
    verifies. Without it they could pass for an unrelated reason."""
    result = verify_receipt(full, mode=mode)
    assert result.ok, result


@pytest.mark.parametrize("suffix", ["\n", "\r\n", " ", "\t", "\n\n", "x\n", "\x00"])
@pytest.mark.parametrize(("holder", "member"), _IDENTIFIERS)
@pytest.mark.parametrize("mode", ["strict", "tolerant"])
def test_identifier_with_trailing_text_is_rejected(
    issuer: Identity, full: dict[str, Any], mode: str, holder: str, member: str, suffix: str
) -> None:
    """Validly signed over the value as written, so only the format check stands
    between this receipt and acceptance."""
    _holder(full, holder)[member] += suffix
    result = verify_receipt(_sign(full, issuer), mode=mode)
    assert not result.ok and result.stage == "structure", result
    assert member in result.detail


@pytest.mark.parametrize("prefix", ["\n", " ", "\t"])
@pytest.mark.parametrize(("holder", "member"), _IDENTIFIERS)
def test_identifier_with_leading_text_is_rejected(
    issuer: Identity, full: dict[str, Any], holder: str, member: str, prefix: str
) -> None:
    owner = _holder(full, holder)
    owner[member] = prefix + owner[member]
    result = verify_receipt(_sign(full, issuer))
    assert not result.ok and result.stage == "structure", result


@pytest.mark.parametrize("value", [None, 7, True, 1.5, [], {}, ["x"]])
@pytest.mark.parametrize(("holder", "member"), _IDENTIFIERS)
def test_identifier_of_the_wrong_type_is_a_rejection(
    issuer: Identity, full: dict[str, Any], holder: str, member: str, value: Any
) -> None:
    _holder(full, holder)[member] = value
    result = verify_receipt(_sign(full, issuer))
    assert not result.ok and result.stage == "structure", result


@pytest.mark.parametrize(
    ("member", "value"),
    [
        ("receipt_id", "22222222-2222-1222-8222-222222222222"),  # version 1, not 4
        ("receipt_id", "22222222-2222-4222-C222-222222222222"),  # upper case
        ("previous_receipt_hash", "sha256:" + "AB" * 32),
        ("previous_receipt_hash", "sha256:" + "ab" * 31),
        ("previous_receipt_hash", "ab" * 32),
        ("issued_at", "2026-06-07T00:00:00+00:00"),
        ("issued_at", "2026-06-07T00:00:00.5Z"),
        ("issued_at", "2026-06-07 00:00:00Z"),
        ("issued_at", "2026-06-07t00:00:00z"),
    ],
)
def test_identifier_in_another_format_is_rejected(
    issuer: Identity, full: dict[str, Any], member: str, value: str
) -> None:
    full[member] = value
    result = verify_receipt(_sign(full, issuer))
    assert not result.ok and result.stage == "structure", result


def test_a_long_bad_identifier_is_not_echoed_in_full(
    issuer: Identity, full: dict[str, Any]
) -> None:
    full["previous_receipt_hash"] = "x" * 100_000
    result = verify_receipt(_sign(full, issuer))
    assert not result.ok and result.stage == "structure"
    assert len(result.detail) < 300


def test_absent_optional_identifiers_are_fine(issuer: Identity, full: dict[str, Any]) -> None:
    del full["previous_receipt_hash"]
    for name in ("counterparty_did", "reversal_of_receipt_id", "granted_by_receipt_id"):
        del full["action"][name]
    assert verify_receipt(_sign(full, issuer)).ok


# ── issued_at names an instant ─────────────────────────────────────


@pytest.mark.parametrize(
    "issued_at",
    [
        "2026-13-45T99:99:99Z",  # vector 34
        "2026-00-10T10:00:00Z",
        "2026-02-30T10:00:00Z",
        "2025-02-29T10:00:00Z",  # not a leap year
        "2026-06-07T24:00:00Z",
        "2026-06-07T10:60:00Z",
        "2026-06-07T23:59:60Z",  # a leap second cannot be compared as an instant
        "0000-01-01T00:00:00Z",
    ],
)
@pytest.mark.parametrize("mode", ["strict", "tolerant"])
def test_issued_at_that_names_no_instant_is_rejected(
    issuer: Identity, full: dict[str, Any], mode: str, issued_at: str
) -> None:
    full["issued_at"] = issued_at
    result = verify_receipt(_sign(full, issuer), mode=mode)
    assert not result.ok and result.stage == "structure", result
    assert "instant" in result.detail


@pytest.mark.parametrize(
    "value",
    [
        "2026-06-07T24:00:00Z",  # Python 3.14 reads it as the next day's midnight
        "2026-06-07T24:00:00+02:00",
        "2026-06-07T10:00:00+05:75",  # Python reads it as +06:15
        "2026-06-07T10:00:00-05:60",
        "2026-06-07T10:00:00+24:00",
    ],
)
def test_a_time_outside_the_ranges_of_rfc_3339_is_not_a_time(value: str) -> None:
    """RFC 3339 §5.6: hours 00-23 and minutes 00-59, of the day and of the offset.
    Which others ``datetime.fromisoformat`` takes depends on the Python version."""
    assert _parse_rfc3339(value) is None


def test_the_last_time_and_offset_of_the_day_are_times() -> None:
    assert _parse_rfc3339("2026-06-07T23:59:59.999999+23:59") is not None


@pytest.mark.parametrize(
    "issued_at",
    [
        "2024-02-29T23:59:59Z",
        "2026-12-31T00:00:00Z",
        "9999-12-31T23:59:59Z",
        "1970-01-01T00:00:00Z",
    ],
)
def test_real_instants_are_accepted(issuer: Identity, full: dict[str, Any], issued_at: str) -> None:
    full["issued_at"] = issued_at
    assert verify_receipt(_sign(full, issuer)).ok


# ── the vectors ────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "name",
    [
        "32-issuer-did-trailing-newline",
        "33-receipt-id-trailing-newline",
        "34-issued-at-names-no-instant",
    ],
)
@pytest.mark.parametrize("mode", ["strict", "tolerant"])
def test_vectors_are_rejected_by_the_library(name: str, mode: str) -> None:
    vector = json.loads((_VECTORS / f"{name}.json").read_text())
    result = verify_receipt(vector["receipt"], mode=mode)
    assert not result.ok and result.stage == "structure", result
