"""An amount is money in an ISO 4217 currency (spec §4.2, issue #57).

``spec/arp/0.1/iso4217.json`` is the list; the schema's enum and
``sm_arp.currencies`` are generated from it and must not drift from it.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from arp_cli.render import _format_amount
from conformance.arp import validate_schema
from conformance.arp._iso4217_gen import LIST
from sm_arp import Identity, build_action, issue_receipt, verify_receipt
from sm_arp.currencies import ISO4217_PUBLISHED, MINOR_UNITS
from sm_arp.tests.unchecked import sign_unchecked

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "schema" / "arp" / "0.1" / "common.schema.json"
VECTORS = ROOT / "vectors" / "arp" / "0.1"


def test_the_schema_and_the_library_hold_the_published_list() -> None:
    data = json.loads(LIST.read_text())
    enum = json.loads(SCHEMA.read_text())["$defs"]["iso4217Currency"]["enum"]
    assert enum == list(data["currencies"]) == list(MINOR_UNITS)
    assert dict(MINOR_UNITS) == data["currencies"]
    assert data["published"] == ISO4217_PUBLISHED
    assert set(MINOR_UNITS.values()) <= {0, 2, 3, 4}
    excluded = set(data["excluded"]["funds"]) | set(data["excluded"]["no_minor_unit"])
    assert not excluded & set(MINOR_UNITS)


@pytest.mark.parametrize(
    ("code", "places"), [("USD", 2), ("EUR", 2), ("INR", 2), ("JPY", 0), ("KWD", 3)]
)
def test_minor_units(code: str, places: int) -> None:
    assert MINOR_UNITS[code] == places


NOT_CURRENCIES = ["BTC", "ETH", "XAU", "XAG", "XDR", "XTS", "XXX", "USN", "CLF", "ABC"]


@pytest.mark.parametrize("code", NOT_CURRENCIES)
def test_what_is_not_a_currency_is_refused(code: str) -> None:
    v = json.loads((VECTORS / "01-basic-purchase.json").read_text())
    issuer = Identity.from_seed(bytes(32))
    receipt = copy.deepcopy(v["receipt"])
    receipt["issuer_did"] = issuer.did
    receipt["action"]["amount"]["currency"] = code
    sign_unchecked(receipt, issuer)
    result = verify_receipt(receipt)
    assert (result.ok, result.stage) == (False, "structure"), result
    assert "ISO 4217" in result.detail
    assert not validate_schema(receipt).ok
    with pytest.raises(ValueError, match="ISO 4217"):
        issue_receipt(
            issuer,
            principal_did=issuer.did,
            action=build_action(
                category="message_sent", human_summary="x", amount_cents=1, currency=code
            ),
        )


@pytest.mark.parametrize(
    ("amount", "text"),
    [
        ({"currency": "USD", "cents": -950}, "-USD 9.50"),
        ({"currency": "USD", "cents": 123456789}, "+USD 1,234,567.89"),
        ({"currency": "JPY", "cents": -1500}, "-JPY 1,500"),
        ({"currency": "KWD", "cents": 1005}, "+KWD 1.005"),
        ({"currency": "EUR", "cents": 5}, "+EUR 0.05"),
        ({"currency": "USD", "cents": -(2**53 - 1)}, "-USD 90,071,992,547,409.91"),
    ],
)
def test_an_amount_is_shown_in_its_currency_minor_unit(amount: dict, text: str) -> None:
    assert _format_amount(amount) == text
