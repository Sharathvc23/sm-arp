"""Generate the JSON-text vectors (``vectors/arp/0.1-json/``).

The vectors in ``vectors/arp/0.1/`` hold each receipt as a JSON value, which
cannot say how the receipt was written: a parser has already dropped one of two
members with the same name, and has already rounded an integer beyond 2^53 - 1.
These vectors hold the receipt as the JSON text a verifier receives, in
``receipt_text``, so that what spec §6.3 step 1 asks of the parser can be
tested (spec.md §6.1, §6.3).

Deterministic: the keys are those of ``_vector_gen``. Run::

    python -m conformance.arp._json_vector_gen
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

from conformance.arp._vector_gen import (
    COUNTERPARTY_DID,
    ISSUER_SK,
    base_receipt,
    keys_b64,
    sign_receipt,
    signing_bytes,
)

OUTPUT_DIR = Path(__file__).resolve().parent.parent.parent / "vectors" / "arp" / "0.1-json"


def _purchase(receipt_id: str, summary: str, cents: int | float) -> dict:
    r = base_receipt(
        receipt_id=receipt_id,
        issued_at="2026-05-21T22:45:00Z",
        category="purchase",
        human_summary=summary,
    )
    r["action"]["counterparty_did"] = COUNTERPARTY_DID
    r["action"]["amount"] = {"currency": "USD", "cents": cents}
    return r


def _text(receipt: dict) -> str:
    return json.dumps(receipt, ensure_ascii=False, separators=(",", ":"))


def emit(name: str, description: str, expected: str, text: str, reason: str | None) -> None:
    body: dict = {
        "id": name,
        "description": description,
        "spec_ref": "spec.md §6.1, §6.3",
        "expected_outcome": expected,
    }
    if reason is not None:
        body["reason"] = reason
    body["private_keys"] = keys_b64()
    body["receipt_text"] = text
    path = OUTPUT_DIR / f"{name}.json"
    path.write_text(json.dumps(body, indent=2, ensure_ascii=False) + "\n")
    print(f"  wrote {path.relative_to(OUTPUT_DIR.parent.parent.parent)}")


def duplicate_member_name() -> None:
    r = _purchase(
        "01010101-0101-4101-8101-010101010101", "Paid Toscanini's $9.50 for two scoops.", -95000
    )
    sign_receipt(ISSUER_SK, r)
    # The signature covers cents = -95000, the member a parser that keeps the last
    # of two duplicates sees. One that keeps the first sees -950, matching the
    # summary.
    text = _text(r).replace('"cents":-95000', '"cents":-950,"cents":-95000')
    assert text.count('"cents"') == 2
    emit(
        "01-duplicate-member-name",
        "action.amount has two members named `cents`, -950 and -95000. The signature "
        "is valid over the receipt with the second; a reader that keeps the first "
        "sees another amount than the one signed. A conforming verifier MUST reject "
        "the text when it parses it.",
        "parse_fail",
        text,
        "duplicate_json_key",
    )


def integer_beyond_safe_range() -> None:
    r = _purchase(
        "02020202-0202-4202-8202-020202020202", "Paid Toscanini's for two scoops.", -(2**53 + 1)
    )
    # Signed over the nearest double, as a JCS writer that does not refuse it signs.
    rounded = {**r, "action": {**r["action"], "amount": {"currency": "USD", "cents": -(2.0**53)}}}
    r["signature"] = base64.b64encode(ISSUER_SK.sign(signing_bytes(rounded))).decode("ascii")
    emit(
        "02-integer-beyond-safe-range",
        "action.amount.cents is written as -9007199254740993, one beyond -(2^53 - 1). "
        "A parser that reads numbers as doubles reads -9007199254740992, and the "
        "signature verifies over that: it does not commit to the amount written. A "
        "conforming verifier MUST reject the text when it parses it.",
        "parse_fail",
        _text(r),
        "unsafe_integer",
    )


def integer_at_safe_limit() -> None:
    r = _purchase(
        "03030303-0303-4303-8303-030303030303", "Paid Toscanini's for two scoops.", -(2**53 - 1)
    )
    sign_receipt(ISSUER_SK, r)
    emit(
        "03-integer-at-safe-limit",
        "action.amount.cents is written as -9007199254740991, -(2^53 - 1), which a "
        "double holds exactly. A conforming verifier MUST parse the text and accept "
        "the receipt.",
        "verify_pass",
        _text(r),
        None,
    )


def main() -> int:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    duplicate_member_name()
    integer_beyond_safe_range()
    integer_at_safe_limit()
    print("\nDone. 3 vectors generated.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
