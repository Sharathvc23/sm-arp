"""Seeded random receipts, numbers, timestamps and sizes through the Python and Node
receipt cores, which must answer alike.

* canonical bytes: the same for every random JSON value, and each side verifies what
  the other's bytes were signed over;
* ``amount.cents``: accepted only when it is a whole number within ±(2^53 - 1);
* timestamps: the same instant, or refused by both;
* bounded input: the limits of spec 0.1 §6.1 give the same answer on either side of
  the boundary.

Two differences are known, and asserted here so that a change in either is noticed
(``KNOWN``): offset minutes 60 to 99, and text whose escapes push the canonical form
past 1 MiB. See REVIEW_NOTES.md.

Usage, from the repository root, with ``sdk/typescript`` built::

    python -m interop.arp_fuzz [--seed N] [--count N]
"""

from __future__ import annotations

import argparse
import base64
import copy
import json
import math
import random
import struct
import sys
from datetime import UTC, datetime, timedelta
from typing import Any

from interop.arp_matrix import ask_node
from sm_arp import Identity, bounded_json, build_action, canonical_bytes, issue_receipt
from sm_arp import verify_receipt as python_verify
from sm_arp.receipts import _parse_rfc3339

AGENT = Identity.from_seed(b"\x02" * 32)
PIECES = [
    "a", "Z", "0", " ", '"', "\\", "/", "\n", "\r", "\t", "\b", "\f", "\x00", "\x1f", "\x7f",
    "\x80", "é", "e\u0301", "\u2028", "\u2029", "\ufeff", "\ue000", "\uffff", "ß", "你",
    "\U0001f600", "\U00010000", "\U0010ffff", "__proto__", "constructor", "toString",
]  # fmt: skip


def text(rng: random.Random) -> str:
    return "".join(rng.choice(PIECES) for _ in range(rng.randrange(7)))


def number(rng: random.Random) -> int | float:
    kind = rng.randrange(6)
    if kind == 0:
        return rng.randint(-(2**53) + 1, 2**53 - 1)
    if kind == 1:
        return rng.choice([0, -0.0, 1, -1, 1.0, 2**53 - 1, -(2**53) + 1])
    if kind == 2:
        return rng.random() * 10 ** rng.randint(-30, 12)
    if kind == 3:
        return rng.choice([1e-7, 1e-6, 1.5e-6, 0.1, 5e-324, 123456789.125, 0.000001234])
    while True:
        value = struct.unpack("<d", rng.randbytes(8))[0]
        # NaN and infinity are not JSON; a whole number beyond the safe range is refused.
        if math.isfinite(value) and (not value.is_integer() or abs(value) < 2**53):
            return value  # type: ignore[no-any-return]


def value(rng: random.Random, depth: int = 0) -> Any:
    kind = rng.randrange(8 if depth < 4 else 5)
    if kind < 2:
        return text(rng)
    if kind == 2:
        return number(rng)
    if kind in (3, 4):
        return rng.choice([None, True, False])
    if kind == 5:
        return [value(rng, depth + 1) for _ in range(rng.randrange(5))]
    return {text(rng): value(rng, depth + 1) for _ in range(rng.randrange(6))}


def receipt(payload: dict[str, Any], extension: Any) -> dict[str, Any]:
    return issue_receipt(
        AGENT,
        principal_did=AGENT.did,
        issued_at="2026-06-10T12:00:00Z",
        version="arp/0.2",
        action=build_action(
            category="message_sent", human_summary="Sent a message.", machine_payload=payload
        ),
        extensions={"example.org.fuzz": extension},
    )


def signed(body: dict[str, Any]) -> dict[str, Any]:
    """``body`` signed over its JCS bytes, without the library's own refusals."""
    import jcs

    body = {k: v for k, v in body.items() if k != "signature"}
    body["signature"] = base64.b64encode(AGENT.sign(jcs.canonicalize(body))).decode()
    return body


def canonicalization(rng: random.Random, count: int) -> list[str]:
    problems = []
    values = [value(rng) for _ in range(count)]
    receipts = [
        receipt({"v": value(rng), text(rng): value(rng)}, value(rng)) for _ in range(count // 4)
    ]
    replies = ask_node([{"command": "canonical", "value": v} for v in values])
    for v, reply in zip(values, replies, strict=True):
        if reply.get("canonical") != base64.b64encode(bounded_json.canonicalize(v)).decode():
            problems.append(f"canonical bytes differ for {v!r}: {reply}")
    bare = [{k: x for k, x in r.items() if k != "signature"} for r in receipts]
    replies = ask_node(
        [{"command": "canonical", "value": b} for b in bare]
        + [{"command": "verify", "receipt": r} for r in receipts]
    )
    for r, form, verdict in zip(
        receipts, replies[: len(receipts)], replies[len(receipts) :], strict=True
    ):
        ours = base64.b64encode(canonical_bytes(r, include_signature=False)).decode()
        if form.get("canonical") != ours or not verdict["ok"] or not python_verify(r).ok:
            problems.append(f"receipt {r!r}: {verdict}")
    return problems


def amounts(rng: random.Random, count: int) -> list[str]:
    cents: list[Any] = [
        *(0, 1, -1, 2**53 - 1, -(2**53) + 1, 5.0, -950.0, -0.0),
        *(0.5, -9.5, 1e-9, 9007199254740990.5, 1.0000000000000002),
        *(True, False, None, "5", "5.0", [], [5], {}, {"cents": 5}),
        *(number(rng) for _ in range(count)),
    ]
    base = receipt({}, 1)
    cases = []
    for c in cents:
        body = copy.deepcopy(base)
        body["action"]["amount"] = {"currency": "USD", "cents": c}
        cases.append(signed(body))
    problems = []
    for c, r, reply in zip(
        cents, cases, ask_node([{"command": "verify", "receipt": r} for r in cases]), strict=True
    ):
        whole = isinstance(c, (int, float)) and not isinstance(c, bool) and float(c).is_integer()
        if python_verify(r).ok is not whole or reply["ok"] is not whole:
            problems.append(f"cents={c!r}: whole={whole}, Python {python_verify(r)}, Node {reply}")
    return problems


def _micros(text_: str) -> str | None:
    parsed = _parse_rfc3339(text_)
    if parsed is None:
        return None
    delta = parsed - datetime(1970, 1, 1, tzinfo=UTC)
    return str(delta // timedelta(microseconds=1))


def timestamp(rng: random.Random) -> str:
    odd = rng.random() < 0.5
    day = rng.randint(0, 32) if odd else rng.randint(1, 28)
    month = rng.randint(0, 13) if odd else rng.randint(1, 12)
    year = rng.choice([0, 1, 1900, 1969, 1970, 2000, 2024, 2026, 2100, 9999])
    clock = [rng.randint(0, 25), rng.randint(0, 61), rng.randint(0, 61)]
    if not odd:
        clock = [rng.randint(0, 23), rng.randint(0, 59), rng.randint(0, 59)]
    fraction = rng.choice(["", "", ".5", ".123456", ".1234567", ".000001", ".999999999"])
    offset = "Z"
    if rng.random() < 0.6:
        # Minutes to 59: the rest is a known difference, checked on its own.
        offset = f"{rng.choice('+-')}{rng.randint(0, 25):02d}:{rng.randint(0, 59):02d}"
    return (
        f"{year:04d}-{month:02d}-{day:02d}T"
        f"{clock[0]:02d}:{clock[1]:02d}:{clock[2]:02d}{fraction}{offset}"
    )


def timestamps(rng: random.Random, count: int) -> list[str]:
    fixed = [
        "2026-06-10T24:00:00Z", "2026-06-10T24:00:00+01:00", "2026-06-10t12:00:00Z",
        "2026-06-10T12:00:00z", "2026-06-10 12:00:00Z", "2026-06-10T12:00:00",
        "2026-06-10T12:00Z", "2026-06-10T12:00:00Z\n", "20260610T120000Z", "2026-06-10",
        "2026-W24-3T12:00:00Z", "2026-06-10T12:00:00,5Z", "2026-06-10T12:00:00+0100",
        "2026-06-10T12:00:00-00:00", "9999-12-31T23:59:59-01:00", "0001-01-01T00:00:00+01:00",
        "", "Z", "٢٠٢٦-06-10T12:00:00Z",
    ]  # fmt: skip
    cases = [*fixed, *(timestamp(rng) for _ in range(count))]
    replies = ask_node([{"command": "instant", "text": t} for t in cases])
    problems = [
        f"timestamp {t!r}: Python {_micros(t)}, Node {reply}"
        for t, reply in zip(cases, replies, strict=True)
        if _micros(t) != reply.get("micros")
    ]
    read = sum(_micros(t) is not None for t in cases)
    if not count // 4 < read < len(cases) - count // 10:
        problems.append(f"the timestamps are one-sided: {read} of {len(cases)} are valid")
    return problems


def nested(depth: int) -> Any:
    out: Any = 0
    for _ in range(depth):
        out = [out]
    return out


def bounds() -> list[str]:
    limit = bounded_json.MAX_BYTES
    cases = [
        ("depth 24", nested(24), True),
        ("depth 25", nested(25), False),
        ("20,000 values", [0] * 19_999, True),
        ("20,001 values", [0] * 20_000, False),
        ("1 MiB of text", "a" * (limit - 2), True),
        ("1 MiB and a byte", "a" * (limit - 1), False),
        ("1 MiB of two-byte text", "é" * ((limit - 2) // 2), True),
        ("over 1 MiB of two-byte text", "é" * (limit // 2), False),
    ]
    problems = []
    replies = ask_node([{"command": "canonical", "value": v} for _, v, _ in cases])
    parsed = ask_node([{"command": "parse", "text": json.dumps(v)} for _, v, _ in cases[:4]])
    for (name, v, accepted), reply in zip(cases, replies, strict=True):
        try:
            bounded_json.canonicalize(v)
            python = True
        except ValueError:
            python = False
        if (python, reply["ok"]) != (accepted, accepted):
            problems.append(f"{name}: Python {python}, Node {reply['ok']}, expected {accepted}")
    for (name, v, accepted), reply in zip(cases[:4], parsed, strict=True):
        try:
            bounded_json.loads(json.dumps(v))
            python = True
        except ValueError:
            python = False
        if (python, reply["ok"]) != (accepted, accepted):
            problems.append(f"parse {name}: Python {python}, Node {reply['ok']}")
    return problems


def known() -> list[str]:
    """The recorded differences. A line here means one of them has changed."""
    problems = []
    late_offset = "2026-06-10T12:00:00+00:99"
    escapes = "\x01" * 200_000  # 200 kB of text, 1.2 MB once written as \u0001
    when, size = ask_node(
        [{"command": "instant", "text": late_offset}, {"command": "canonical", "value": escapes}]
    )
    if _micros(late_offset) is None or when["ok"]:
        problems.append("KNOWN offset minutes 60-99: no longer Python accepts, Node refuses")
    if len(bounded_json.canonicalize(escapes)) <= bounded_json.MAX_BYTES or size["ok"]:
        problems.append("KNOWN escaped size: no longer Python accepts, Node refuses")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").partition("\n\n")[0])
    parser.add_argument("--seed", type=int, default=20261230)
    parser.add_argument("--count", type=int, default=4000)
    args = parser.parse_args()
    rng = random.Random(args.seed)
    problems = [
        *canonicalization(rng, args.count),
        *amounts(rng, args.count),
        *timestamps(rng, args.count),
        *bounds(),
        *known(),
    ]
    print(f"seed {args.seed}, {args.count} per property: {len(problems)} problems")
    for problem in problems[:20]:
        print("  " + problem[:600])
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
