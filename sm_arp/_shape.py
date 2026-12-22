"""The shape of a receipt's members, as the JSON Schemas in ``schema/arp/0.1/``
constrain them.

``receipts._check_structure`` checks what a receipt cannot do without: the
required members, the version, the action's category and outcome, and the
identifiers. This module checks everything else the schemas say, so that the
library rejects every receipt the schemas reject:

* ``action``: no member the schema does not define, a ``human_summary`` that is
  not empty, ``counterparty_label``, ``amount`` and ``machine_payload``, and what
  ``machine_payload`` must carry for the categories ``other``,
  ``authority_granted`` and ``authority_revoked``;
* ``authority_chain``, ``evidence``, ``jurisdiction``, ``accessibility`` and
  ``extensions``.

The rules are the same in strict and tolerant mode. Tolerance covers two things
only, an unknown top-level member and an unknown category (spec §3, §7), and both
are decided before this module is reached.

Each rule below is built from five small checks (text, integer, boolean, array,
object) and is named and ordered as in the schema file it mirrors.
``sm_arp/tests/test_schema_shape.py`` compares this module with the schemas
themselves on mutated receipts.

A pattern is always matched against the whole value (``fullmatch``): in Python a
``$`` also matches before a final line feed.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from typing import Any

from .bounded_json import MAX_SAFE_INTEGER
from .currencies import MINOR_UNITS

#: ``(value, where) -> why it is wrong``, or ``None`` when it is right. ``where``
#: is the member's path in the receipt, for the message.
Check = Callable[[Any, str], "str | None"]


def _any(value: Any, where: str) -> str | None:
    """A member whose value the schema leaves open, or that is checked elsewhere."""
    return None


def _text(
    pattern: str | None = None, *, form: str = "", min_len: int = 0, max_len: int | None = None
) -> Check:
    """A string: at least ``min_len`` and at most ``max_len`` code points, and
    matching ``pattern`` as a whole. ``form`` says in words what ``pattern`` is."""
    compiled = re.compile(pattern) if pattern is not None else None

    def check(value: Any, where: str) -> str | None:
        if not isinstance(value, str):
            return f"{where} is not a string"
        if len(value) < min_len:
            return f"{where} is empty"
        if max_len is not None and len(value) > max_len:
            return f"{where} is longer than {max_len} code points"
        if compiled is not None and not compiled.fullmatch(value):
            return f"{where} {value[:80]!r} is not {form}"
        return None

    return check


def _one_of(*allowed: str) -> Check:
    def check(value: Any, where: str) -> str | None:
        if not isinstance(value, str) or value not in allowed:
            return f"{where} is not one of {', '.join(allowed)}"
        return None

    return check


def _integer(value: Any, where: str) -> str | None:
    """A JSON Schema ``integer``: a whole number, however the JSON text spelled it
    (``5`` and ``5.0`` are the same number and canonicalize to the same bytes).
    ``true`` and ``false`` are not numbers. It lies within ±(2^53 - 1), the
    integers an IEEE-754 double holds exactly: beyond them two integers can share
    canonical bytes, and so a signature (spec §6.1)."""
    if isinstance(value, bool):
        return f"{where} is not an integer"
    if isinstance(value, int) or (isinstance(value, float) and value.is_integer()):
        if abs(value) > MAX_SAFE_INTEGER:
            return f"{where} is outside -(2^53 - 1) .. 2^53 - 1"
        return None
    return f"{where} is not an integer"


def _boolean(value: Any, where: str) -> str | None:
    return None if isinstance(value, bool) else f"{where} is not true or false"


def _array(item: Check, *, min_items: int = 0, unique: bool = False) -> Check:
    """An array whose every element passes ``item``. ``unique`` is used only for
    arrays of strings."""

    def check(value: Any, where: str) -> str | None:
        if not isinstance(value, list):
            return f"{where} is not an array"
        if len(value) < min_items:
            return f"{where} is empty"
        for index, element in enumerate(value):
            problem = item(element, f"{where}[{index}]")
            if problem is not None:
                return problem
        if unique and len(set(value)) != len(value):
            return f"{where} repeats a value"
        return None

    return check


def _object(
    members: Mapping[str, Check] | None = None,
    *,
    required: tuple[str, ...] = (),
    others: Check | None = None,
    other_names: str | None = None,
) -> Check:
    """An object. ``members`` are the ones the schema names, each with its check;
    ``required`` must be present. A member the schema does not name is refused,
    unless ``others`` is given: then its value must pass ``others``, and its name
    must match ``other_names`` as a whole when that is given."""
    named = dict(members or {})
    name_pattern = re.compile(other_names) if other_names is not None else None

    def check(value: Any, where: str) -> str | None:
        if not isinstance(value, dict):
            return f"{where} is not an object"
        for name in required:
            if name not in value:
                return f"{where} has no {name!r}"
        for name, member in value.items():
            # A name is always a string in parsed JSON. Anything else matches no rule.
            rule = named.get(name) if isinstance(name, str) else None
            if rule is None:
                if others is None:
                    return f"{where} has unknown member {str(name)[:80]!r}"
                if name_pattern is not None and not (
                    isinstance(name, str) and name_pattern.fullmatch(name)
                ):
                    return f"{where} has a member name {str(name)[:80]!r} of the wrong form"
                rule = others
            problem = rule(member, f"{where}.{name}" if isinstance(name, str) else where)
            if problem is not None:
                return problem
        return None

    return check


# ── common.schema.json ──────────────────────────────────────────────────────

_DID_KEY = _text(r"did:key:z[1-9A-HJ-NP-Za-km-z]{32,}", form="a did:key")
_UUID_V4 = _text(
    r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
    form="a canonical UUIDv4",
)
_RFC3339 = _text(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})",
    form="an RFC 3339 timestamp",
)
_SIGNATURE = _text(r"[A-Za-z0-9+/]{86}==", form="a base64 Ed25519 signature")
_SHA256 = _text(r"sha256:[0-9a-f]{64}", form="sha256:<64 lowercase hex>")


def _currency(value: Any, where: str) -> str | None:
    """An ISO 4217 currency, from the edition in ``currencies`` (spec §4.2): a
    three-letter code alone is not enough, ``BTC`` and ``XAU`` are not money a
    receipt can say was paid."""
    if not isinstance(value, str):
        return f"{where} is not a string"
    if value not in MINOR_UNITS:
        return f"{where} {value[:80]!r} is not an ISO 4217 currency code"
    return None


_CURRENCY = _currency
_REGION = _text(r"[A-Z]{2}(-[A-Z0-9]{1,3})?", form="an ISO 3166 code")
_LANGUAGE = _text(r"[a-zA-Z]{2,3}(-[a-zA-Z0-9]{2,8})*", form="a BCP 47 language tag")
_MEDIA_TYPE = _text(r"[a-zA-Z0-9!#$&^_.+-]+/[a-zA-Z0-9!#$&^_.+-]+", form="an IANA media type")
_AMOUNT = _object({"currency": _CURRENCY, "cents": _integer}, required=("currency", "cents"))
# §12.1: every key is `<namespace>.<field>`; the value is the extension's business.
_EXTENSIONS = _object(others=_any, other_names=r"[a-z0-9-]+(\.[a-z0-9-]+)+\.[a-zA-Z0-9_-]+")

# ── action.schema.json ──────────────────────────────────────────────────────

_ACTION = _object(
    {
        # category, outcome and the three identifiers are checked by
        # receipts._check_structure, which knows the verifier's mode.
        "category": _any,
        "human_summary": _text(min_len=1, max_len=280),
        "outcome": _any,
        "counterparty_did": _any,
        "counterparty_label": _text(min_len=1, max_len=200),
        "amount": _AMOUNT,
        "machine_payload": _object(others=_any),
        "reversal_of_receipt_id": _any,
        "granted_by_receipt_id": _any,
    }
)
# What `machine_payload` must carry for a category (the schema's `allOf`). The
# payload may carry anything else as well. `grant_expires_at` is only a string
# here, as in the schema; the authority check is what reads it as an instant.
_PAYLOAD_FOR: dict[str, Check] = {
    "other": _object(
        {"action_type_label": _text(min_len=1)}, required=("action_type_label",), others=_any
    ),
    "authority_granted": _object(
        {
            "granted_scope": _array(_text(min_len=1), min_items=1),
            "granted_to_did": _DID_KEY,
            "grant_expires_at": _text(),
        },
        required=("granted_scope", "granted_to_did", "grant_expires_at"),
        others=_any,
    ),
    "authority_revoked": _object(
        {"revokes_receipt_id": _UUID_V4}, required=("revokes_receipt_id",), others=_any
    ),
}

# ── receipt.schema.json and the schemas it references ───────────────────────

_WITNESS_ENTRY = _object(
    {"witness_did": _DID_KEY, "signer_did": _DID_KEY, "signature": _SIGNATURE},
    required=("signature",),
)


def _witness_entry(value: Any, where: str) -> str | None:
    """A co-signature (§5.1): the co-signer under ``witness_did``, or under the
    alias ``signer_did`` that readers accept, and the signature."""
    problem = _WITNESS_ENTRY(value, where)
    if problem is None and "witness_did" not in value and "signer_did" not in value:
        return f"{where} has no 'witness_did'"
    return problem


_OPTIONAL_MEMBERS: dict[str, Check] = {
    "authority_chain": _array(_text(min_len=1)),
    # evidence.schema.json
    "evidence": _object(
        {
            "screenshots": _array(
                _object(
                    {"hash": _SHA256, "mime": _MEDIA_TYPE, "ref": _text(min_len=1)},
                    required=("hash", "mime"),
                )
            ),
            "external_refs": _array(_text(min_len=1)),
            "prompt_lineage_hash": _SHA256,
            "decision_trace_hash": _SHA256,
            "tool_invocations": _array(
                _object(
                    {
                        "tool_did": _DID_KEY,
                        "mcp_server_uri": _text(min_len=1),
                        "request_hash": _SHA256,
                        "response_hash": _SHA256,
                        "timestamp": _RFC3339,
                    },
                    required=("tool_did", "request_hash", "response_hash", "timestamp"),
                )
            ),
            "witness_signatures": _array(_witness_entry),
        }
    ),
    # jurisdiction.schema.json
    "jurisdiction": _object(
        {
            "principal_residence": _REGION,
            "action_locus": _REGION,
            "data_residency": _array(_REGION, unique=True),
            "applicable_regimes": _array(_text(min_len=1, max_len=32), unique=True),
            "consent_evidence_hash": _SHA256,
        }
    ),
    # accessibility.schema.json
    "accessibility": _object(
        {
            "summary_language": _LANGUAGE,
            "alt_summaries": _array(
                _object(
                    {"lang": _LANGUAGE, "summary": _text(min_len=1, max_len=280)},
                    required=("lang", "summary"),
                )
            ),
            "screen_reader_hints": _object(
                {
                    "aria_label": _text(min_len=1, max_len=280),
                    "pronunciation": _object(others=_text(min_len=1, max_len=200)),
                    "priority": _one_of("routine", "notable", "urgent"),
                }
            ),
            "complexity_level": _one_of("simple", "moderate", "complex"),
            "requires_review": _boolean,
        }
    ),
    "extensions": _EXTENSIONS,
}


def shape_problem(receipt: dict[str, Any]) -> str | None:
    """Why ``receipt`` does not have the shape the schemas give it, or ``None``.

    The caller has already established that ``receipt`` and ``receipt["action"]``
    are objects and that ``action["category"]`` is a string.
    """
    action = receipt["action"]
    problem = _ACTION(action, "action")
    if problem is not None:
        return problem
    category = action["category"]
    payload = _PAYLOAD_FOR.get(category)
    if payload is not None:
        if "machine_payload" not in action:
            return f"action.machine_payload is required for category {category!r}"
        problem = payload(action["machine_payload"], "action.machine_payload")
        if problem is not None:
            return problem
    for name, rule in _OPTIONAL_MEMBERS.items():
        if name in receipt:
            problem = rule(receipt[name], name)
            if problem is not None:
                return problem
    return None
