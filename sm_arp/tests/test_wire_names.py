"""Two-phase rename of the VRP wire names (phase 1 in 0.6.x).

| Old name (deprecated)                          | New name                                    |
|------------------------------------------------|---------------------------------------------|
| ``nanda-rep/0.1``                              | ``sm-rep/0.1``                              |
| ``nanda-rep/0.2``                              | ``sm-rep/0.2``                              |
| ``application/vnd.nanda.receipts-ledger+json`` | ``application/vnd.sm.receipts-ledger+json`` |

Phase 1: verifying accepts both names; writing uses the old names by default, so
the default output is what 0.5.2 wrote; the new names are opt-in; any other method
is refused.

Assumptions under test: a reader maps each old name to its new name before it
dispatches; nothing rewrites a value already in a ledger or a signed record; a
missing ``scoring_method`` is the 0.1 method, as in every earlier release.

Ways to get a wrong answer without an exception, each tested below:
- scoring a method the verifier does not know with the 0.1 formula, so a ledger
  that claims the corroborated method passes without the corroboration gate (the
  forged ledger of the downgrade case);
- scoring an old ``nanda-rep/0.2`` ledger with the 0.1 formula;
- changing the default output, so a verifier on 0.5.2 sees a name it does not know;
- treating a look-alike string as an alias.

``data/vrp-ledger-legacy-names.json`` was written by the released sm-arp 0.5.2 and
is pinned by SHA-256. ``data/vrp-ledger-new-names.json`` is the same scenario with
the new names opted in.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from sm_arp.identity import did_from_sk
from sm_arp.vrp import (
    KNOWN_SCORING_METHODS,
    LEDGER_MEDIA_TYPE,
    LEDGER_MEDIA_TYPES,
    LEGACY_LEDGER_MEDIA_TYPE,
    LEGACY_SCORING_METHOD,
    LEGACY_SCORING_METHOD_V2,
    NEUTRAL_LEDGER_MEDIA_TYPE,
    NEUTRAL_SCORING_METHOD,
    NEUTRAL_SCORING_METHOD_V2,
    SCORING_METHOD,
    SCORING_METHOD_ALIASES,
    SCORING_METHOD_V2,
    build_attestation,
    build_ledger,
    canonical_scoring_method,
    cosign_receipt,
    facet_from_ledger,
    facts_digest,
    is_corroborated_method,
    is_known_scoring_method,
    is_ledger_media_type,
    verify_attestation,
    verify_ledger,
)

DATA = Path(__file__).parent / "data"
LEGACY_FILE = DATA / "vrp-ledger-legacy-names.json"
NEW_FILE = DATA / "vrp-ledger-new-names.json"
# Pinned: written by the released sm-arp 0.5.2. Must never change.
LEGACY_SHA256 = "17040846f06392e4211960426b6b4a219d7e8ee4cd87eca2171cbcfe1bf4d070"
NEW_SHA256 = "d971ecadd29b9e2f7c658e492d1f680410f62bb4a51dc9819035a5be9720bcf4"
URI = "https://example.invalid/ledger"

_TRUE = lambda _r: True  # noqa: E731 — validity is not what is under test

# A facts record signed under the old names by the released sm-arp 0.5.2.
_SEED = bytes([7]) * 32
_LEGACY_FACTS: dict[str, Any] = {
    "id": "did:key:zSubject",
    "verifiable_receipts": {
        "ledger_uri": "https://x/ledger",
        "ledger_media_type": "application/vnd.nanda.receipts-ledger+json",
        "behavioral_merkle_root": "sha256:abc",
        "scoring_method": "nanda-rep/0.2",
        "reputation_score": 1.0,
    },
}
_LEGACY_DIGEST = "sha256:58c5bab8c2ceca3bd0dd51389bbc916f0b66b082f2d351929ea855efb1e1ee88"
_LEGACY_SIG = (
    "McTVcg7NgRu4VvCjQoQOyg0AZmV+KLKvMXmiU0TmFoDugnoYKZ472nxJiX1nFMwC5Voa9lglhgVBi0cO2JLhAA=="
)


def _load(path: Path) -> dict[str, Any]:
    doc: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return doc


def _dump(doc: dict[str, Any]) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _rec(issuer: bytes, cp: bytes, rid: str, *, cosigned: bool, n: int = 0) -> dict[str, Any]:
    r: dict[str, Any] = {
        "version": "arp/0.1",
        "receipt_id": rid,
        "issuer_did": did_from_sk(issuer),
        "issued_at": f"2026-01-01T00:00:0{n}Z",
        "action": {
            "category": "message_sent",
            "human_summary": "x",
            "outcome": "completed",
            "counterparty_did": did_from_sk(cp),
        },
    }
    if cosigned:
        r["evidence"] = {"witness_signatures": [cosign_receipt(r, signing_key_bytes=cp)]}
    return r


def _receipts() -> list[dict[str, Any]]:
    a, b, c = bytes([1]) * 32, bytes([2]) * 32, bytes([3]) * 32
    return [_rec(a, b, "r1", cosigned=True), _rec(a, c, "r2", cosigned=False)]


def _scenario(*, v1: str | None = None, v2: str | None = None, media: str | None = None) -> Any:
    """The scenario of the stored files. ``None`` means: use the default (for v2,
    the default name of the corroborated method, ``SCORING_METHOD_V2``)."""
    subject = did_from_sk(bytes([1]) * 32)
    out: dict[str, Any] = {}
    for key, method in (("v1", v1), ("v2", v2 or SCORING_METHOD_V2)):
        kw: dict[str, Any] = {} if method is None else {"method": method}
        ledger = build_ledger(
            subject=subject,
            receipts=_receipts(),
            is_valid=_TRUE,
            as_of="2026-01-01T00:00:00Z",
            **kw,
        )
        fkw: dict[str, Any] = {} if media is None else {"ledger_media_type": media}
        out[key] = {"ledger": ledger, "facet": facet_from_ledger(ledger, ledger_uri=URI, **fkw)}
    return out


def _forged(label: object) -> dict[str, Any]:
    """The downgrade case: 1 corroborated and 5 uncorroborated receipts, scored with
    the 0.1 formula (every receipt counts), then labelled with ``label`` and a false
    ``corroboration_rate``."""
    agent, cp = hashlib.sha256(b"agent").digest(), hashlib.sha256(b"cp").digest()
    rs = [_rec(agent, cp, f"{i:08d}", cosigned=(i == 0), n=i) for i in range(6)]
    led = build_ledger(
        subject=did_from_sk(agent), receipts=rs, is_valid=_TRUE, as_of="t", method=SCORING_METHOD
    )
    led["scoring_method"] = label
    led["corroboration_rate"] = 1.0
    return led


# ── names: boundaries first ────────────────────────────────────────────


def test_defaults_are_the_old_names_in_phase_one() -> None:
    """Writing defaults keep their 0.5.2 values throughout 0.6.x."""
    assert (SCORING_METHOD, SCORING_METHOD_V2) == ("nanda-rep/0.1", "nanda-rep/0.2")
    assert LEDGER_MEDIA_TYPE == "application/vnd.nanda.receipts-ledger+json"
    assert (LEGACY_SCORING_METHOD, LEGACY_SCORING_METHOD_V2) == (SCORING_METHOD, SCORING_METHOD_V2)
    assert LEGACY_LEDGER_MEDIA_TYPE == LEDGER_MEDIA_TYPE


def test_new_names() -> None:
    assert (NEUTRAL_SCORING_METHOD, NEUTRAL_SCORING_METHOD_V2) == ("sm-rep/0.1", "sm-rep/0.2")
    assert NEUTRAL_LEDGER_MEDIA_TYPE == "application/vnd.sm.receipts-ledger+json"
    assert SCORING_METHOD_ALIASES == {"nanda-rep/0.1": "sm-rep/0.1", "nanda-rep/0.2": "sm-rep/0.2"}
    # ``sm-rep/0.3`` was defined after the rename and has no old name.
    assert {
        "nanda-rep/0.1",
        "nanda-rep/0.2",
        "sm-rep/0.1",
        "sm-rep/0.2",
        "sm-rep/0.3",
    } == KNOWN_SCORING_METHODS
    assert LEDGER_MEDIA_TYPES == (NEUTRAL_LEDGER_MEDIA_TYPE, LEGACY_LEDGER_MEDIA_TYPE)


LOOKALIKES = [
    "",
    "sm-rep/0.4",
    "sm-rep/0.3-typo",
    "nanda-rep/0.3",
    "NANDA-REP/0.2",
    " nanda-rep/0.2",
]


@pytest.mark.parametrize("value", LOOKALIKES)
def test_lookalikes_are_not_methods(value: str) -> None:
    assert canonical_scoring_method(value) == value
    assert is_known_scoring_method(value) is False
    assert is_corroborated_method(value) is False


@pytest.mark.parametrize(
    "value", [None, 0.2, 2, b"nanda-rep/0.2", ["sm-rep/0.2"], {"m": "sm-rep/0.2"}]
)
def test_non_strings_are_not_methods(value: object) -> None:
    assert is_known_scoring_method(value) is False
    assert is_corroborated_method(value) is False
    assert is_ledger_media_type(value) is False


def test_mapping() -> None:
    assert canonical_scoring_method("nanda-rep/0.1") == "sm-rep/0.1"
    assert canonical_scoring_method("nanda-rep/0.2") == "sm-rep/0.2"
    assert is_corroborated_method("nanda-rep/0.2") and is_corroborated_method("sm-rep/0.2")
    assert not is_corroborated_method("nanda-rep/0.1") and not is_corroborated_method("sm-rep/0.1")
    assert is_ledger_media_type(NEUTRAL_LEDGER_MEDIA_TYPE)
    assert is_ledger_media_type(LEGACY_LEDGER_MEDIA_TYPE)
    assert not is_ledger_media_type("application/json")


# ── fail closed: unknown methods are refused ───────────────────────────


@pytest.mark.parametrize("label", ["sm-rep/0.3-typo", "NANDA-REP/0.2", "", None, 2, ["sm-rep/0.2"]])
def test_verify_ledger_refuses_an_unknown_method(label: object) -> None:
    v = verify_ledger(_forged(label), is_valid=_TRUE)
    assert v.ok is False
    assert v.stage == "unsupported_method"


@pytest.mark.parametrize("label", ["sm-rep/0.2", "nanda-rep/0.2"])
def test_forged_corroborated_ledger_is_refused_under_either_name(label: str) -> None:
    """The downgrade case: a 0.1 score and a false corroboration_rate under the
    corroborated method's name. Released 0.5.2 accepts it under ``sm-rep/0.2``."""
    v = verify_ledger(_forged(label), is_valid=_TRUE)
    assert v.ok is False
    assert v.stage == "score_mismatch"


@pytest.mark.parametrize("label", ["nanda-rep/0.1", "sm-rep/0.1", None])
def test_corroboration_rate_on_a_0_1_ledger_is_refused(label: str | None) -> None:
    """The forged ledger labelled 0.1, or with its method removed: the 0.1 method
    never checks corroboration_rate, so a ledger that carries one is refused rather
    than accepted with an unchecked field."""
    led = _forged(label)
    if label is None:
        del led["scoring_method"]
    v = verify_ledger(led, is_valid=_TRUE)
    assert v.ok is False
    assert v.stage == "score_mismatch"
    assert v.method == "sm-rep/0.1"
    # Without the field it is an honest 0.1 ledger.
    del led["corroboration_rate"]
    assert verify_ledger(led, is_valid=_TRUE).ok is True


def test_corroboration_rate_of_null_on_a_0_1_ledger_is_refused() -> None:
    led = build_ledger(subject="did:key:zS", receipts=_receipts(), is_valid=_TRUE, as_of="t")
    led["corroboration_rate"] = None
    assert verify_ledger(led, is_valid=_TRUE).stage == "score_mismatch"


def test_stripped_v2_ledger_is_not_accepted() -> None:
    """A 0.2 ledger with its method removed keeps its corroboration_rate: refused."""
    led = _load(LEGACY_FILE)["v2"]["ledger"]
    del led["scoring_method"]
    v = verify_ledger(led, is_valid=_TRUE)
    assert v.ok is False and v.method == "sm-rep/0.1"


def test_ledger_without_a_method_is_the_0_1_method() -> None:
    led = build_ledger(subject="did:key:zS", receipts=_receipts(), is_valid=_TRUE, as_of="t")
    del led["scoring_method"]
    v = verify_ledger(led, is_valid=_TRUE)
    assert v.ok is True
    assert v.method == "sm-rep/0.1"


# ── the method applied, and the method the caller expects ─────────────


@pytest.mark.parametrize(
    ("label", "applied"),
    [
        ("nanda-rep/0.1", "sm-rep/0.1"),
        ("sm-rep/0.1", "sm-rep/0.1"),
        ("nanda-rep/0.2", "sm-rep/0.2"),
        ("sm-rep/0.2", "sm-rep/0.2"),
    ],
)
def test_result_reports_the_method_applied(label: str, applied: str) -> None:
    led = build_ledger(
        subject="did:key:zS", receipts=_receipts(), is_valid=_TRUE, as_of="t", method=label
    )
    v = verify_ledger(led, is_valid=_TRUE)
    assert v.ok is True and v.method == applied


def test_no_method_is_reported_when_none_was_applied() -> None:
    assert verify_ledger(_forged("sm-rep/0.4"), is_valid=_TRUE).method is None
    assert verify_ledger([], is_valid=_TRUE).method is None  # type: ignore[arg-type]


@pytest.mark.parametrize("ledger_name", ["nanda-rep/0.2", "sm-rep/0.2"])
@pytest.mark.parametrize("expected", ["nanda-rep/0.2", "sm-rep/0.2"])
def test_expected_method_matches_under_either_name(ledger_name: str, expected: str) -> None:
    led = build_ledger(
        subject="did:key:zS", receipts=_receipts(), is_valid=_TRUE, as_of="t", method=ledger_name
    )
    assert verify_ledger(led, is_valid=_TRUE, expected_method=expected).ok is True


def test_expected_method_mismatch_fails() -> None:
    """An attested facet says 0.2; the host serves a method-less 0.1 ledger whose
    0.1 score matches. Without expected_method it would be accepted as 0.1."""
    led = build_ledger(subject="did:key:zS", receipts=_receipts(), is_valid=_TRUE, as_of="t")
    del led["scoring_method"]
    assert verify_ledger(led, is_valid=_TRUE).ok is True
    for expected in ("nanda-rep/0.2", "sm-rep/0.2"):
        v = verify_ledger(led, is_valid=_TRUE, expected_method=expected)
        assert v.ok is False
        assert v.stage == "method_mismatch"
        assert v.method == "sm-rep/0.1"


@pytest.mark.parametrize("expected", ["sm-rep/0.4", "SM-REP/0.2", ""])
def test_unknown_expected_method_raises(expected: str) -> None:
    led = build_ledger(subject="did:key:zS", receipts=_receipts(), is_valid=_TRUE, as_of="t")
    with pytest.raises(ValueError, match="unknown expected_method"):
        verify_ledger(led, is_valid=_TRUE, expected_method=expected)


@pytest.mark.parametrize("method", ["sm-rep/0.4", "NANDA-REP/0.2", ""])
def test_build_ledger_refuses_an_unknown_method(method: str) -> None:
    with pytest.raises(ValueError, match="unknown scoring method"):
        build_ledger(
            subject="did:key:zS", receipts=_receipts(), is_valid=_TRUE, as_of="t", method=method
        )


def test_facet_refuses_an_unknown_media_type() -> None:
    led = build_ledger(subject="did:key:zS", receipts=_receipts(), is_valid=_TRUE, as_of="t")
    with pytest.raises(ValueError, match="unknown ledger media type"):
        facet_from_ledger(led, ledger_uri=URI, ledger_media_type="application/json")


# ── stored data under the old names: still verifies, never rewritten ──


def test_legacy_file_is_byte_identical() -> None:
    assert hashlib.sha256(LEGACY_FILE.read_bytes()).hexdigest() == LEGACY_SHA256


def test_new_file_is_byte_identical() -> None:
    assert hashlib.sha256(NEW_FILE.read_bytes()).hexdigest() == NEW_SHA256


@pytest.mark.parametrize("path", [LEGACY_FILE, NEW_FILE], ids=["legacy", "new"])
def test_stored_ledgers_verify(path: Path) -> None:
    doc = _load(path)
    for key in ("v1", "v2"):
        assert verify_ledger(doc[key]["ledger"], is_valid=_TRUE).ok is True


def test_legacy_v2_is_scored_with_the_corroboration_gate() -> None:
    ledger = _load(LEGACY_FILE)["v2"]["ledger"]
    assert ledger["reputation_score"] == 1.0 and ledger["corroboration_rate"] == 0.5
    inflated = copy.deepcopy(ledger)
    inflated["reputation_score"] = 2.0  # what the 0.1 formula gives this receipt set
    v = verify_ledger(inflated, is_valid=_TRUE)
    assert v.ok is False and v.stage == "score_mismatch"
    missing = copy.deepcopy(ledger)
    del missing["corroboration_rate"]
    v = verify_ledger(missing, is_valid=_TRUE)
    assert v.ok is False and v.stage == "score_mismatch"


# ── writing: phase 1 defaults reproduce 0.5.2; new names are opt-in ───


def test_default_output_is_what_0_5_2_wrote() -> None:
    """Ledgers AND facets built with the defaults equal the released 0.5.2 output,
    byte for byte."""
    assert _dump(_scenario()) == LEGACY_FILE.read_bytes()


def test_opt_in_new_names_build_the_new_file() -> None:
    built = _scenario(
        v1=NEUTRAL_SCORING_METHOD, v2=NEUTRAL_SCORING_METHOD_V2, media=NEUTRAL_LEDGER_MEDIA_TYPE
    )
    assert _dump(built) == NEW_FILE.read_bytes()


def test_old_and_new_names_score_identically() -> None:
    old, new = _load(LEGACY_FILE), _load(NEW_FILE)
    for key in ("v1", "v2"):
        o, n = old[key]["ledger"], new[key]["ledger"]
        assert {k: v for k, v in o.items() if k != "scoring_method"} == {
            k: v for k, v in n.items() if k != "scoring_method"
        }
        assert canonical_scoring_method(o["scoring_method"]) == n["scoring_method"]


def test_facet_copies_the_method_as_written() -> None:
    new_ledger = _load(NEW_FILE)["v2"]["ledger"]
    facet = facet_from_ledger(new_ledger, ledger_uri="u")
    assert facet["scoring_method"] == "sm-rep/0.2"  # copied, not rewritten
    assert facet["ledger_media_type"] == LEDGER_MEDIA_TYPE  # the default (old name)


def test_signed_record_with_legacy_names_still_verifies() -> None:
    facts = copy.deepcopy(_LEGACY_FACTS)
    assert facts_digest(facts) == _LEGACY_DIGEST
    attestation = build_attestation(
        facts_record=facts, signing_key_bytes=_SEED, as_of="2026-01-01T00:00:00Z"
    )
    assert attestation["signature"] == _LEGACY_SIG
    facts["attestation"] = attestation
    assert verify_attestation(facts).ok is True
    # Rewriting the old name to the new one is a different record: it no longer verifies.
    facts["verifiable_receipts"]["scoring_method"] = "sm-rep/0.2"
    assert verify_attestation(facts).ok is False
