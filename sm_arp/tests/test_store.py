"""Receipt log append semantics: no rewrites, no forks, and (Issuer Log) no gaps.

REWRITE        same (issuer_did, receipt_id), different signed content → refused
WITNESSES      the log holds every distinct witness co-signature that verifies, no other
FORK           two receipts by one issuer claiming one predecessor → refused (all logs)
HEAD           IssuerLog: each receipt extends the issuer's current head
PARTIAL VIEW   AgencyLog: partial / out-of-order chains are accepted
MALFORMED      hostile field types are refused, not stored or crashed on
LIMITS         a receipt outside §6.1 is refused; one already stored still reads
ATOMIC         a refusal leaves the log unchanged; concurrent forks admit one
"""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

import pytest

from sm_arp import (
    AgencyLog,
    AppendRefused,
    Identity,
    IssuerLog,
    ReceiptLog,
    bounded_json,
    build_action,
    chain_link,
    issue_receipt,
)
from sm_arp.tests.unchecked import issue_unchecked
from sm_arp.vrp import cosign_receipt


def _r(issuer: Identity, prev: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
    summary = kw.pop("summary", "Voted yes.")
    return issue_receipt(
        issuer,
        principal_did=kw.pop("principal_did", issuer.did),
        action=build_action(category="vote_cast", human_summary=summary),
        previous_receipt_hash=chain_link(prev) if prev is not None else None,
        **kw,
    )


def _cosigned(receipt: dict[str, Any]) -> dict[str, Any]:
    """A copy of ``receipt`` with one more witness co-signature appended (§5.1)."""
    out: dict[str, Any] = json.loads(json.dumps(receipt))
    entry = cosign_receipt(out, signing_key_bytes=Identity.generate().sk_bytes)
    out.setdefault("evidence", {}).setdefault("witness_signatures", []).append(entry)
    return out


def _refused(log: ReceiptLog, receipt: Any, reason: str) -> AppendRefused:
    before = log.count()
    with pytest.raises(AppendRefused) as exc:
        log.append(receipt)
    assert exc.value.reason == reason, exc.value
    assert log.count() == before
    return exc.value


@pytest.fixture
def issuer() -> Identity:
    return Identity.generate()


@pytest.fixture(params=[IssuerLog, AgencyLog], ids=["issuer_log", "agency_log"])
def log(request: pytest.FixtureRequest, tmp_path: Path) -> ReceiptLog:
    cls: type[ReceiptLog] = request.param
    return cls(tmp_path / "log.sqlite")


def test_log_classes() -> None:
    assert issubclass(IssuerLog, ReceiptLog) and IssuerLog.require_contiguous_chain
    assert AgencyLog is ReceiptLog and not AgencyLog.require_contiguous_chain
    assert issubclass(AppendRefused, ValueError)


# ── rewrites ─────────────────────────────────────────────────────────


def test_identical_reappend_is_a_noop(log: ReceiptLog, issuer: Identity) -> None:
    g = _r(issuer)
    a = _r(issuer, g)
    assert log.append(g) == chain_link(g)
    assert log.append(a) == chain_link(a)
    # Re-appending the genesis after the head moved on is still a no-op, not a
    # second genesis (sm-org-agent re-syncs this way).
    assert log.append(g) == chain_link(g)
    assert log.count() == 2


def test_rewrite_with_same_receipt_id_is_refused(log: ReceiptLog, issuer: Identity) -> None:
    g = _r(issuer)
    log.append(g)
    rewritten = _r(issuer, receipt_id=g["receipt_id"], summary="Voted no.")
    err = _refused(log, rewritten, "rewrite")
    assert g["receipt_id"] in str(err)
    assert log.get(g["receipt_id"]) == g


def test_tampered_copy_of_a_stored_receipt_is_refused(log: ReceiptLog, issuer: Identity) -> None:
    """Same id and signature, body edited after signing: still a rewrite."""
    g = _r(issuer)
    log.append(g)
    tampered = json.loads(json.dumps(g))
    tampered["action"]["human_summary"] = "Voted no."
    _refused(log, tampered, "rewrite")
    assert log.get(g["receipt_id"]) == g


def test_same_receipt_id_from_another_issuer_is_not_a_rewrite(log: ReceiptLog) -> None:
    """§3.3: receipt_id is issuer-scoped."""
    a, b = Identity.generate(), Identity.generate()
    rid = "0a0a0a0a-0a0a-4a0a-8a0a-0a0a0a0a0a0a"
    log.append(_r(a, receipt_id=rid))
    log.append(_r(b, receipt_id=rid))
    assert log.count() == 2


def test_reappend_adds_witnesses_and_never_drops_them(log: ReceiptLog, issuer: Identity) -> None:
    """Witness co-signatures are detached evidence (§5.1): they arrive after
    issuance, in any order, and leave the chain link unchanged. The log keeps the
    union, so a copy without one it holds is not an attempt to remove it."""
    g = _r(issuer)
    log.append(g)
    one, other = _cosigned(g), _cosigned(g)
    assert chain_link(one) == chain_link(g)
    assert log.append(one) == chain_link(g)
    assert log.get(g["receipt_id"]) == one
    assert log.append(g) == chain_link(g)
    assert log.get(g["receipt_id"]) == one
    assert log.append(other) == chain_link(g)
    held = log.get(g["receipt_id"])
    assert held is not None
    assert _witnesses(held) == _witnesses(one) + _witnesses(other)
    assert log.append(held) == chain_link(g)
    assert log.get(g["receipt_id"]) == held
    assert log.count() == 1


def _witnesses(receipt: dict[str, Any]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = receipt["evidence"]["witness_signatures"]
    return found


def _with_witnesses(receipt: dict[str, Any], entries: Any) -> dict[str, Any]:
    out: dict[str, Any] = json.loads(json.dumps(receipt))
    out.setdefault("evidence", {})["witness_signatures"] = entries
    return out


def _bad_entries(receipt: dict[str, Any]) -> dict[str, Any]:
    """Entries that do not verify, or that no strict reader accepts."""
    witness = Identity.generate()
    good = cosign_receipt(receipt, signing_key_bytes=witness.sk_bytes)
    other = _r(Identity.generate())
    return {
        "another receipt's co-signature": cosign_receipt(other, signing_key_bytes=witness.sk_bytes),
        "another key's name": {**good, "witness_did": Identity.generate().did},
        "witness_did governs": {
            "witness_did": Identity.generate().did,
            "signer_did": witness.did,
            "signature": good["signature"],
        },
        "unknown member": {**good, "note": "x"},
        "no signature": {"witness_did": witness.did},
        "not base64": {**good, "signature": "A" * 88},
        "not a did": {**good, "witness_did": "did:example:me"},
        "wrong types": {"witness_did": 5, "signature": []},
        "not an object": "junk",
        "null": None,
    }


@pytest.mark.parametrize("name", sorted(_bad_entries(_r(Identity.generate()))))
def test_a_witness_that_does_not_verify_cannot_lock_out_one_that_does(
    log: ReceiptLog, issuer: Identity, name: str
) -> None:
    """Anyone can write any entry: it is outside the issuer's signature. One that
    does not verify is never held, so it cannot make a later copy "drop" it."""
    g = _r(issuer)
    junk = _bad_entries(g)[name]
    assert log.append(_with_witnesses(g, [junk])) == chain_link(g)
    assert log.get(g["receipt_id"]) == g
    genuine = _cosigned(g)
    log.append(genuine)
    assert log.get(g["receipt_id"]) == genuine
    log.append(_with_witnesses(g, [junk]))
    assert log.get(g["receipt_id"]) == genuine
    later = _cosigned(g)
    log.append(_with_witnesses(g, [junk, *_witnesses(later)]))
    held = log.get(g["receipt_id"])
    assert held is not None and _witnesses(held) == _witnesses(genuine) + _witnesses(later)


@pytest.mark.parametrize("entries", [{"0": "junk"}, "junk", 5, None])
def test_witnesses_that_are_not_an_array_are_not_held(
    log: ReceiptLog, issuer: Identity, entries: Any
) -> None:
    g = _r(issuer)
    log.append(_with_witnesses(g, entries))
    assert log.get(g["receipt_id"]) == g


def test_a_row_stored_with_a_bad_witness_is_repaired_by_the_next_copy(
    log: ReceiptLog, issuer: Identity
) -> None:
    """Earlier releases stored entries unchecked."""
    g = _r(issuer)
    log.append(g)
    poisoned = _with_witnesses(g, [_bad_entries(g)["another key's name"]])
    with sqlite3.connect(log.path) as c:
        c.execute("UPDATE receipts SET receipt_json = ?", (json.dumps(poisoned),))
    genuine = _cosigned(g)
    log.append(genuine)
    assert log.get(g["receipt_id"]) == genuine


def test_a_witness_is_held_once_under_either_name(log: ReceiptLog, issuer: Identity) -> None:
    g = _r(issuer)
    witnessed = _cosigned(g)
    entry = _witnesses(witnessed)[0]
    alias = {"signer_did": entry["witness_did"], "signature": entry["signature"]}
    log.append(_with_witnesses(g, [alias, entry, entry]))
    held = log.get(g["receipt_id"])
    assert held is not None and _witnesses(held) == [alias]
    log.append(witnessed)
    assert log.get(g["receipt_id"]) == held


def test_other_evidence_survives_a_witness_merge(log: ReceiptLog, issuer: Identity) -> None:
    g = _r(issuer, evidence={"external_refs": ["urn:example:1"]})
    log.append(_with_witnesses(g, ["junk"]))
    assert log.get(g["receipt_id"]) == g
    witnessed = _cosigned(g)
    log.append(witnessed)
    assert log.get(g["receipt_id"]) == witnessed
    # Different evidence is different signed content, whatever witnesses come with it.
    changed = json.loads(json.dumps(witnessed))
    changed["evidence"]["external_refs"] = ["urn:example:2"]
    _refused(log, changed, "rewrite")
    resigned = {**witnessed, "signature": _r(issuer)["signature"]}
    _refused(log, resigned, "rewrite")
    assert log.get(g["receipt_id"]) == witnessed


def test_a_union_outside_the_json_limits_is_refused(
    log: ReceiptLog, issuer: Identity, monkeypatch: pytest.MonkeyPatch
) -> None:
    g = _r(issuer)
    one, other = _cosigned(g), _cosigned(g)
    log.append(one)
    monkeypatch.setattr(bounded_json, "MAX_BYTES", len(json.dumps(one)) + 50)
    _refused(log, other, "malformed")
    assert log.get(g["receipt_id"]) == one


# ── reading order ────────────────────────────────────────────────────


def test_receipts_issued_in_one_second_list_newest_first(log: ReceiptLog, issuer: Identity) -> None:
    """``issued_at`` has whole seconds, so a chain often shares one."""
    chain: list[dict[str, Any]] = []
    for _ in range(12):
        prev = chain[-1] if chain else None
        chain.append(_r(issuer, prev, issued_at="2026-01-01T00:00:00Z"))
        log.append(chain[-1])
    newest_first = chain[::-1]
    assert log.list_for_issuer(issuer.did) == newest_first
    assert log.list_for_principal(issuer.did) == newest_first
    assert log.list_recent() == newest_first
    assert log.list_for_issuer(issuer.did, limit=1) == [chain[-1]]


# ── forks ─────────────────────────────────────────────────────────────


def test_fork_is_refused(log: ReceiptLog, issuer: Identity) -> None:
    g = _r(issuer)
    log.append(g)
    log.append(_r(issuer, g, summary="First successor."))
    err = _refused(log, _r(issuer, g, summary="Second successor."), "fork")
    assert chain_link(g) in str(err)


def test_fork_is_refused_even_when_the_predecessor_is_not_held(tmp_path: Path) -> None:
    """An Agency Log holds partial chains, but two receipts claiming one predecessor
    are a fork whatever else the log holds."""
    issuer = Identity.generate()
    g = _r(issuer)  # never appended
    log = AgencyLog(tmp_path / "agency.sqlite")
    log.append(_r(issuer, g, summary="One."))
    _refused(log, _r(issuer, g, summary="Two."), "fork")


def test_chains_of_different_issuers_are_independent(log: ReceiptLog) -> None:
    a, b = Identity.generate(), Identity.generate()
    ga, gb = _r(a), _r(b)
    for r in (ga, gb, _r(a, ga), _r(b, gb)):
        log.append(r)
    assert log.count() == 4


# ── IssuerLog: the issuer's current head ───────────────────────────────────


def test_issuer_log_accepts_a_linear_chain(tmp_path: Path, issuer: Identity) -> None:
    log = IssuerLog(tmp_path / "issuer.sqlite")
    prev = None
    for i in range(5):
        r = _r(issuer, prev, summary=f"Vote {i}.")
        log.append(r)
        prev = r
    assert log.count() == 5


def test_issuer_log_refuses_a_gap(tmp_path: Path, issuer: Identity) -> None:
    log = IssuerLog(tmp_path / "issuer.sqlite")
    g = _r(issuer)
    log.append(g)
    missing = _r(issuer, g, summary="Never appended.")
    _refused(log, _r(issuer, missing, summary="After the gap."), "discontinuity")


def test_issuer_log_refuses_a_first_receipt_that_links_to_nothing(
    tmp_path: Path, issuer: Identity
) -> None:
    """§6.3 step 7: the prior MUST be discoverable in the issuer log."""
    log = IssuerLog(tmp_path / "issuer.sqlite")
    elsewhere = _r(issuer)
    _refused(log, _r(issuer, elsewhere), "discontinuity")
    forged = _r(issuer)
    forged["previous_receipt_hash"] = "sha256:" + "0" * 64
    _refused(log, forged, "discontinuity")


def test_issuer_log_refuses_a_link_into_another_issuers_chain(tmp_path: Path) -> None:
    log = IssuerLog(tmp_path / "issuer.sqlite")
    a, b = Identity.generate(), Identity.generate()
    ga = _r(a)
    log.append(ga)
    log.append(_r(b))
    _refused(log, _r(b, ga), "discontinuity")


def test_issuer_log_refuses_a_branch_off_an_older_receipt(tmp_path: Path, issuer: Identity) -> None:
    log = IssuerLog(tmp_path / "issuer.sqlite")
    g = _r(issuer)
    a = _r(issuer, g)
    b = _r(issuer, a)
    for r in (g, a, b):
        log.append(r)
    _refused(log, _r(issuer, a, summary="Branch."), "fork")
    _refused(log, _r(issuer, g, summary="Branch."), "fork")


def test_issuer_log_refuses_a_second_genesis_once_chained(tmp_path: Path, issuer: Identity) -> None:
    log = IssuerLog(tmp_path / "issuer.sqlite")
    g = _r(issuer)
    log.append(g)
    log.append(_r(issuer, g))
    _refused(log, _r(issuer, summary="New genesis."), "discontinuity")


def test_issuer_log_accepts_an_issuer_that_does_not_chain(tmp_path: Path, issuer: Identity) -> None:
    """§6.4: issuers that do not maintain chains omit previous_receipt_hash."""
    log = IssuerLog(tmp_path / "issuer.sqlite")
    for i in range(3):
        log.append(_r(issuer, summary=f"Unchained {i}."))
    assert log.count() == 3


def test_issuer_log_chain_started_after_unchained_receipts_is_then_linear(
    tmp_path: Path, issuer: Identity
) -> None:
    """Once an issuer starts chaining off one receipt, linking to any other
    genesis-shaped receipt would be a second chain beside the head."""
    log = IssuerLog(tmp_path / "issuer.sqlite")
    u1, u2 = _r(issuer, summary="U1."), _r(issuer, summary="U2.")
    log.append(u1)
    log.append(u2)
    c1 = _r(issuer, u2, summary="Chained.")
    log.append(c1)
    _refused(log, _r(issuer, u1, summary="Second chain."), "discontinuity")
    log.append(_r(issuer, c1, summary="Extends the head."))
    assert log.count() == 4


# ── AgencyLog: partial, out-of-order views ─────────────────────────────


def test_agency_log_accepts_partial_and_out_of_order_chains(tmp_path: Path) -> None:
    """A principal's log holds only the receipts about them, from many issuers, in
    whatever order they arrive. It cannot check heads it never saw."""
    issuer = Identity.generate()
    principal = Identity.generate()
    g = _r(issuer, principal_did=principal.did)
    a = _r(issuer, g, principal_did="did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK")
    b = _r(issuer, a, principal_did=principal.did)
    log = AgencyLog(tmp_path / "agency.sqlite")
    log.append(b)  # arrives before its (absent) predecessor
    log.append(g)
    assert log.count() == 2


# ── malformed input ─────────────────────────────────────────────────────


def _valid(issuer: Identity) -> dict[str, Any]:
    return _r(issuer)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda r: r.pop("receipt_id"),
        lambda r: r.update(receipt_id=["x"]),
        lambda r: r.update(receipt_id=""),
        lambda r: r.update(issuer_did={"did": "x"}),
        lambda r: r.pop("principal_did"),
        lambda r: r.update(issued_at=None),
        lambda r: r.update(previous_receipt_hash=None),
        lambda r: r.update(previous_receipt_hash=""),
        lambda r: r.update(previous_receipt_hash="sha256:XYZ"),
        lambda r: r.update(previous_receipt_hash="sha256:" + "A" * 64),
        lambda r: r.update(previous_receipt_hash=["sha256:" + "0" * 64]),
    ],
    ids=[
        "no-receipt_id",
        "list-receipt_id",
        "empty-receipt_id",
        "dict-issuer_did",
        "no-principal_did",
        "null-issued_at",
        "null-previous_receipt_hash",
        "empty-previous_receipt_hash",
        "short-previous_receipt_hash",
        "uppercase-previous_receipt_hash",
        "list-previous_receipt_hash",
    ],
)
def test_malformed_receipts_are_refused(log: ReceiptLog, issuer: Identity, mutate: Any) -> None:
    r = _valid(issuer)
    mutate(r)
    _refused(log, r, "malformed")


@pytest.mark.parametrize("bad", [None, [], "receipt", 7])
def test_non_object_is_refused(log: ReceiptLog, bad: Any) -> None:
    _refused(log, bad, "malformed")


def test_hostile_indexed_column_types_do_not_crash(log: ReceiptLog, issuer: Identity) -> None:
    """category / counterparty_did are index columns only; a non-string value is
    stored as NULL there (the receipt JSON is kept verbatim)."""
    action = build_action(category="vote_cast", human_summary="Voted.")
    action["category"] = {"nested": True}
    action["counterparty_did"] = ["x"]
    r = issue_unchecked(issuer, principal_did=issuer.did, action=action)
    log.append(r)
    assert log.get(r["receipt_id"]) == r


# ── JSON limits (spec §6.1) ─────────────────────────────────────────────


def _nested(depth: int) -> Any:
    value: Any = 1
    for _ in range(depth):
        value = [value]
    return value


def _over_limit(issuer: Identity, value: Any) -> dict[str, Any]:
    """A receipt, validly signed, carrying ``value`` in its extensions: what
    sm-arp 0.9.0 issued, or another issuer can send."""
    return issue_unchecked(
        issuer,
        principal_did=issuer.did,
        action=build_action(category="vote_cast", human_summary="Voted."),
        extensions={"example.com.value": value},
    )


@pytest.mark.parametrize(
    "value",
    [2**53, -(2**53), 10**30, _nested(30)],
    ids=["2^53", "-2^53", "10^30", "too-deep"],
)
def test_receipt_outside_the_json_limits_is_refused(
    log: ReceiptLog, issuer: Identity, value: Any
) -> None:
    err = _refused(log, _over_limit(issuer, value), "malformed")
    assert "§6.1" in err.detail


def _store_as_0_9_0(log: ReceiptLog, receipt: dict[str, Any]) -> None:
    """Write a row the way sm-arp 0.9.0's ``append`` did, before it refused
    receipts outside the limits of §6.1."""
    action = receipt["action"]
    with sqlite3.connect(log.path) as c:
        c.execute(
            "INSERT INTO receipts (receipt_id, issuer_did, principal_did, issued_at, "
            "category, counterparty_did, previous_receipt_hash, chain_link, receipt_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                receipt["receipt_id"],
                receipt["issuer_did"],
                receipt["principal_did"],
                receipt["issued_at"],
                action["category"],
                None,
                receipt.get("previous_receipt_hash"),
                "sha256:" + "0" * 64,
                json.dumps(receipt, separators=(",", ":")),
            ),
        )


def test_a_stored_receipt_outside_the_limits_does_not_break_reading(
    tmp_path: Path, issuer: Identity
) -> None:
    """One such row used to make every listing that included it raise."""
    log = AgencyLog(tmp_path / "log.sqlite")
    good = _r(issuer, summary="Before.")
    log.append(good)
    big = _over_limit(issuer, 2**53)
    _store_as_0_9_0(log, big)
    assert log.count() == 2
    for listing in (
        log.list_recent(),
        log.list_for_issuer(issuer.did),
        log.list_for_principal(issuer.did),
    ):
        assert sorted(r["receipt_id"] for r in listing) == sorted(
            [good["receipt_id"], big["receipt_id"]]
        )
    assert log.get(big["receipt_id"]) == big  # exactly as stored, 2^53 included
    assert log.get(good["receipt_id"]) == good
    # Still refused where it counts: when it is verified.
    from sm_arp import verify_receipt

    stored = log.get(big["receipt_id"])
    assert stored is not None and verify_receipt(stored).stage == "structure"
    # A re-append of it is refused, not crashed on, and leaves the row alone.
    _refused(log, big, "malformed")
    assert log.get(big["receipt_id"]) == big


def test_a_stored_row_with_a_duplicate_member_is_still_refused(
    tmp_path: Path, issuer: Identity
) -> None:
    """Rows are read as one JSON document: two members of one name are never
    resolved silently (a row the log did not write)."""
    log = AgencyLog(tmp_path / "log.sqlite")
    r = _r(issuer)
    log.append(r)
    with sqlite3.connect(log.path) as c:
        text = c.execute("SELECT receipt_json FROM receipts").fetchone()[0]
        c.execute(
            "UPDATE receipts SET receipt_json = ?",
            (text[:-1] + ',"receipt_id":"x"}',),
        )
    with pytest.raises(ValueError, match="duplicate_json_key"):
        log.get(r["receipt_id"])


# ── atomicity ───────────────────────────────────────────────────────────


def test_concurrent_forks_admit_exactly_one(tmp_path: Path, issuer: Identity) -> None:
    """The fork check and the insert run in one write transaction, so two appenders
    racing to extend the same predecessor cannot both succeed."""
    path = tmp_path / "issuer.sqlite"
    IssuerLog(path).append(g := _r(issuer))
    forks = [_r(issuer, g, summary=f"Racer {i}.") for i in range(8)]
    barrier = threading.Barrier(len(forks))
    outcomes: list[str] = []
    lock = threading.Lock()

    def run(r: dict[str, Any]) -> None:
        log = IssuerLog(path)
        barrier.wait()
        try:
            log.append(r)
            result = "ok"
        except AppendRefused as e:
            result = e.reason
        except sqlite3.OperationalError as e:  # pragma: no cover - would be a bug
            result = f"sqlite: {e}"
        with lock:
            outcomes.append(result)

    threads = [threading.Thread(target=run, args=(r,)) for r in forks]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(outcomes) == ["fork"] * (len(forks) - 1) + ["ok"]
    assert IssuerLog(path).count() == 2
