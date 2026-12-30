"""Generates the local-policy vectors (``spec/arp/0.2/policy.md`` §6).

Writes ``vectors/arp/0.2-policy/``. Deterministic, built from the primitives of
``_vector_gen.py`` and ``_v02_vector_gen.py``, without the ``sm_arp`` library.

Every vector has two verdicts. ``expected_outcome`` is the verdict of ``arp/0.1``
or ``arp/0.2`` on the receipt with the grants, revocations and originals held,
and no policy. ``expected_policy`` is the verdict under ``policy``. A held member
that is absent means the verifier did not supply it; an empty one means it holds
none.

Usage::

    python conformance/arp/_policy_vector_gen.py
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from conformance.arp._v02_vector_gen import (
    ACTED_AT,
    AGENT_SK,
    COUNTERPARTY_DID,
    GRANT_EXPIRES,
    GRANT_ID,
    GRANTED_AT,
    KEYS,
    OTHER_DID,
    OTHER_SK,
    PRINCIPAL_DID,
    PRINCIPAL_SK,
    grant,
    purchase,
    receipt,
    revocation,
)
from conformance.arp._vector_gen import receipt_hash_chain_link, sign_receipt

OUTPUT_DIR = Path(__file__).resolve().parent.parent.parent / "vectors" / "arp" / "0.2-policy"
PRESET = {
    "preset": "relying-party",
    "expected_categories": ["purchase"],
    "revocations_complete_as_of": ACTED_AT,
}
GENESIS = {**PRESET, "expect_genesis": True}
EVIDENCE = {"require_revocation_evidence": True}


def uuid(n: int) -> str:
    d = f"{n:02d}"
    return f"{d * 4}-{d * 2}-4{d}{d[0]}-8{d}{d[0]}-{d * 6}"


def emit(
    name: str,
    description: str,
    spec_ref: str,
    body: dict,
    policy: dict,
    outcome: str,
    reason: str | None = None,
    *,
    base: str = "verify_pass",
    **held: object,
) -> None:
    expected = {"outcome": outcome} | ({"reason": reason} if reason else {})
    vector: dict[str, object] = {
        "id": name,
        "description": description,
        "spec_ref": spec_ref,
        "profile": "local-policy",
        "expected_outcome": base,
        "verifier_mode": "strict",
        "policy": policy,
        "expected_policy": expected,
        **held,
        "private_keys": {k: base64.b64encode(v).decode("ascii") for k, v in KEYS.items()},
        "receipt": body,
    }
    path = OUTPUT_DIR / f"{name}.json"
    path.write_text(json.dumps(vector, indent=2, ensure_ascii=False) + "\n")
    print(f"  wrote {path.relative_to(OUTPUT_DIR.parent.parent.parent)}")


def precedence() -> None:
    policy = {"require_grant_precedes_action": True}
    emit(
        "pl-01-grant-before-action",
        "The grant is dated nine days before the purchase.",
        "policy.md §2.2",
        purchase(uuid(1)),
        policy,
        "accepted",
        grants=[grant()],
    )
    emit(
        "pl-02-grant-at-the-actions-instant",
        "The grant and the purchase have the same issued_at. A grant is refused only "
        "when it is dated after the action.",
        "policy.md §2.2",
        purchase(uuid(2), issued_at=GRANTED_AT),
        policy,
        "accepted",
        grants=[grant()],
    )
    emit(
        "pl-03-grant-after-action",
        "The purchase is dated half an hour before its grant. arp/0.2 does not compare "
        "the two dates and accepts it.",
        "policy.md §2.2; spec.md §6",
        purchase(uuid(3), issued_at="2026-06-01T08:30:00Z"),
        policy,
        "policy_fail",
        "grant_after_action",
        grants=[grant()],
    )


def evidence() -> None:
    def case(n: int, name: str, text: str, policy: dict, *rest: object, **held: object) -> None:
        emit(
            f"pl-{n:02d}-{name}",
            text,
            "policy.md §2.3",
            purchase(uuid(n)),
            {**EVIDENCE, **policy},
            *rest,  # type: ignore[arg-type]
            grants=[grant()],
            **held,
        )

    case(
        4,
        "revocations-complete-to-the-action",
        "The verifier holds no revocation and says its set is complete as of the "
        "purchase's own issued_at, which is as far as spec 0.1 §4.5 step 8 looks.",
        {"revocations_complete_as_of": ACTED_AT},
        "accepted",
        revocations=[],
    )
    case(
        5,
        "revocations-not-supplied",
        "The verifier did not supply revocations. arp/0.2 accepts the receipt and says "
        "nothing about revocation; the policy refuses it.",
        {},
        "policy_fail",
        "revocation_evidence_missing",
    )
    case(
        6,
        "revocations-without-an-as-of",
        "The verifier supplies an empty set and does not say up to when it is complete.",
        {},
        "policy_fail",
        "revocation_evidence_missing",
        revocations=[],
    )
    case(
        7,
        "revocations-one-second-old",
        "The set is complete as of one second before the purchase, and no age is allowed.",
        {"revocations_complete_as_of": "2026-06-10T11:59:59Z"},
        "policy_fail",
        "revocation_evidence_stale",
        revocations=[],
    )
    case(
        8,
        "revocations-within-the-allowed-age",
        "The set is an hour older than the purchase, and the verifier allows an hour.",
        {
            "revocations_complete_as_of": "2026-06-10T11:00:00Z",
            "max_revocation_age_seconds": 3600,
        },
        "accepted",
        revocations=[],
    )
    case(
        9,
        "revocations-complete-in-the-future",
        "The set is said to be complete as of 301 seconds after the verifier's current "
        "time, one second more than the freshness window. Nobody holds revocations "
        "that have not been issued.",
        {"revocations_complete_as_of": "2026-06-10T12:05:01Z"},
        "policy_fail",
        "revocation_evidence_future",
        revocations=[],
        verifier_now=ACTED_AT,
    )
    emit(
        "pl-10-no-grant-no-revocation-evidence",
        "A message names no grant and needs none, so there is nothing to have been "
        "revoked and no evidence is asked for.",
        "policy.md §2.3",
        message(10),
        EVIDENCE,
        "accepted",
    )


def message(n: int) -> dict:
    return sign_receipt(
        AGENT_SK,
        receipt(
            uuid(n),
            "message_sent",
            "Sent Harbor Books a question about delivery times.",
            counterparty_did=COUNTERPARTY_DID,
        ),
    )


def categories() -> None:
    emit(
        "pl-11-expected-category",
        "A purchase, presented to a verifier that acts on purchases and payments.",
        "policy.md §2.1",
        purchase(uuid(11)),
        {"accept_versions": ["arp/0.2"], "expected_categories": ["purchase", "payment_sent"]},
        "accepted",
        grants=[grant()],
    )
    emit(
        "pl-12-spending-recorded-as-other",
        "The agent holds no grant and records its purchase under the category other, "
        "which arp/0.2 accepts without one.",
        "policy.md §2.1; spec.md §2 item 4",
        sign_receipt(
            AGENT_SK,
            receipt(
                uuid(12),
                "other",
                "Bought a paperback from Harbor Books ($23.99).",
                amount={"currency": "USD", "cents": -2399},
                machine_payload={"action_type_label": "book_order"},
            ),
        ),
        {"accept_versions": ["arp/0.2"], "expected_categories": ["purchase"]},
        "policy_fail",
        "unexpected_category",
    )
    emit(
        "pl-13-purchase-recorded-as-arp-0.1",
        "The same purchase recorded under arp/0.1, where no grant is needed. A verifier "
        "that accepts arp/0.2 only refuses it before anything else is looked at.",
        "policy.md §2.1; spec.md §2 item 4",
        purchase(uuid(13), granted_by=None, version="arp/0.1"),
        {"accept_versions": ["arp/0.2"], "expected_categories": ["purchase"]},
        "schema_fail",
    )


def preset() -> None:
    held: dict[str, object] = {
        "grants": [grant()],
        "revocations": [],
        "verifier_now": "2026-06-10T12:00:30Z",
    }
    previous = message(90)
    link = receipt_hash_chain_link(previous)

    def chained(n: int, prior: dict) -> dict:
        body = purchase(uuid(n))
        del body["signature"]
        body["previous_receipt_hash"] = receipt_hash_chain_link(prior)
        return sign_receipt(AGENT_SK, body)

    good = chained(14, previous)
    assert good["previous_receipt_hash"] == link
    emit(
        "pl-14-preset-accepts",
        "Everything the preset asks for is supplied and in order.",
        "policy.md §3",
        good,
        PRESET,
        "accepted",
        prior=previous,
        **held,
    )
    emit(
        "pl-15-preset-accepts-a-first-receipt",
        "The verifier has established that the agent has no earlier receipt.",
        "policy.md §3",
        purchase(uuid(15)),
        GENESIS,
        "accepted",
        **held,
    )
    emit(
        "pl-16-preset-without-revocations",
        "The verifier's lookup of revocations gave nothing back, and it says so by "
        "supplying none. The preset does not read that as an empty set.",
        "policy.md §3",
        purchase(uuid(16)),
        GENESIS,
        "policy_fail",
        "missing_context",
        **{k: v for k, v in held.items() if k != "revocations"},
    )
    foreign = sign_receipt(
        OTHER_SK, receipt(uuid(91), "message_sent", "Asked for a quote.", issuer_did=OTHER_DID)
    )
    emit(
        "pl-17-preset-predecessor-of-another-issuer",
        "previous_receipt_hash is the link of a receipt another agent issued. The hash "
        "matches; a chain is per issuer (spec 0.1 §6.4).",
        "policy.md §3",
        chained(17, foreign),
        PRESET,
        "hash_chain_fail",
        prior=foreign,
        **held,
    )
    altered = message(92)
    altered["action"]["human_summary"] = "Sent Harbor Books nothing at all."
    emit(
        "pl-18-preset-predecessor-altered",
        "The predecessor was altered after it was signed, and the purchase links to the "
        "altered copy. The hash matches and the predecessor's signature does not verify.",
        "policy.md §3",
        chained(18, altered),
        PRESET,
        "hash_chain_fail",
        prior=altered,
        **held,
    )
    emit(
        "pl-19-preset-grant-references-a-dat",
        "The grant refers to a DAT, whose limits this verifier cannot evaluate. arp/0.2 "
        "accepts the purchase on the grant's categories, expiry and grantee.",
        "policy.md §3",
        purchase(uuid(19)),
        GENESIS,
        "policy_fail",
        "missing_context",
        **{**held, "grants": [dat_grant()]},
    )
    emit(
        "pl-20-preset-reversal-of-a-receipt-not-held",
        "The receipt reverses one the verifier does not hold, so the rule that only the "
        "issuer reverses (spec 0.1 §4.2) was not evaluated.",
        "policy.md §3",
        purchase(uuid(20), reversal_of_receipt_id=uuid(93)),
        GENESIS,
        "policy_fail",
        "missing_context",
        **held,
    )
    emit(
        "pl-21-preset-receipt-outside-the-window",
        "The purchase is dated 301 seconds before the verifier's current time.",
        "policy.md §3; spec 0.1 §3.3",
        purchase(uuid(21)),
        GENESIS,
        "freshness_fail",
        **{**held, "verifier_now": "2026-06-10T12:05:01Z"},
    )
    emit(
        "pl-22-preset-grant-revoked",
        "The verifier holds the principal's revocation, dated before the purchase.",
        "policy.md §3; spec 0.1 §4.5 step 8",
        purchase(uuid(22)),
        GENESIS,
        "authority_fail",
        base="authority_fail",
        **{**held, "revocations": [revocation(uuid(94), issued_at="2026-06-05T09:00:00Z")]},
    )


def dat_grant() -> dict:
    body = receipt(
        GRANT_ID,
        "authority_granted",
        "Authorized my shopping agent to buy within the limits of my books budget.",
        issuer_did=PRINCIPAL_DID,
        issued_at=GRANTED_AT,
        machine_payload={
            "granted_to_did": grant()["action"]["machine_payload"]["granted_to_did"],
            "granted_scope": ["purchase"],
            "grant_expires_at": GRANT_EXPIRES,
            "dat_grant_id": f"dat:{PRINCIPAL_DID}:books-budget",
        },
    )
    return sign_receipt(PRINCIPAL_SK, body)


def main() -> int:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    print(f"Generating local-policy vectors in {OUTPUT_DIR}\n")
    precedence()
    evidence()
    categories()
    preset()
    print(f"\nDone. {len(list(OUTPUT_DIR.glob('*.json')))} vectors generated.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
