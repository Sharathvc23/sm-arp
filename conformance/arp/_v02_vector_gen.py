"""Generates the ``arp/0.2`` vectors (``spec/arp/0.2/spec.md`` §6).

Writes ``vectors/arp/0.2/``. Deterministic: the seeds are those of
``_vector_gen.py`` and Ed25519 signing has no randomness, so a second run
produces identical files. Like ``_vector_gen.py`` it builds everything from
primitives and does not import the ``sm_arp`` library.

A vector is the receipt under test plus what the verifier holds when it checks
it: ``grants`` (the ``authority_granted`` receipts) and ``revocations`` (the
``authority_revoked`` receipts). A member that is absent means the verifier
holds none.

Usage::

    python conformance/arp/_v02_vector_gen.py
"""

from __future__ import annotations

import base64
import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from conformance.arp._vector_gen import (
    COUNTERPARTY_DID,
    ISSUER_DID,
    ISSUER_SEED,
    ISSUER_SK,
    OTHER_ISSUER_DID,
    OTHER_ISSUER_SEED,
    OTHER_ISSUER_SK,
    PRINCIPAL_DID,
    PRINCIPAL_SEED,
    PRINCIPAL_SK,
    sign_receipt,
)

OUTPUT_DIR = Path(__file__).resolve().parent.parent.parent / "vectors" / "arp" / "0.2"
VERSION = "arp/0.2"

# In these vectors the issuer key is the agent, the principal key is the person
# it acts for, and the third key is somebody else (another agent, or another
# principal).
AGENT_SK, AGENT_DID = ISSUER_SK, ISSUER_DID
OTHER_SK, OTHER_DID = OTHER_ISSUER_SK, OTHER_ISSUER_DID
KEYS = {"issuer": ISSUER_SEED, "principal": PRINCIPAL_SEED, "other": OTHER_ISSUER_SEED}

GRANT_ID = "a0a0a0a0-a0a0-4a0a-8a0a-a0a0a0a0a0a0"
GRANT_EXPIRES = "2027-01-01T00:00:00Z"
GRANTED_AT = "2026-06-01T09:00:00Z"
ACTED_AT = "2026-06-10T12:00:00Z"


def receipt(
    receipt_id: str,
    category: str,
    summary: str,
    *,
    issuer_did: str = AGENT_DID,
    principal_did: str = PRINCIPAL_DID,
    issued_at: str = ACTED_AT,
    version: str = VERSION,
    **action: object,
) -> dict:
    return {
        "version": version,
        "receipt_id": receipt_id,
        "issuer_did": issuer_did,
        "principal_did": principal_did,
        "issued_at": issued_at,
        "action": {
            "category": category,
            "human_summary": summary,
            "outcome": "completed",
            **action,
        },
    }


def grant(
    *,
    receipt_id: str = GRANT_ID,
    sk: object = PRINCIPAL_SK,
    issuer_did: str = PRINCIPAL_DID,
    principal_did: str = PRINCIPAL_DID,
    to: str = AGENT_DID,
    scope: tuple[str, ...] = ("purchase", "payment_sent"),
    expires: str = GRANT_EXPIRES,
    version: str = VERSION,
) -> dict:
    """An ``authority_granted`` receipt, signed by ``sk``."""
    body = receipt(
        receipt_id,
        "authority_granted",
        "Authorized my shopping agent to buy and pay on my behalf until the end of 2026.",
        issuer_did=issuer_did,
        principal_did=principal_did,
        issued_at=GRANTED_AT,
        version=version,
        machine_payload={
            "granted_to_did": to,
            "granted_scope": list(scope),
            "grant_expires_at": expires,
        },
    )
    return sign_receipt(sk, body)  # type: ignore[arg-type]


def revocation(
    receipt_id: str,
    *,
    issued_at: str,
    sk: object = PRINCIPAL_SK,
    issuer_did: str = PRINCIPAL_DID,
    revokes: str = GRANT_ID,
) -> dict:
    """An ``authority_revoked`` receipt, signed by ``sk``."""
    body = receipt(
        receipt_id,
        "authority_revoked",
        "Withdrew my shopping agent's authority to buy and pay on my behalf.",
        issuer_did=issuer_did,
        issued_at=issued_at,
        machine_payload={"revokes_receipt_id": revokes},
    )
    return sign_receipt(sk, body)  # type: ignore[arg-type]


def purchase(receipt_id: str, *, granted_by: str | None = GRANT_ID, **kw: object) -> dict:
    """The agent's receipt for a purchase, signed by the agent."""
    action: dict[str, object] = {
        "counterparty_did": COUNTERPARTY_DID,
        "counterparty_label": "Harbor Books",
        "amount": {"currency": "USD", "cents": -2399},
    }
    if granted_by is not None:
        action["granted_by_receipt_id"] = granted_by
    body = receipt(
        receipt_id, "purchase", "Bought a paperback from Harbor Books ($23.99).", **kw, **action
    )
    return sign_receipt(AGENT_SK, body)


def emit(
    name: str,
    description: str,
    spec_ref: str,
    expected_outcome: str,
    body: dict,
    *,
    grants: list[dict] | None = None,
    revocations: list[dict] | None = None,
) -> None:
    vector: dict[str, object] = {
        "id": name,
        "description": description,
        "spec_ref": spec_ref,
        "expected_outcome": expected_outcome,
        "verifier_mode": "strict",
    }
    if grants is not None:
        vector["grants"] = grants
    if revocations is not None:
        vector["revocations"] = revocations
    vector["private_keys"] = {k: base64.b64encode(v).decode("ascii") for k, v in KEYS.items()}
    vector["receipt"] = body
    path = OUTPUT_DIR / f"{name}.json"
    path.write_text(json.dumps(vector, indent=2, ensure_ascii=False) + "\n")
    print(f"  wrote {path.relative_to(OUTPUT_DIR.parent.parent.parent)}")


def positives() -> None:
    emit(
        "01-message-sent",
        "An arp/0.2 receipt in a category that needs no grant. The envelope is the "
        "arp/0.1 envelope with another version value.",
        "spec.md §2",
        "verify_pass",
        sign_receipt(
            AGENT_SK,
            receipt(
                "01010101-0101-4101-8101-010101010101",
                "message_sent",
                "Sent Harbor Books a question about delivery times.",
                counterparty_did=COUNTERPARTY_DID,
            ),
        ),
    )
    emit(
        "02-authority-granted",
        "The principal grants its agent authority, in a receipt the principal issues and signs.",
        "spec.md §3",
        "verify_pass",
        grant(),
    )
    emit(
        "03-authority-revoked",
        "The principal withdraws the grant of vector 02, in a receipt the principal "
        "issues and signs.",
        "spec.md §3",
        "verify_pass",
        revocation("03030303-0303-4303-8303-030303030303", issued_at="2026-07-01T09:00:00Z"),
    )
    emit(
        "04-purchase-with-grant",
        "A purchase by the agent that names the grant of vector 02. The verifier "
        "holds the grant, and it passes every step of spec 0.1 §4.5.",
        "spec.md §4",
        "verify_pass",
        purchase("04040404-0404-4404-8404-040404040404"),
        grants=[grant()],
    )
    wildcard = grant(receipt_id="a5a5a5a5-a5a5-4a5a-8a5a-a5a5a5a5a5a5", scope=("*",))
    emit(
        "05-commitment-under-wildcard-grant",
        'A commitment entered under a grant whose scope is ["*"], which covers every category.',
        "spec.md §4",
        "verify_pass",
        sign_receipt(
            AGENT_SK,
            receipt(
                "05050505-0505-4505-8505-050505050505",
                "commitment_entered",
                "Agreed to a 12-month book subscription with Harbor Books.",
                counterparty_did=COUNTERPARTY_DID,
                granted_by_receipt_id=wildcard["receipt_id"],
            ),
        ),
        grants=[wildcard],
    )
    old = grant(receipt_id="a6a6a6a6-a6a6-4a6a-8a6a-a6a6a6a6a6a6", version="arp/0.1")
    emit(
        "06-purchase-under-arp-0.1-grant",
        "An arp/0.2 purchase whose grant is an arp/0.1 receipt issued by the "
        "principal. The rules of §4 are about the action's version: a grant of "
        "either version satisfies them when the principal issued it.",
        "spec.md §2, §4",
        "verify_pass",
        purchase("06060606-0606-4606-8606-060606060606", granted_by=old["receipt_id"]),
        grants=[old],
    )
    emit(
        "07-message-naming-a-grant",
        "A category that needs no grant may still name one. A verifier that holds "
        "the grant checks it the same way.",
        "spec.md §4",
        "verify_pass",
        sign_receipt(
            AGENT_SK,
            receipt(
                "07070707-0707-4707-8707-070707070707",
                "message_sent",
                "Told Harbor Books the order may be left with a neighbour.",
                counterparty_did=COUNTERPARTY_DID,
                granted_by_receipt_id=wildcard["receipt_id"],
            ),
        ),
        grants=[wildcard],
    )
    emit(
        "08-purchase-before-revocation",
        "The principal revoked the grant on 2026-07-01. This purchase is dated "
        "2026-06-10, before the revocation, which does not reach back.",
        "spec.md §4; spec 0.1 §4.5 step 8",
        "verify_pass",
        purchase("08080808-0808-4808-8808-080808080808"),
        grants=[grant()],
        revocations=[
            revocation("03030303-0303-4303-8303-030303030303", issued_at="2026-07-01T09:00:00Z")
        ],
    )
    emit(
        "09-revocation-by-agent-is-ignored",
        "The verifier holds a revocation of the grant dated before the purchase, "
        "issued and signed by another agent in the principal's name. Only the "
        "principal revokes, so it withdraws nothing and the purchase verifies.",
        "spec.md §3; spec 0.1 §4.5 revocation rule",
        "verify_pass",
        purchase("09090909-0909-4909-8909-090909090909"),
        grants=[grant()],
        revocations=[
            revocation(
                "b9b9b9b9-b9b9-4b9b-8b9b-b9b9b9b9b9b9",
                issued_at="2026-06-05T09:00:00Z",
                sk=OTHER_SK,
                issuer_did=OTHER_DID,
            )
        ],
    )


def negatives() -> None:
    emit(
        "10-grant-issued-by-agent",
        "An authority_granted receipt that names the principal and is issued and "
        "signed by the agent it grants to. Its signature verifies. In arp/0.2 a "
        "grant MUST be issued by its principal.",
        "spec.md §3",
        "authority_fail",
        grant(receipt_id="10101010-1010-4010-8010-101010101010", sk=AGENT_SK, issuer_did=AGENT_DID),
    )
    emit(
        "11-revocation-issued-by-agent",
        "An authority_revoked receipt in the principal's name, issued and signed "
        "by an agent. In arp/0.2 a revocation MUST be issued by its principal.",
        "spec.md §3",
        "authority_fail",
        revocation(
            "11111111-1111-4111-8111-111111111111",
            issued_at="2026-07-01T09:00:00Z",
            sk=AGENT_SK,
            issuer_did=AGENT_DID,
        ),
    )
    emit(
        "12-purchase-without-grant",
        "A purchase with no granted_by_receipt_id. The same receipt under arp/0.1 "
        "verifies. In arp/0.2 a high-stakes action MUST name its grant.",
        "spec.md §4",
        "authority_fail",
        purchase("12121212-1212-4212-8212-121212121212", granted_by=None),
    )
    emit(
        "13-purchase-grant-not-held",
        "A purchase that names a grant the verifier does not hold. The grant is "
        "required, and a verifier without it cannot say it is valid: it MUST "
        "reject, not accept unchecked.",
        "spec.md §4",
        "authority_fail",
        purchase("13131313-1313-4313-8313-131313131313"),
    )
    emit(
        "14-grant-scope-excludes-category",
        "A payment under a grant whose scope is purchase only.",
        "spec.md §4; spec 0.1 §4.5 step 6",
        "authority_fail",
        sign_receipt(
            AGENT_SK,
            receipt(
                "14141414-1414-4414-8414-141414141414",
                "payment_sent",
                "Paid Harbor Books $23.99.",
                counterparty_did=COUNTERPARTY_DID,
                amount={"currency": "USD", "cents": -2399},
                granted_by_receipt_id=GRANT_ID,
            ),
        ),
        grants=[grant(scope=("purchase",))],
    )
    emit(
        "15-grant-expired",
        "The grant expired on 2026-06-05. The purchase is dated 2026-06-10.",
        "spec.md §4; spec 0.1 §4.5 step 5",
        "authority_fail",
        purchase("15151515-1515-4515-8515-151515151515"),
        grants=[grant(expires="2026-06-05T00:00:00Z")],
    )
    emit(
        "16-grant-expiry-compared-as-instants",
        "The grant expires at 2026-06-10T13:00:00+02:00, which is 11:00:00Z. The "
        "purchase is dated 12:00:00Z, an hour later. Compared as text the expiry "
        "sorts after the purchase and the grant looks valid; compared as instants "
        "it has expired.",
        "spec.md §4; spec 0.1 §4.5 step 5",
        "authority_fail",
        purchase("16161616-1616-4616-8616-161616161616"),
        grants=[grant(expires="2026-06-10T13:00:00+02:00")],
    )
    emit(
        "17-grantee-is-another-agent",
        "The principal's grant names another agent as the grantee. This agent cites it.",
        "spec.md §4; spec 0.1 §4.5 step 7",
        "authority_fail",
        purchase("17171717-1717-4717-8717-171717171717"),
        grants=[grant(to=OTHER_DID)],
    )
    emit(
        "18-grant-names-another-principal",
        "A valid grant to this agent, issued by a different principal than the "
        "one this purchase is made for.",
        "spec.md §4; spec 0.1 §4.5 step 3",
        "authority_fail",
        purchase("18181818-1818-4818-8818-181818181818"),
        grants=[grant(sk=OTHER_SK, issuer_did=OTHER_DID, principal_did=OTHER_DID)],
    )
    emit(
        "19-grant-signed-by-agent-in-principals-name",
        "The grant names the right principal and the right grantee, and its "
        "signature verifies, but the agent issued and signed it. A signature "
        "shows who signed, not that the signer may speak for the principal. "
        "arp/0.2 has no delegate exception.",
        "spec.md §3, §4; spec 0.1 §4.5 step 3a",
        "authority_fail",
        purchase("19191919-1919-4919-8919-191919191919"),
        grants=[grant(sk=AGENT_SK, issuer_did=AGENT_DID)],
    )
    widened = copy.deepcopy(grant(scope=("message_sent",)))
    widened["action"]["machine_payload"]["granted_scope"] = ["purchase"]
    emit(
        "20-grant-tampered",
        "The principal signed a grant for message_sent. Its scope was changed to "
        "purchase afterwards, so its signature no longer verifies.",
        "spec.md §4; spec 0.1 §4.5 step 2",
        "authority_fail",
        purchase("20202020-2020-4020-8020-202020202020"),
        grants=[widened],
    )
    emit(
        "21-grant-revoked-before-action",
        "The principal revoked the grant on 2026-06-05. The purchase is dated 2026-06-10.",
        "spec.md §4; spec 0.1 §4.5 step 8",
        "authority_fail",
        purchase("21212121-2121-4121-8121-212121212121"),
        grants=[grant()],
        revocations=[
            revocation("c1c1c1c1-c1c1-4c1c-8c1c-c1c1c1c1c1c1", issued_at="2026-06-05T09:00:00Z")
        ],
    )
    not_a_grant = sign_receipt(
        PRINCIPAL_SK,
        receipt(
            "a2a2a2a2-a2a2-4a2a-8a2a-a2a2a2a2a2a2",
            "message_sent",
            "Told my agent it may buy books.",
            issuer_did=PRINCIPAL_DID,
            issued_at=GRANTED_AT,
        ),
    )
    emit(
        "22-reference-is-not-a-grant",
        "granted_by_receipt_id names a receipt the principal issued, but it is a "
        "message_sent receipt, not an authority_granted one.",
        "spec.md §4; spec 0.1 §4.5 step 4",
        "authority_fail",
        purchase("22222222-2222-4222-8222-222222222222", granted_by=not_a_grant["receipt_id"]),
        grants=[not_a_grant],
    )
    emit(
        "23-unknown-version",
        "version is arp/0.3, which this specification does not define. The "
        "signature is valid. A verifier MUST reject a version it does not "
        "implement and MUST NOT fall back to the rules of another.",
        "spec.md §2",
        "schema_fail",
        sign_receipt(
            AGENT_SK,
            receipt(
                "23232323-2323-4323-8323-232323232323",
                "message_sent",
                "Sent a message under a version that does not exist.",
                version="arp/0.3",
            ),
        ),
    )


def main() -> int:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    print(f"Generating arp/0.2 conformance vectors in {OUTPUT_DIR}\n")
    positives()
    negatives()
    print(f"\nDone. {len(list(OUTPUT_DIR.glob('*.json')))} vectors generated.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
