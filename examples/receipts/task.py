"""Run with Python after installing sm-arp-task; emits a portable exchange fixture."""

import base64
import json

from sm_arp_task import (
    artifact,
    create_agreement,
    digest,
    export_bundle,
    issue_decision,
    record_delivery,
    verify_exchange,
)

from sm_arp import (
    Identity,
    attach_witness,
    build_action,
    chain_link,
    issue_receipt,
    witness_receipt,
)

requester, provider = Identity.generate(), Identity.generate()
at = "2026-12-11T00:00:00Z"
grant = issue_receipt(
    requester,
    principal_did=requester.did,
    version="arp/0.2",
    issued_at=at,
    action=build_action(
        category="authority_granted",
        human_summary="Authorize task agreement.",
        machine_payload={
            "granted_to_did": requester.did,
            "granted_scope": ["commitment_entered"],
            "grant_expires_at": "2027-01-01T00:00:00Z",
        },
    ),
)
agreement = create_agreement(
    requester,
    principal_did=requester.did,
    provider_did=provider.did,
    provider_principal_did=provider.did,
    task_id="example-task",
    task_digest=digest(b"task"),
    criteria=[
        {
            "id": "review",
            "description_digest": digest(b"review output"),
            "verifier": "human-review",
            "verifier_version": "1",
            "required": True,
        }
    ],
    grant_id=grant["receipt_id"],
    issued_at=at,
)
witness = witness_receipt(
    agreement, provider, confirm=lambda _: True, grants={grant["receipt_id"]: grant}
)
assert witness.ok and witness.witness
assert attach_witness(agreement, witness.witness)
data = b"output\n"
delivery = record_delivery(
    provider, agreement, artifacts=[artifact("output", data, "text/plain")], issued_at=at
)
decision = issue_decision(
    requester,
    agreement,
    delivery,
    decision="accepted",
    accepted_artifacts=["output"],
    results=[{"criterion_id": "review", "status": "pass", "evidence_digests": [digest(data)]}],
    issued_at=at,
)
bundle = export_bundle(agreement, deliveries=[delivery], decisions=[decision], grants=[grant])
context = {"expected_agreement": chain_link(agreement), "expected_delivery": chain_link(delivery)}
assert verify_exchange(bundle, **context, artifacts={digest(data): data}).accepted
print(
    json.dumps(
        {
            "bundle": bundle,
            "context": {
                **context,
                "artifacts": {
                    digest(data): base64.b64encode(data).decode(),
                },
            },
        }
    )
)
