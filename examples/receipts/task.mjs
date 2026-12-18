import {
  Identity,
  issueReceipt,
  witnessReceipt,
  chainLink,
  digest,
} from "../../sdk/typescript/dist/index.js";
import {
  createAgreement,
  recordDelivery,
  issueDecision,
  exportBundle,
  artifact,
  verifyExchange,
} from "../../sdk/typescript-task/dist/index.js";
const requester = new Identity(),
  provider = new Identity(),
  issued_at = "2026-12-11T00:00:00Z";
const grant = issueReceipt(requester, {
  principal_did: requester.did,
  issued_at,
  action: {
    category: "authority_granted",
    human_summary: "Authorize task agreement.",
    outcome: "completed",
    machine_payload: {
      granted_to_did: requester.did,
      granted_scope: ["commitment_entered"],
      grant_expires_at: "2027-01-01T00:00:00Z",
    },
  },
});
let agreement = createAgreement(requester, {
  principal_did: requester.did,
  provider_did: provider.did,
  provider_principal_did: provider.did,
  task_id: "example-task",
  task_digest: digest(Buffer.from("task")),
  grant_id: grant.receipt_id,
  issued_at,
  criteria: [
    {
      id: "review",
      description_digest: digest(Buffer.from("review output")),
      verifier: "human-review",
      verifier_version: "1",
      required: true,
    },
  ],
});
agreement = witnessReceipt(provider, agreement, [grant]);
const data = Buffer.from("output\n");
const delivery = recordDelivery(provider, agreement, {
  artifacts: [artifact("output", data, "text/plain")],
  issued_at,
});
const decision = issueDecision(requester, agreement, delivery, {
  decision: "accepted",
  results: [
    {
      criterion_id: "review",
      status: "pass",
      evidence_digests: [digest(data)],
    },
  ],
  accepted_artifacts: ["output"],
  issued_at,
});
const bundle = exportBundle(agreement, {
  deliveries: [delivery],
  decisions: [decision],
  grants: [grant],
});
const context = {
  expected_agreement: chainLink(agreement),
  expected_delivery: chainLink(delivery),
};
if (
  !verifyExchange(bundle, {
    ...context,
    artifacts: new Map([[digest(data), data]]),
  }).accepted
)
  throw new Error("example failed");
console.log(
  JSON.stringify({
    bundle,
    context: {
      ...context,
      artifacts: { [digest(data)]: data.toString("base64") },
    },
  }),
);
