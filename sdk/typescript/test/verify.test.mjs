import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync, readdirSync } from "node:fs";
import {
  Identity,
  POLICY_REASONS,
  chainLink,
  checkReceipt,
  issueReceipt,
  verifyAsRelyingParty,
  verifyReceipt,
} from "../dist/index.js";

const root = new URL("../../../vectors/arp/", import.meta.url);
const corpus = (name) =>
  readdirSync(new URL(name + "/", root))
    .filter((f) => f.endsWith(".json"))
    .sort()
    .map((f) => JSON.parse(readFileSync(new URL(`${name}/${f}`, root))));
const index = (grants) => new Map(grants.map((g) => [g.receipt_id, g]));
const put = (o) =>
  Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined));
const held = (v) =>
  put({
    grants: v.grants && index(v.grants),
    revocations: v.revocations,
  });
const STAGE = {
  verify_pass: "accepted",
  accepted: "accepted",
  schema_fail: "structure",
  freshness_fail: "freshness",
  authority_fail: "authority_chain",
  policy_fail: "policy",
  hash_chain_fail: "hash_chain",
};
// What a vector needs and this SDK does not implement. It must be refused by name.
const UNSUPPORTED = {
  "06-purchase-under-arp-0.1-grant": "unsupported_grant_version",
  "29-purchase-under-agent-signed-arp-0.1-grant": "unsupported_grant_version",
  "pl-13-purchase-recorded-as-arp-0.1": "unsupported_version",
  "pl-19-preset-grant-references-a-dat": "unsupported_dat",
  "pl-20-preset-reversal-of-a-receipt-not-held": "unsupported_reversal",
};

test("every arp/0.2 vector gets its documented verdict", () => {
  const vectors = corpus("0.2");
  assert.equal(vectors.length, 36);
  for (const v of vectors) {
    const result = verifyReceipt(v.receipt, held(v));
    const unsupported = UNSUPPORTED[v.id];
    assert.equal(
      result.stage,
      unsupported ? "unsupported" : STAGE[v.expected_outcome],
      v.id,
    );
    if (unsupported) assert.equal(result.reason, unsupported, v.id);
    assert.equal(result.ok, result.stage === "accepted", v.id);
  }
});

test("every local-policy vector gets its documented verdict", () => {
  const vectors = corpus("0.2-policy");
  assert.equal(vectors.length, 22);
  const seen = new Set();
  for (const v of vectors) {
    const { preset, accept_versions: _, ...policy } = v.policy;
    const asOf = policy.revocations_complete_as_of;
    const options = put({
      ...policy,
      ...held(v),
      revocations_complete_as_of: asOf && new Date(asOf),
      now: v.verifier_now && new Date(v.verifier_now),
      prior: v.prior,
    });
    const result = (preset ? verifyAsRelyingParty : verifyReceipt)(
      v.receipt,
      options,
    );
    const unsupported = UNSUPPORTED[v.id];
    assert.equal(
      result.stage,
      unsupported ? "unsupported" : STAGE[v.expected_policy.outcome],
      v.id,
    );
    if (unsupported) assert.equal(result.reason, unsupported, v.id);
    else if (result.stage === "policy") {
      assert.equal(result.reason, v.expected_policy.reason, v.id);
      seen.add(result.reason);
    }
  }
  assert.deepEqual([...seen].sort(), [...POLICY_REASONS].sort());
});

test("an arp/0.1 receipt is refused by name, never passed over", () => {
  for (const v of corpus("0.1")) {
    if (v.receipt.version !== "arp/0.1" || v.id.startsWith("42-")) continue;
    assert.deepEqual(
      verifyReceipt(v.receipt),
      { ok: false, stage: "unsupported", reason: "unsupported_version" },
      v.id,
    );
  }
});

test("checkReceipt returning is not a verdict: it reads no grant", () => {
  const v = corpus("0.2").find((v) => v.id === "15-grant-expired");
  assert.doesNotThrow(() => checkReceipt(v.receipt));
  assert.equal(verifyReceipt(v.receipt, held(v)).stage, "authority_chain");
});

const principal = new Identity(Buffer.alloc(32, 1));
const agent = new Identity(Buffer.alloc(32, 2));
const NOW = "2026-06-10T12:00:00Z";
const grant = issueReceipt(principal, {
  principal_did: principal.did,
  issued_at: "2026-06-01T09:00:00Z",
  action: {
    category: "authority_granted",
    human_summary: "My agent may buy for me.",
    outcome: "completed",
    machine_payload: {
      granted_to_did: agent.did,
      granted_scope: ["purchase"],
      grant_expires_at: "2027-01-01T00:00:00Z",
    },
  },
});
const act = (extra = {}) =>
  issueReceipt(agent, {
    principal_did: principal.did,
    issued_at: NOW,
    action: {
      category: "purchase",
      human_summary: "Bought a paperback.",
      outcome: "completed",
      granted_by_receipt_id: grant.receipt_id,
    },
    ...extra,
  });
const full = (changes = {}) => ({
  now: new Date(NOW),
  expected_categories: ["purchase"],
  grants: index([grant]),
  revocations: [],
  revocations_complete_as_of: new Date(NOW),
  expect_genesis: true,
  ...changes,
});

test("a hybrid receipt is refused by name", () => {
  // issueReceipt will not sign one, so the container is added afterwards. The
  // refusal comes before the signature is looked at.
  const r = {
    ...act(),
    extensions: { "stellarminds.ai.hybrid_signatures": { v: 1 } },
  };
  assert.deepEqual(verifyReceipt(r, { grants: index([grant]) }), {
    ok: false,
    stage: "unsupported",
    reason: "unsupported_pq",
  });
});

test("the preset refuses missing context and never throws on the receipt", () => {
  assert.equal(verifyAsRelyingParty(act(), full()).ok, true);
  for (const name of [
    "now",
    "expected_categories",
    "grants",
    "revocations",
    "revocations_complete_as_of",
  ])
    for (const value of [undefined, null]) {
      const result = verifyAsRelyingParty(act(), full({ [name]: value }));
      assert.deepEqual(result, {
        ok: false,
        stage: "policy",
        reason: "missing_context",
      });
    }
  assert.equal(
    verifyAsRelyingParty(act(), full({ expect_genesis: false })).reason,
    "missing_context",
  );
  for (const junk of [null, undefined, 1, "x", [], {}, { version: "arp/0.2" }])
    assert.equal(verifyAsRelyingParty(junk, full()).stage, "structure");
});

test("the preset checks the chain both ways", () => {
  const prior = act();
  const next = act({ previous_receipt_hash: chainLink(prior) });
  const chained = full({ expect_genesis: false, prior });
  assert.equal(verifyAsRelyingParty(next, chained).ok, true);
  assert.equal(verifyAsRelyingParty(next, full()).stage, "hash_chain");
  assert.equal(verifyAsRelyingParty(act(), chained).stage, "hash_chain");
  assert.equal(
    verifyAsRelyingParty(next, full({ expect_genesis: false, prior: {} }))
      .stage,
    "hash_chain",
  );
});

test("revocation evidence bounds are inclusive", () => {
  for (const [seconds, reason] of [
    [-1, "revocation_evidence_stale"],
    [0, "accepted"],
    [300, "accepted"],
    [301, "revocation_evidence_future"],
  ]) {
    const at = new Date(Date.parse(NOW) + seconds * 1000);
    assert.equal(
      verifyAsRelyingParty(act(), full({ revocations_complete_as_of: at }))
        .reason,
      reason,
    );
  }
});

test("a mistake in the options throws instead of skipping a check", () => {
  for (const options of [
    { require_grant_preceeds_action: true, grants: new Map() },
    { require_grant_precedes_action: true },
    { require_grant_precedes_action: "yes", grants: new Map() },
    { expected_categories: [] },
    { expected_categories: "purchase" },
    { expected_categories: ["purchse"] },
    { revocations: [] },
    { grants: {} },
    { now: NOW },
    { now: new Date("x") },
    { max_skew_seconds: 5 },
    { now: new Date(NOW), max_skew_seconds: -1 },
    { revocations_complete_as_of: new Date(NOW) },
    { require_revocation_evidence: true, max_revocation_age_seconds: 0.5 },
  ])
    assert.throws(
      () => verifyReceipt(act(), options),
      TypeError,
      JSON.stringify(options),
    );
  assert.throws(
    () => verifyAsRelyingParty(act(), full({ prior: act() })),
    TypeError,
  );
  assert.throws(
    () => verifyAsRelyingParty(act(), full({ check_chain: false })),
    TypeError,
  );
});
