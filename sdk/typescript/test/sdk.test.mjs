import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync, readdirSync } from "node:fs";
import { spawnSync } from "node:child_process";
import {
  Identity,
  canonical,
  canonicalReceipt,
  chainLink,
  verifyExchange,
  verifyExternal,
  keyBinding,
  parseJson,
  foreignReference,
  verifySignature,
  evaluatorPolicyDigest,
  issueEvaluation,
  verifyEvaluations,
  verifyTaskStatus,
  auditAndWitnessStatus,
  statusMerkleRoot,
  verifyStatusInclusion,
  issueDispute,
  issueReceipt,
} from "../dist/index.js";
import { keyFromDid, publicKey } from "../dist/crypto.js";
const root = new URL("../../../", import.meta.url);
const read = (path) => JSON.parse(readFileSync(new URL(path, root)));
const ctx = (c) => ({
  ...c,
  artifacts: new Map(
    Object.entries(c.artifacts ?? {}).map(([k, v]) => [
      k,
      Buffer.from(v, "base64"),
    ]),
  ),
});
for (const name of readdirSync(new URL("vectors/task-acceptance/0.1/", root))) {
  test(`Python frozen exchange: ${name}`, () => {
    const v = read("vectors/task-acceptance/0.1/" + name),
      result = verifyExchange(v.bundle, ctx(v.context));
    for (const [k, value] of Object.entries(v.expected))
      assert.equal(result[k], value, k);
  });
}
const evaluatorVectors = read("vectors/task-evaluation/0.1/python-signed.json");
const statusVectors = read("vectors/task-status/0.1/python-signed.json");
const statusBundle = read("vectors/task-acceptance/0.1/accepted.json").bundle;
for (const item of statusVectors.cases) {
  test(`Python status vector: ${item.id}`, () => {
    const result = verifyTaskStatus(item.bundle ?? statusBundle, item.proof, {
      ...ctx(statusVectors.context),
      trusted_log_did: item.trusted_log_did ?? statusVectors.log_id,
      trusted_monitors: item.trusted_monitors ?? [statusVectors.monitor_id],
      min_monitors: item.min_monitors ?? 1,
      checked_at: new Date(statusVectors.checked_at),
      max_checkpoint_age_seconds:
        item.max_checkpoint_age_seconds ??
        statusVectors.max_checkpoint_age_seconds,
    });
    for (const [key, value] of Object.entries(item.expected))
      assert.deepEqual(result[key], value, key);
    for (const [key, value] of Object.entries(item.expected_exchange))
      assert.deepEqual(result.exchange[key], value, `exchange.${key}`);
  });
}
test("Node monitor replays Python checkpoints and signs identical attestations", () => {
  const options = {
    trusted_log_did: statusVectors.log_id,
    monitor: new Identity(Buffer.alloc(32, "m")),
  };
  assert.deepEqual(
    auditAndWitnessStatus(
      statusVectors.historical_events,
      statusVectors.historical_checkpoint,
      options,
    ),
    statusVectors.historical_monitor,
  );
  assert.deepEqual(
    auditAndWitnessStatus(
      statusVectors.current_events,
      statusVectors.current_checkpoint,
      {
        ...options,
        previous_checkpoint: statusVectors.historical_checkpoint,
      },
    ),
    statusVectors.current_monitor,
  );
  assert.throws(
    () => auditAndWitnessStatus([], statusVectors.current_checkpoint, options),
    /incomplete_event_log/,
  );
  const tampered = structuredClone(statusVectors.current_events);
  tampered[0].bundle_digest = "sha256:" + "0".repeat(64);
  assert.throws(
    () =>
      auditAndWitnessStatus(
        tampered,
        statusVectors.current_checkpoint,
        options,
      ),
    /checkpoint_projection_mismatch/,
  );
  assert.throws(
    () =>
      auditAndWitnessStatus(
        statusVectors.rewritten_events,
        statusVectors.rewritten_checkpoint,
        {
          ...options,
          previous_checkpoint: statusVectors.historical_checkpoint,
        },
      ),
    /inconsistent_history/,
  );
});
test("Node verifies Python RFC 9162 inclusion paths", () => {
  for (const item of statusVectors.merkle_cases) {
    const value = Buffer.from(item.value, "base64");
    assert.equal(
      verifyStatusInclusion(value, item.index, item.size, item.path, item.root),
      true,
      `${item.size}/${item.index}`,
    );
    assert.equal(
      "sha256:" +
        statusMerkleRoot(
          Array.from({ length: item.size }, (_, i) =>
            Buffer.from(`status event ${i}`),
          ),
        ).toString("hex"),
      item.root,
    );
    assert.equal(
      verifyStatusInclusion(
        Buffer.from("tampered"),
        item.index,
        item.size,
        item.path,
        item.root,
      ),
      false,
    );
  }
});
const evaluatorBundle = read(
  "vectors/task-acceptance/0.1/accepted.json",
).bundle;
test("Node evaluator issuance matches Python signed bytes", () => {
  const signer = new Identity(Buffer.alloc(32, "e"));
  assert.equal(
    signer.did,
    evaluatorVectors.policy.rules["check-1"].evaluators[0],
  );
  assert.equal(
    evaluatorPolicyDigest(evaluatorVectors.policy, evaluatorBundle.agreement),
    evaluatorVectors.trusted_policy_digest,
  );
  const issued = issueEvaluation(
    signer,
    evaluatorBundle.agreement,
    evaluatorBundle.deliveries[0],
    evaluatorVectors.policy,
    {
      criterion_id: "check-1",
      result: "pass",
      evidence_digests: Object.keys(evaluatorVectors.context.artifacts),
      observed_at: "2026-12-11T01:00:00Z",
    },
  );
  assert.deepEqual(issued, evaluatorVectors.cases[0].evaluations[0]);
});
for (const item of evaluatorVectors.cases) {
  test(`Python evaluator vector: ${item.id}`, () => {
    const result = verifyEvaluations(
      evaluatorBundle,
      item.evaluations,
      evaluatorVectors.policy,
      {
        ...ctx(evaluatorVectors.context),
        trusted_policy_digest:
          item.trusted_policy_digest ?? evaluatorVectors.trusted_policy_digest,
        evidence: new Map(
          Object.entries(item.evidence ?? {}).map(([key, value]) => [
            key,
            Buffer.from(value, "base64"),
          ]),
        ),
        checked_at: new Date(evaluatorVectors.checked_at),
        max_age_seconds:
          item.max_age_seconds ?? evaluatorVectors.max_age_seconds,
      },
    );
    for (const [key, value] of Object.entries(item.expected))
      assert.deepEqual(result[key], value, key);
  });
}
test("canonical signatures, detached witnesses and caller pins", () => {
  const v = read("vectors/task-acceptance/0.1/accepted.json"),
    r = v.bundle.agreement;
  const signer = new Identity(Buffer.alloc(32, "r"));
  assert.equal(signer.did, r.issuer_did);
  assert.equal(
    signer.sign(canonicalReceipt(r)).toString("base64"),
    r.signature,
  );
  const h = chainLink(r);
  delete r.evidence;
  assert.equal(chainLink(r), h);
  assert.equal(
    verifyExchange(v.bundle, ctx(v.context)).reason,
    "agreement_unconfirmed",
  );
  const good = read("vectors/task-acceptance/0.1/accepted.json");
  assert.equal(verifyExchange(good.bundle).state, "untrusted");
  assert.equal(
    verifyExchange(good.bundle, {
      ...ctx(good.context),
      pq_policy: "pq-required",
    }).ok,
    false,
  );
});
test("foreign SDK receipt retains proof metadata and requires held keys", () => {
  const v = read("vectors/agent-receipts/0.7.0/upstream-python.json"),
    r = v.receipt;
  const options = {
    keys: new Map([
      [
        keyBinding(r.issuer.id, r.proof.verificationMethod),
        Buffer.from(v.public_key, "base64"),
      ],
    ]),
  };
  assert.equal(verifyExternal(r, options).ok, true);
  assert.equal(verifyExternal(r, { keys: new Map() }).reason, "untrusted_key");
  const ref = foreignReference(r);
  r.proof.created = "2026-12-12T00:00:00Z";
  assert.equal(
    verifyExternal(r, { ...options, expected: ref }).reason,
    "reference_mismatch",
  );
});
for (const raw of [
  '{"x":1,"x":2}',
  "[1,]",
  '{"x":1,}',
  "1e400",
  "9007199254740992",
  '"\\ud800"',
  "[".repeat(26) + "0" + "]".repeat(26),
])
  test(`reject JSON ${raw.slice(0, 40)}`, () =>
    assert.throws(() => parseJson(raw)));
test("JSON integer lexical forms and dangerous object keys", () => {
  assert.equal(
    canonical(parseJson('{"x":1.0,"y":1e0}')).toString(),
    '{"x":1,"y":1}',
  );
  const v = parseJson('{"__proto__":{"admin":true}}');
  assert.equal({}.admin, undefined);
  assert.equal(Object.hasOwn(v, "__proto__"), true);
  assert.throws(
    () =>
      canonical({
        get x() {
          throw new Error("getter executed");
        },
      }),
    /not_json/,
  );
  assert.throws(() => canonical(new Date()), /not_json/);
});
test("small-order, invalid, oversized keys and noncanonical signature encodings", () => {
  for (const raw of [
    Buffer.alloc(32),
    Buffer.concat([Buffer.from([1]), Buffer.alloc(31)]),
    Buffer.alloc(32, 255),
  ])
    assert.throws(() => publicKey(raw));
  assert.throws(() => keyFromDid("did:key:z" + "1".repeat(1000)));
  const v = read("vectors/task-acceptance/0.1/accepted.json").bundle.agreement;
  v.signature = v.signature.slice(0, -3) + "x==";
  assert.equal(verifySignature(v), false);
});
test("Python issues, TypeScript verifies; TypeScript issues, Python verifies", () => {
  const python = process.env.PYTHON ?? "python3";
  const p = spawnSync(python, ["examples/receipts/task.py"], {
    cwd: root,
    encoding: "utf8",
  });
  assert.equal(p.status, 0, p.stderr);
  const pv = JSON.parse(p.stdout);
  assert.equal(verifyExchange(pv.bundle, ctx(pv.context)).accepted, true);
  const n = spawnSync(process.execPath, ["examples/receipts/task.mjs"], {
    cwd: root,
    encoding: "utf8",
  });
  assert.equal(n.status, 0, n.stderr);
  const verify = spawnSync(
    python,
    [
      "-c",
      'import sys,json,base64; from sm_arp_task import verify_exchange; v=json.load(sys.stdin); c=v["context"]; c["artifacts"]={k:base64.b64decode(x) for k,x in c["artifacts"].items()}; r=verify_exchange(v["bundle"],**c); assert r.accepted,r',
    ],
    { cwd: root, input: n.stdout, encoding: "utf8" },
  );
  assert.equal(verify.status, 0, verify.stderr);
});

test("UTF-8 BOM and malformed byte sequences do not change the parser contract", () => {
  assert.throws(() => parseJson(Buffer.from([239, 187, 191, 123, 125])));
  assert.throws(() =>
    parseJson(Buffer.from([123, 34, 120, 34, 58, 34, 192, 175, 34, 125])),
  );
});

test("cases the Python and Node verifiers once answered differently", () => {
  const path = "vectors/task-acceptance/0.1/accepted.json",
    requester = new Identity(Buffer.alloc(32, "r")),
    provider = new Identity(Buffer.alloc(32, "p")),
    at = read(path).bundle.agreement.issued_at;
  const resign = (r, id) =>
    (r.signature = id.sign(canonicalReceipt(r)).toString("base64"));

  // A post-quantum member is refused by presence, whatever its value.
  for (const member of [null, 0, false, "", {}]) {
    const v = read(path),
      d = v.bundle.deliveries[0];
    d.extensions["stellarminds.ai.hybrid_signatures"] = member;
    resign(d, provider);
    assert.equal(
      verifyExchange(v.bundle, ctx(v.context)).reason,
      "unsupported_pq",
    );
  }

  // A dispute stands whether or not anything was delivered.
  const open = read(path);
  open.bundle.deliveries = [];
  open.bundle.decisions = [];
  const pin = { expected_agreement: open.context.expected_agreement };
  assert.equal(verifyExchange(open.bundle, pin).state, "agreed");
  open.bundle.disputes = [
    issueDispute(provider, open.bundle.agreement, {
      target: chainLink(open.bundle.agreement),
      evidence_digests: [open.context.expected_agreement],
      issued_at: at,
    }),
  ];
  const disputed = verifyExchange(open.bundle, pin);
  assert.deepEqual(
    [disputed.ok, disputed.accepted, disputed.state, disputed.reason],
    [true, false, "disputed", "no_delivery"],
  );

  // A carried grant nothing relies on is a well-formed receipt whatever its
  // expiry says; the same text on a grant an action relies on authorizes nothing.
  const spare = read(path);
  spare.bundle.grants.push(
    issueReceipt(provider, {
      principal_did: provider.did,
      issued_at: at,
      action: {
        category: "authority_granted",
        human_summary: "A grant no record names.",
        outcome: "completed",
        machine_payload: {
          granted_to_did: requester.did,
          granted_scope: ["message_sent"],
          grant_expires_at: "2027-02-29T00:00:00Z",
        },
      },
    }),
  );
  assert.equal(verifyExchange(spare.bundle, ctx(spare.context)).accepted, true);
  const relied = read(path),
    grant = relied.bundle.grants[0];
  grant.action.machine_payload.grant_expires_at = "2027-02-29T00:00:00Z";
  resign(grant, requester);
  assert.equal(
    verifyExchange(relied.bundle, ctx(relied.context)).reason,
    "receipt_authority_chain",
  );

  // A revocation whose time is past year 9999 in UTC cannot be read, so it
  // counts as earlier than the action.
  const revoked = read(path),
    revocation = issueReceipt(requester, {
      principal_did: requester.did,
      issued_at: at,
      action: {
        category: "authority_revoked",
        human_summary: "Withdraw task authority.",
        outcome: "completed",
        machine_payload: {
          revokes_receipt_id: revoked.bundle.grants[0].receipt_id,
        },
      },
    });
  revocation.issued_at = "9999-12-31T23:59:59-01:00";
  resign(revocation, requester);
  assert.equal(
    verifyExchange(revoked.bundle, {
      ...ctx(revoked.context),
      revocations: [revocation],
    }).reason,
    "receipt_authority_chain",
  );
});

test("status and evaluator edges answer as the Python SDK does", () => {
  const options = {
    trusted_log_did: statusVectors.log_id,
    monitor: new Identity(Buffer.alloc(32, "l")),
  };
  assert.equal(options.monitor.did, statusVectors.log_id);
  // The log's key cannot sign a replay of its own checkpoint.
  assert.throws(
    () =>
      auditAndWitnessStatus(
        statusVectors.historical_events,
        statusVectors.historical_checkpoint,
        options,
      ),
    { message: "monitor_is_log" },
  );

  // A path one sibling longer than the tree is deep fails, for every leaf.
  for (const item of statusVectors.merkle_cases) {
    const value = Buffer.from(item.value, "base64");
    assert.equal(
      verifyStatusInclusion(value, item.index, item.size, item.path, item.root),
      true,
    );
    assert.equal(
      verifyStatusInclusion(
        value,
        item.index,
        item.size,
        [...item.path, "sha256:" + "ab".repeat(32)],
        item.root,
      ),
      false,
    );
  }
  // The pivot is found in integers, so a tree size is never rounded.
  for (const size of [2, 3, 4, 5, 8, 9, 31, 32, 33]) {
    const values = Array.from({ length: size }, (_, i) =>
      Buffer.from(`status event ${i}`),
    );
    assert.equal(statusMerkleRoot(values).length, 32);
  }

  // A malformed DID in an evaluator policy has the same code in both SDKs.
  const policy = structuredClone(evaluatorVectors.policy);
  policy.rules["check-1"].evaluators = ["did:key:zNOT-A-KEY"];
  const refused = verifyEvaluations(statusBundle, [], policy, {
    ...ctx(evaluatorVectors.context),
    trusted_policy_digest: evaluatorVectors.trusted_policy_digest,
  });
  assert.deepEqual([refused.ok, refused.reason], [false, "invalid_did"]);

  // Freshness is compared in microseconds: half a millisecond past the
  // allowance is past it.
  const accepted = read("vectors/task-acceptance/0.1/accepted.json");
  const issued = Date.parse(accepted.bundle.decisions[0].issued_at);
  const at = (ms) =>
    verifyExchange(accepted.bundle, {
      ...ctx(accepted.context),
      now: new Date(issued + ms),
    }).reason;
  assert.equal(at(300000), "verified");
  assert.equal(at(300001), "receipt_freshness");
  assert.equal(at(-300000), "verified");
  assert.equal(at(-300001), "receipt_freshness");
});
