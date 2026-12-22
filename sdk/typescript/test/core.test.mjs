import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync, readdirSync } from "node:fs";
import * as core from "../dist/index.js";
import {
  Identity,
  canonical,
  canonicalReceipt,
  chainLink,
  issueReceipt,
  keyFromDid,
  parseJson,
  publicKey,
  verifySignature,
  witnessReceipt,
  corroborated,
  checkReceipt,
} from "../dist/index.js";
const root = new URL("../../../", import.meta.url);
const read = (path) => JSON.parse(readFileSync(new URL(path, root)));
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
test("UTF-8 BOM and malformed byte sequences do not change the parser contract", () => {
  assert.throws(() => parseJson(Buffer.from([239, 187, 191, 123, 125])));
  assert.throws(() =>
    parseJson(Buffer.from([123, 34, 120, 34, 58, 34, 192, 175, 34, 125])),
  );
});

test("a receipt issued here verifies, chains and takes a witness", () => {
  const principal = new Identity(Buffer.alloc(32, "a")),
    witness = new Identity(Buffer.alloc(32, "w"));
  const r = issueReceipt(principal, {
    principal_did: principal.did,
    issued_at: "2026-12-11T00:00:00Z",
    action: {
      category: "message_sent",
      human_summary: "Sent the weekly report",
      outcome: "completed",
      counterparty_did: witness.did,
    },
  });
  checkReceipt(r);
  assert.equal(verifySignature(r), true);
  assert.equal(
    principal.sign(canonicalReceipt(r)).toString("base64"),
    r.signature,
  );
  assert.match(chainLink(r), /^sha256:[0-9a-f]{64}$/);
  assert.equal(corroborated(r), false);
  const witnessed = witnessReceipt(witness, r);
  assert.equal(corroborated(witnessed), true);
  const tampered = { ...r, action: { ...r.action, human_summary: "x" } };
  assert.equal(verifySignature(tampered), false);
});
test("jurisdiction and accessibility are signed and schema-checked", () => {
  const principal = new Identity(Buffer.alloc(32, "j"));
  const base = {
    principal_did: principal.did,
    issued_at: "2026-12-11T00:00:00Z",
    action: {
      category: "appointment_booked",
      human_summary: "Booked a visit",
      outcome: "completed",
    },
  };
  const r = issueReceipt(principal, {
    ...base,
    jurisdiction: { principal_residence: "US-CA", action_locus: "DE-BY" },
    accessibility: { summary_language: "en", requires_review: false },
  });
  checkReceipt(r);
  assert.deepEqual(r.jurisdiction, {
    principal_residence: "US-CA",
    action_locus: "DE-BY",
  });
  assert.equal(r.accessibility.summary_language, "en");
  const moved = {
    ...r,
    jurisdiction: { ...r.jurisdiction, action_locus: "FR" },
  };
  assert.equal(verifySignature(moved), false);
  assert.throws(() =>
    issueReceipt(principal, {
      ...base,
      jurisdiction: { action_locus: "Bavaria" },
    }),
  );
  assert.throws(() =>
    issueReceipt(principal, {
      ...base,
      accessibility: { complexity_level: "hard" },
    }),
  );
});
test("Python-signed receipts keep their signatures and chain links", () => {
  const r = read("vectors/task-acceptance/0.1/accepted.json").bundle.agreement;
  const signer = new Identity(Buffer.alloc(32, "r"));
  assert.equal(signer.did, r.issuer_did);
  assert.equal(
    signer.sign(canonicalReceipt(r)).toString("base64"),
    r.signature,
  );
  assert.equal(verifySignature(r), true);
  const h = chainLink(r);
  delete r.evidence;
  assert.equal(chainLink(r), h);
});
test("the core package carries no task profile code or schemas", () => {
  for (const name of [
    "verifyExchange",
    "createAgreement",
    "verifyExternal",
    "verifyTaskStatus",
    "verifyEvaluations",
  ])
    assert.equal(Object.hasOwn(core, name), false, name);
  const schemas = new URL("../schemas/", import.meta.url);
  assert.deepEqual(readdirSync(schemas), ["arp"]);
  for (const file of readdirSync(new URL("../dist/", import.meta.url)))
    assert.doesNotMatch(
      file,
      /^(task|status|evaluator|foreign)\./,
      `dist/${file}`,
    );
  const pkg = JSON.parse(
    readFileSync(new URL("../package.json", import.meta.url)),
  );
  assert.deepEqual(Object.keys(pkg.dependencies), ["ajv"]);
});
