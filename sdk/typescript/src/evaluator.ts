/** Experimental criterion evaluator attestation, separate from recipient acceptance. */

import { canonical, Invalid, need, parseJson, snapshot } from "./json.js";
import {
  Signer,
  chainLink,
  digest,
  keyFromDid,
  verifyBytes,
} from "./crypto.js";
import { Receipt } from "./receipt.js";
import {
  Bundle,
  ExchangeOptions,
  ExchangeResult,
  payload,
  verifyExchange,
} from "./task.js";
import { arpTime, dateMicros } from "./schema.js";

export const EVALUATOR_POLICY_FORMAT = "arp.task-evaluator-policy/0.1";
export const EVALUATION_FORMAT = "arp.task-evaluation/0.1";
const DOMAIN = Buffer.from("ARP task evaluation 0.1\0");
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const RESULTS = new Set(["pass", "fail", "not_checked"]);
const STATEMENT_KEYS = [
  "format",
  "policy_digest",
  "agreement",
  "delivery",
  "task_id",
  "criterion_id",
  "description_digest",
  "artifact_digests",
  "evaluator_did",
  "verifier",
  "verifier_version",
  "implementation_digest",
  "input_digest",
  "environment_digest",
  "result",
  "evidence_digests",
  "observed_at",
  "signature",
];

export interface EvaluatorRule {
  evaluators: string[];
  implementation_digest: string;
  input_digest: string;
  environment_digest: string;
}
export interface EvaluatorPolicy {
  format: string;
  rules: Record<string, EvaluatorRule>;
}
export type EvaluationResult = "pass" | "fail" | "not_checked";
export interface EvaluationStatement {
  format: string;
  policy_digest: string;
  agreement: string;
  delivery: string;
  task_id: string;
  criterion_id: string;
  description_digest: string;
  artifact_digests: string[];
  evaluator_did: string;
  verifier: string;
  verifier_version: string;
  implementation_digest: string;
  input_digest: string;
  environment_digest: string;
  result: EvaluationResult;
  evidence_digests: string[];
  observed_at: string;
  signature: string;
}
export interface EvaluatorOptions extends Omit<
  ExchangeOptions,
  "now" | "require_foreign_authority"
> {
  trusted_policy_digest: string;
  expected_agreement: string;
  expected_delivery: string;
  artifacts: ReadonlyMap<string, Uint8Array>;
  evidence?: ReadonlyMap<string, Uint8Array>;
  checked_at?: Date;
  max_age_seconds?: number;
}
export interface EvaluatorAssurance {
  ok: boolean;
  assurance: "attested_pass" | "attested_fail" | "unknown" | "invalid";
  reason: string;
  criteria: Record<string, string>;
  policy_digest: string | null;
  exchange: ExchangeResult;
}

function parsed(value: unknown): any {
  return typeof value === "string" || value instanceof Uint8Array
    ? parseJson(value, true)
    : snapshot(value, true);
}
function sameKeys(
  value: unknown,
  keys: string[],
): value is Record<string, any> {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.keys(value).length === keys.length &&
    keys.every((key) => Object.hasOwn(value, key))
  );
}
function isDigest(value: unknown): value is string {
  return typeof value === "string" && DIGEST.test(value);
}
function digestArray(value: unknown, require = false): value is string[] {
  return (
    Array.isArray(value) &&
    (!require || value.length > 0) &&
    value.every(isDigest) &&
    value.join("\0") === [...new Set(value)].sort().join("\0")
  );
}
const checkedTime = arpTime;
function checkedPolicy(
  value: unknown,
  criterionIds: Set<string>,
): EvaluatorPolicy {
  const policy = parsed(value);
  need(
    sameKeys(policy, ["format", "rules"]) &&
      policy.format === EVALUATOR_POLICY_FORMAT &&
      policy.rules &&
      typeof policy.rules === "object" &&
      !Array.isArray(policy.rules) &&
      Object.keys(policy.rules).length === criterionIds.size &&
      Object.keys(policy.rules).every((id) => criterionIds.has(id)) &&
      Object.keys(policy.rules).length <= 64,
    "invalid_evaluator_policy",
  );
  for (const rule of Object.values(policy.rules)) {
    need(
      sameKeys(rule, [
        "evaluators",
        "implementation_digest",
        "input_digest",
        "environment_digest",
      ]) &&
        Array.isArray(rule.evaluators) &&
        rule.evaluators.length >= 1 &&
        rule.evaluators.length <= 16 &&
        rule.evaluators.every((did: unknown) => typeof did === "string") &&
        rule.evaluators.join("\0") ===
          [...new Set(rule.evaluators)].sort().join("\0") &&
        isDigest(rule.implementation_digest) &&
        isDigest(rule.input_digest) &&
        isDigest(rule.environment_digest),
      "invalid_evaluator_policy",
    );
    for (const did of rule.evaluators) keyFromDid(did);
  }
  return policy as EvaluatorPolicy;
}
export function evaluatorPolicyDigest(
  policy: unknown,
  agreement: Receipt,
): string {
  const a = payload(agreement);
  need(a.kind === "agreement", "wrong_agreement_kind");
  return digest(
    canonical(
      checkedPolicy(policy, new Set(a.criteria.map((c: any) => c.id))),
      true,
    ),
  );
}
export function issueEvaluation(
  signer: Signer,
  agreement: Receipt,
  delivery: Receipt,
  policy: unknown,
  options: {
    criterion_id: string;
    result: EvaluationResult;
    evidence_digests?: string[];
    observed_at?: string;
  },
): EvaluationStatement {
  const a = payload(agreement),
    d = payload(delivery);
  need(a.kind === "agreement" && d.kind === "delivery", "wrong_record_kind");
  const ah = chainLink(agreement),
    dh = chainLink(delivery);
  need(d.agreement === ah && d.task_id === a.task_id, "delivery_binding");
  const criteria = new Map<string, any>(a.criteria.map((c: any) => [c.id, c]));
  const held = checkedPolicy(policy, new Set(criteria.keys()));
  const criterion = criteria.get(options.criterion_id);
  need(criterion, "unknown_criterion");
  const rule = held.rules[options.criterion_id];
  need(rule.evaluators.includes(signer.did), "untrusted_evaluator");
  need(RESULTS.has(options.result), "invalid_result");
  const evidence = [...(options.evidence_digests ?? [])].sort();
  need(
    digestArray(evidence, options.result === "pass") &&
      (options.result !== "not_checked" || !evidence.length),
    "invalid_evidence_digests",
  );
  const observed =
    options.observed_at ?? new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  need(
    checkedTime(observed) >= checkedTime(delivery.issued_at),
    "evaluation_before_delivery",
  );
  const body = {
    format: EVALUATION_FORMAT,
    policy_digest: digest(canonical(held, true)),
    agreement: ah,
    delivery: dh,
    task_id: a.task_id,
    criterion_id: options.criterion_id,
    description_digest: criterion.description_digest,
    artifact_digests: [
      ...new Set(d.artifacts.map((x: any) => x.digest)),
    ].sort() as string[],
    evaluator_did: signer.did,
    verifier: criterion.verifier,
    verifier_version: criterion.verifier_version,
    implementation_digest: rule.implementation_digest,
    input_digest: rule.input_digest,
    environment_digest: rule.environment_digest,
    result: options.result,
    evidence_digests: evidence,
    observed_at: observed,
  };
  return {
    ...body,
    signature: Buffer.from(
      signer.sign(Buffer.concat([DOMAIN, canonical(body, true)])),
    ).toString("base64"),
  };
}
function signed(statement: Record<string, any>): boolean {
  try {
    const { signature, ...body } = statement;
    return verifyBytes(
      keyFromDid(statement.evaluator_did),
      Buffer.concat([DOMAIN, canonical(body, true)]),
      signature,
    );
  } catch {
    return false;
  }
}
export function verifyEvaluations(
  input: unknown,
  evaluations: unknown,
  policy: unknown,
  options: EvaluatorOptions,
): EvaluatorAssurance {
  let bundle: Bundle;
  try {
    bundle = parsed(input);
  } catch {
    const exchange = verifyExchange(input);
    return {
      ok: false,
      assurance: "invalid",
      reason: exchange.reason,
      criteria: {},
      policy_digest: null,
      exchange,
    };
  }
  const exchange = verifyExchange(bundle, {
    expected_agreement: options.expected_agreement,
    expected_delivery: options.expected_delivery,
    artifacts: options.artifacts,
    grants: options.grants,
    revocations: options.revocations,
    foreign_keys: options.foreign_keys,
    foreign_grant_resolver: options.foreign_grant_resolver,
    require_foreign_authority: Boolean(bundle?.foreign_receipts?.length),
  });
  if (!exchange.ok || exchange.state === "untrusted")
    return {
      ok: false,
      assurance: "unknown",
      reason: exchange.reason,
      criteria: {},
      policy_digest: null,
      exchange,
    };
  try {
    const a = payload(bundle.agreement);
    const delivery = bundle.deliveries.find(
      (x) => chainLink(x) === options.expected_delivery,
    );
    need(delivery, "malformed_evaluation");
    const d = payload(delivery);
    const criteria = new Map<string, any>(
      a.criteria.map((c: any) => [c.id, c]),
    );
    const held = checkedPolicy(policy, new Set(criteria.keys()));
    const policyHash = digest(canonical(held, true));
    need(policyHash === options.trusted_policy_digest, "policy_not_pinned");
    need(
      options.checked_at === undefined ||
        (options.checked_at instanceof Date &&
          Number.isFinite(options.checked_at.getTime())),
      "invalid_check_time",
    );
    need(
      options.max_age_seconds === undefined ||
        (Number.isSafeInteger(options.max_age_seconds) &&
          options.max_age_seconds >= 0 &&
          options.checked_at !== undefined),
      "invalid_age_window",
    );
    const statements = parsed(evaluations);
    need(
      Array.isArray(statements) && statements.length <= 64,
      "invalid_evaluations",
    );
    const states: Record<string, string> = Object.fromEntries(
      [...criteria.keys()].map((k) => [k, "missing"]),
    );
    const seen = new Map<string, Buffer>();
    const available = new Map(options.artifacts);
    for (const [key, bytes] of options.evidence ?? [])
      available.set(key, bytes);
    for (const item of statements) {
      need(sameKeys(item, STATEMENT_KEYS), "invalid_evaluation");
      const criterion = criteria.get(item.criterion_id);
      need(
        typeof item.criterion_id === "string" && criterion,
        "unknown_criterion",
      );
      const rule = held.rules[item.criterion_id];
      const expected: Record<string, unknown> = {
        format: EVALUATION_FORMAT,
        policy_digest: policyHash,
        agreement: options.expected_agreement,
        delivery: options.expected_delivery,
        task_id: a.task_id,
        description_digest: criterion.description_digest,
        artifact_digests: [
          ...new Set(d.artifacts.map((x: any) => x.digest)),
        ].sort(),
        verifier: criterion.verifier,
        verifier_version: criterion.verifier_version,
        implementation_digest: rule.implementation_digest,
        input_digest: rule.input_digest,
        environment_digest: rule.environment_digest,
      };
      need(
        Object.entries(expected).every(
          ([k, v]) => JSON.stringify(item[k]) === JSON.stringify(v),
        ),
        "evaluation_binding",
      );
      need(
        typeof item.evaluator_did === "string" &&
          rule.evaluators.includes(item.evaluator_did),
        "untrusted_evaluator",
      );
      need(
        RESULTS.has(item.result) &&
          digestArray(item.evidence_digests, item.result === "pass") &&
          (item.result !== "not_checked" || item.evidence_digests.length === 0),
        "invalid_evaluation_result",
      );
      const observed = checkedTime(item.observed_at);
      need(
        observed >= checkedTime(delivery.issued_at),
        "evaluation_before_delivery",
      );
      need(
        options.checked_at === undefined ||
          observed <= dateMicros(options.checked_at) + 300000000n,
        "future_evaluation",
      );
      need(signed(item), "invalid_evaluation_signature");
      const encoded = canonical(item, true),
        previous = seen.get(item.criterion_id);
      if (previous) {
        need(previous.equals(encoded), "conflicting_evaluations");
        continue;
      }
      seen.set(item.criterion_id, encoded);
      if (
        options.max_age_seconds !== undefined &&
        options.checked_at !== undefined &&
        dateMicros(options.checked_at) - observed >
          BigInt(options.max_age_seconds) * 1000000n
      )
        states[item.criterion_id] = "stale";
      else {
        // Supplied bytes that do not match their digest refuse the statement,
        // whether or not other evidence is missing.
        for (const key of item.evidence_digests) {
          if (!available.has(key)) continue;
          const bytes = available.get(key);
          need(
            bytes instanceof Uint8Array && digest(bytes) === key,
            "evidence_digest_mismatch",
          );
        }
        // Only a pass depends on its evidence. A signed fail stands without it.
        states[item.criterion_id] =
          item.result === "pass" &&
          item.evidence_digests.some((key: string) => !available.has(key))
            ? "evidence_unavailable"
            : "attested_" + item.result;
      }
    }
    const required = [...criteria]
      .filter(([, c]) => c.required)
      .map(([k]) => states[k]);
    const assurance =
      required.length && required.every((x) => x === "attested_pass")
        ? "attested_pass"
        : required.includes("attested_fail")
          ? "attested_fail"
          : "unknown";
    const reason =
      assurance === "attested_pass"
        ? "verified_evaluator_claims"
        : assurance === "attested_fail"
          ? "evaluator_reported_fail"
          : "evaluator_evidence_incomplete";
    return {
      ok: true,
      assurance,
      reason,
      criteria: states,
      policy_digest: policyHash,
      exchange,
    };
  } catch (e) {
    return {
      ok: false,
      assurance: "invalid",
      reason: e instanceof Invalid ? e.message : "malformed_evaluation",
      criteria: {},
      policy_digest: null,
      exchange,
    };
  }
}
