import { canonical, need, snapshot, parseJson, Invalid } from "./json.js";
import { Signer, chainLink, digest } from "./crypto.js";
import {
  Receipt,
  IssueOptions,
  issueReceipt,
  checkReceipt,
  checkAuthority,
  corroborated,
} from "./receipt.js";
import { profileSchema, arpTime, dateMicros, micros } from "./schema.js";
import {
  ForeignReference,
  GrantResolver,
  foreignReference,
  verifyExternal,
} from "./foreign.js";
export const PROFILE = "task-acceptance/0.1";
export const EXTENSION = "agencyreceipts.ai.task_acceptance";
export const BUNDLE = "arp.task-exchange/0.1";
export const POLICY = "artifact-and-criteria/0.1";
const CATEGORIES: Record<string, string> = {
  agreement: "commitment_entered",
  delivery: "commitment_fulfilled",
  decision: "attestation_issued",
  dispute: "attestation_issued",
};
export interface Criterion {
  id: string;
  description_digest: string;
  verifier: string;
  verifier_version: string;
  required: boolean;
}
export interface Artifact {
  id: string;
  digest: string;
  size: number;
  media_type: string;
  ref?: string;
}
export interface CriterionResult {
  criterion_id: string;
  status: "pass" | "fail" | "not_checked";
  evidence_digests: string[];
}
export interface IssueContext {
  grant_id?: string;
  previous_receipt_hash?: string;
  issued_at?: string;
  receipt_id?: string;
}
export type Decision = "accepted" | "partially_accepted" | "rejected";
export interface Bundle {
  format: string;
  agreement: Receipt;
  deliveries: Receipt[];
  decisions: Receipt[];
  disputes: Receipt[];
  grants: Receipt[];
  foreign_receipts?: unknown[];
}
export interface ExchangeOptions {
  expected_agreement?: string;
  expected_delivery?: string;
  artifacts?: ReadonlyMap<string, Uint8Array>;
  grants?: ReadonlyMap<string, Receipt>;
  revocations?: Receipt[];
  now?: Date;
  foreign_keys?: ReadonlyMap<string, Uint8Array>;
  foreign_grant_resolver?: GrantResolver;
  require_foreign_authority?: boolean;
}
export interface ExchangeResult {
  ok: boolean;
  accepted: boolean;
  state: string;
  reason: string;
  checks: Record<string, string>;
  agreement: string | null;
  delivery: string | null;
}
export function payload(receipt: Receipt): any {
  const r = snapshot(receipt),
    p = r.extensions?.[EXTENSION];
  need(profileSchema(p), "invalid_profile");
  need(r.action?.category === CATEGORIES[p.kind], "category_mismatch");
  need(
    (p.kind === "delivery" ? ["completed", "partial"] : ["completed"]).includes(
      r.action.outcome,
    ),
    "outcome_mismatch",
  );
  return p;
}
export function artifact(
  id: string,
  data: Uint8Array,
  media_type: string,
): Artifact {
  return { id, digest: digest(data), size: data.byteLength, media_type };
}
export function criteriaDigest(criteria: Criterion[]): string {
  return digest(canonical(criteria));
}
function issue(
  signer: Signer,
  principal: string,
  other: string,
  value: any,
  context: IssueContext,
): Receipt {
  need(profileSchema(value), "invalid_profile");
  need(
    signer.did === principal || context.grant_id,
    "delegated_signer_requires_grant",
  );
  const { grant_id, ...rest } = context;
  const action: IssueOptions["action"] = {
    category: CATEGORIES[value.kind],
    human_summary: `Recorded task ${value.kind}.`,
    outcome: "completed",
    counterparty_did: other,
  };
  if (grant_id !== undefined) action.granted_by_receipt_id = grant_id;
  return issueReceipt(signer, {
    ...rest,
    principal_did: principal,
    action,
    extensions: { [EXTENSION]: value },
  });
}
export function createAgreement(
  signer: Signer,
  options: IssueContext & {
    principal_did: string;
    provider_did: string;
    provider_principal_did: string;
    task_id: string;
    task_digest: string;
    criteria: Criterion[];
    grant_id: string;
    decision_did?: string;
    deadline?: string;
  },
): Receipt {
  const {
    principal_did,
    provider_did,
    provider_principal_did,
    task_id,
    task_digest,
    criteria,
    decision_did,
    deadline,
    ...context
  } = options;
  need(provider_did !== signer.did, "parties_must_differ");
  need(
    new Set(criteria.map((c) => c.id)).size === criteria.length,
    "duplicate_criterion",
  );
  const p: any = {
    profile: PROFILE,
    kind: "agreement",
    task_id,
    task_digest,
    requester_did: signer.did,
    requester_principal_did: principal_did,
    provider_did,
    provider_principal_did,
    decision_did: decision_did ?? signer.did,
    criteria,
    criteria_digest: criteriaDigest(criteria),
    policy: POLICY,
  };
  if (deadline !== undefined) p.deadline = deadline;
  return issue(signer, principal_did, provider_did, p, context);
}
export function recordDelivery(
  signer: Signer,
  agreement: Receipt,
  options: IssueContext & {
    artifacts: Artifact[];
    revision?: number;
    previous_delivery?: string;
    external_receipts?: ForeignReference[];
  },
): Receipt {
  const a = payload(agreement);
  need(
    a.kind === "agreement" && signer.did === a.provider_did,
    "wrong_provider",
  );
  const {
    artifacts,
    revision = 1,
    previous_delivery,
    external_receipts,
    ...context
  } = options;
  const p: any = {
    profile: PROFILE,
    kind: "delivery",
    task_id: a.task_id,
    agreement: chainLink(agreement),
    criteria_digest: a.criteria_digest,
    revision,
    artifacts,
  };
  if (previous_delivery !== undefined) p.previous_delivery = previous_delivery;
  if (external_receipts?.length) p.external_receipts = external_receipts;
  return issue(signer, a.provider_principal_did, a.requester_did, p, context);
}
export function issueDecision(
  signer: Signer,
  agreement: Receipt,
  delivery: Receipt,
  options: IssueContext & {
    decision: Decision;
    results: CriterionResult[];
    accepted_artifacts: string[];
  },
): Receipt {
  const a = payload(agreement),
    d = payload(delivery);
  need(
    a.kind === "agreement" && signer.did === a.decision_did,
    "wrong_decision_signer",
  );
  need(
    d.kind === "delivery" && d.agreement === chainLink(agreement),
    "wrong_agreement",
  );
  const { decision, results, accepted_artifacts, ...context } = options;
  return issue(
    signer,
    a.requester_principal_did,
    a.provider_did,
    {
      profile: PROFILE,
      kind: "decision",
      task_id: a.task_id,
      agreement: chainLink(agreement),
      delivery: chainLink(delivery),
      decision,
      results,
      accepted_artifacts,
    },
    context,
  );
}
export function issueDispute(
  signer: Signer,
  agreement: Receipt,
  options: IssueContext & { target: string; evidence_digests: string[] },
): Receipt {
  const a = payload(agreement);
  need(a.kind === "agreement", "wrong_agreement_kind");
  const requester = signer.did === a.requester_did;
  need(requester || signer.did === a.provider_did, "not_a_party");
  const { target, evidence_digests, ...context } = options;
  return issue(
    signer,
    requester ? a.requester_principal_did : a.provider_principal_did,
    requester ? a.provider_did : a.requester_did,
    {
      profile: PROFILE,
      kind: "dispute",
      task_id: a.task_id,
      agreement: chainLink(agreement),
      target,
      evidence_digests,
    },
    context,
  );
}
export function exportBundle(
  agreement: Receipt,
  options: Partial<Omit<Bundle, "format" | "agreement">> = {},
): Bundle {
  return snapshot(
    {
      format: BUNDLE,
      agreement,
      deliveries: [],
      decisions: [],
      disputes: [],
      grants: [],
      ...options,
    },
    true,
  );
}
const unique = (a: any[]) => new Set(a).size === a.length;
const sameSet = (a: Set<any>, b: Set<any>) =>
  a.size === b.size && [...a].every((x) => b.has(x));
export function verifyExchange(
  input: unknown,
  options: ExchangeOptions = {},
): ExchangeResult {
  const checks: Record<string, string> = {
    signatures: "not_checked",
    authority: "not_checked",
    artifacts: "not_checked",
    criteria: "not_checked",
    policy: "not_checked",
    revocations: "held_only",
    time: options.now ? "live_window" : "issuer_asserted",
  };
  const result = (
    ok: boolean,
    accepted: boolean,
    state: string,
    reason: string,
    agreement: string | null = null,
    delivery: string | null = null,
  ): ExchangeResult => ({
    ok,
    accepted,
    state,
    reason,
    checks,
    agreement,
    delivery,
  });
  try {
    const allowed = new Set([
      "expected_agreement",
      "expected_delivery",
      "artifacts",
      "grants",
      "revocations",
      "now",
      "foreign_keys",
      "foreign_grant_resolver",
      "require_foreign_authority",
    ]);
    need(
      Object.keys(options).every((k) => allowed.has(k)),
      "unsupported_verification_option",
    );
    need(
      typeof (options.require_foreign_authority === undefined
        ? false
        : options.require_foreign_authority) === "boolean",
      "invalid_foreign_policy",
    );
    need(
      options.now === undefined ||
        (options.now instanceof Date && Number.isFinite(options.now.getTime())),
      "invalid_time",
    );
    const b: Bundle =
      typeof input === "string" || input instanceof Uint8Array
        ? parseJson(input, true)
        : snapshot(input, true);
    need(
      b &&
        typeof b === "object" &&
        sameSet(
          new Set(Object.keys(b).filter((x) => x !== "foreign_receipts")),
          new Set([
            "format",
            "agreement",
            "deliveries",
            "decisions",
            "disputes",
            "grants",
          ]),
        ),
      "invalid_bundle",
    );
    need(b.format === BUNDLE, "unsupported_bundle");
    for (const arr of [
      b.deliveries,
      b.decisions,
      b.disputes,
      b.grants,
      b.foreign_receipts ?? [],
    ])
      need(Array.isArray(arr) && arr.length <= 64, "bundle_limit");
    const held = new Map(options.grants ?? []),
      seen = new Set();
    for (const g of b.grants) {
      need(g && typeof g.receipt_id === "string", "invalid_grant");
      need(!seen.has(g.receipt_id), "duplicate_grant");
      seen.add(g.receipt_id);
      if (!held.has(g.receipt_id)) held.set(g.receipt_id, g);
      const selected = held.get(g.receipt_id)!;
      try {
        checkReceipt(selected);
        need(
          selected.action.category === "authority_granted" &&
            selected.action.outcome === "completed" &&
            selected.issuer_did === selected.principal_did,
          "invalid_grant",
        );
      } catch {
        throw new Invalid("invalid_grant");
      }
    }
    const ids = new Map();
    for (const r of [
      b.agreement,
      ...b.deliveries,
      ...b.decisions,
      ...b.disputes,
    ]) {
      payload(r);
      checkReceipt(r);
      checkAuthority(r, held, options.revocations);
      const gid = r.action.granted_by_receipt_id;
      if (gid)
        need(
          arpTime(held.get(gid)!.issued_at) <= arpTime(r.issued_at),
          "grant_time_order",
        );
      const key = JSON.stringify([r.issuer_did, r.receipt_id]),
        h = chainLink(r);
      need(!ids.has(key) || ids.get(key) === h, "receipt_conflict");
      ids.set(key, h);
    }
    checks.signatures = "verified";
    checks.authority = "valid_at_claimed_time";
    const a = payload(b.agreement),
      ah = chainLink(b.agreement);
    need(a.kind === "agreement", "wrong_agreement_kind");
    need(
      a.requester_did === b.agreement.issuer_did &&
        a.requester_principal_did === b.agreement.principal_did &&
        a.provider_did === b.agreement.action.counterparty_did &&
        a.provider_did !== a.requester_did,
      "agreement_parties",
    );
    need(a.policy === POLICY, "unsupported_policy");
    const criteria = new Map<string, any>(
      a.criteria.map((c: any) => [c.id, c]),
    );
    need(criteria.size === a.criteria.length, "duplicate_criterion");
    need(criteriaDigest(a.criteria) === a.criteria_digest, "criteria_mismatch");
    need(corroborated(b.agreement), "agreement_unconfirmed");
    const deadline = a.deadline === undefined ? null : micros(a.deadline);
    const foreign = new Map<string, unknown>(),
      used = new Set<string>(),
      foreignAuthority: string[] = [];
    for (const f of b.foreign_receipts ?? []) {
      const ref = foreignReference(f);
      need(!foreign.has(ref.digest), "duplicate_foreign_receipt");
      foreign.set(ref.digest, f);
    }
    const revisions = new Map<number, [Receipt, any]>(),
      hashes = new Map<string, [Receipt, any]>();
    for (const r of b.deliveries) {
      const d = payload(r);
      need(
        d.kind === "delivery" &&
          d.agreement === ah &&
          d.task_id === a.task_id &&
          d.criteria_digest === a.criteria_digest,
        "delivery_binding",
      );
      need(
        r.issuer_did === a.provider_did &&
          r.principal_did === a.provider_principal_did &&
          r.action.counterparty_did === a.requester_did,
        "delivery_parties",
      );
      need(
        arpTime(r.issued_at) >= arpTime(b.agreement.issued_at),
        "delivery_time_order",
      );
      need(
        deadline === null || micros(r.issued_at) <= deadline,
        "delivery_deadline",
      );
      need(
        unique(d.artifacts.map((f: Artifact) => f.id)),
        "duplicate_artifact",
      );
      const h = chainLink(r);
      need(
        !revisions.has(d.revision) ||
          chainLink(revisions.get(d.revision)![0]) === h,
        "delivery_conflict",
      );
      revisions.set(d.revision, [r, d]);
      hashes.set(h, [r, d]);
      for (const ref of d.external_receipts ?? []) {
        need(foreign.has(ref.digest), "foreign_evidence_missing");
        const v = verifyExternal(foreign.get(ref.digest), {
          keys: options.foreign_keys ?? new Map(),
          expected: ref,
          grant_resolver: options.foreign_grant_resolver,
          require_authority: options.require_foreign_authority,
        });
        need(v.ok, "foreign_" + v.reason);
        used.add(ref.digest);
        foreignAuthority.push(v.authority);
      }
    }
    need(
      sameSet(used, new Set(foreign.keys())),
      "unreferenced_foreign_receipt",
    );
    need(
      !options.require_foreign_authority || used.size,
      "foreign_evidence_required",
    );
    if (used.size) {
      checks.foreign = "schema_and_signatures_verified";
      checks.foreign_authority = foreignAuthority.every(
        (x) => x === "valid_at_claimed_time",
      )
        ? "valid_at_claimed_time"
        : "not_fully_checked";
    }
    let previous: string | undefined,
      index = 0;
    for (const [rev, [r, d]] of [...revisions].sort(([x], [y]) => x - y)) {
      need(rev === ++index, "revision_gap");
      need(d.previous_delivery === previous, "revision_link");
      previous = chainLink(r);
    }
    const decisions = new Map<string, [Receipt, any]>();
    for (const r of b.decisions) {
      const d = payload(r);
      need(
        d.kind === "decision" &&
          d.agreement === ah &&
          d.task_id === a.task_id &&
          hashes.has(d.delivery),
        "decision_binding",
      );
      need(
        r.issuer_did === a.decision_did &&
          r.principal_did === a.requester_principal_did &&
          r.action.counterparty_did === a.provider_did,
        "decision_parties",
      );
      need(
        arpTime(r.issued_at) >= arpTime(hashes.get(d.delivery)![0].issued_at),
        "decision_time_order",
      );
      const linked = hashes.get(d.delivery)![1],
        artIds = new Set(linked.artifacts.map((f: Artifact) => f.id)),
        artHashes = new Set(linked.artifacts.map((f: Artifact) => f.digest)),
        accepted = new Set(d.accepted_artifacts);
      need(
        accepted.size === d.accepted_artifacts.length &&
          [...accepted].every((x) => artIds.has(x)),
        "invalid_accepted_artifacts",
      );
      const results = new Map<string, CriterionResult>(
        d.results.map((v: CriterionResult) => [v.criterion_id, v]),
      );
      need(
        results.size === d.results.length &&
          sameSet(new Set(results.keys()), new Set(criteria.keys())),
        "criterion_results_mismatch",
      );
      for (const v of results.values()) {
        need(
          v.evidence_digests.every((x) => artHashes.has(x)),
          "unknown_result_evidence",
        );
        need(
          v.status !== "pass" || v.evidence_digests.length,
          "missing_result_evidence",
        );
      }
      if (d.decision === "accepted")
        need(
          sameSet(accepted, artIds) &&
            [...criteria].every(
              ([k, c]) => !c.required || results.get(k)!.status === "pass",
            ),
          "acceptance_contradiction",
        );
      else if (d.decision === "partially_accepted")
        need(accepted.size, "empty_partial_acceptance");
      else need(!accepted.size, "rejection_contradiction");
      need(
        !decisions.has(d.delivery) ||
          chainLink(decisions.get(d.delivery)![0]) === chainLink(r),
        "decision_conflict",
      );
      decisions.set(d.delivery, [r, d]);
    }
    const targets = new Set([
      ah,
      ...hashes.keys(),
      ...[...decisions.values()].map(([r]) => chainLink(r)),
    ]);
    const targetTimes = new Map(
      [b.agreement, ...b.deliveries, ...b.decisions].map((r) => [
        chainLink(r),
        arpTime(r.issued_at),
      ]),
    );
    for (const r of b.disputes) {
      const d = payload(r);
      need(
        d.kind === "dispute" &&
          d.agreement === ah &&
          d.task_id === a.task_id &&
          targets.has(d.target),
        "dispute_binding",
      );
      need(
        arpTime(r.issued_at) >= targetTimes.get(d.target)!,
        "dispute_time_order",
      );
      need(
        r.issuer_did === a.requester_did
          ? r.principal_did === a.requester_principal_did &&
              r.action.counterparty_did === a.provider_did
          : r.issuer_did === a.provider_did &&
              r.principal_did === a.provider_principal_did &&
              r.action.counterparty_did === a.requester_did,
        "dispute_parties",
      );
    }
    if (options.expected_agreement !== ah) {
      checks.policy = "unresolved";
      return result(true, false, "untrusted", "agreement_not_pinned", ah);
    }
    const fresh = (r: Receipt) =>
      need(
        !options.now ||
          ((gap: bigint) => (gap < 0n ? -gap : gap) <= 300000000n)(
            micros(r.issued_at) - dateMicros(options.now),
          ),
        "receipt_freshness",
      );
    if (!hashes.size) {
      fresh(b.agreement);
      // Rule 8: a supplied dispute makes the exchange disputed, delivered or not.
      return result(
        true,
        false,
        b.disputes.length ? "disputed" : "agreed",
        "no_delivery",
        ah,
      );
    }
    const dh = options.expected_delivery;
    if (!dh || !hashes.has(dh)) {
      checks.policy = "unresolved";
      return result(true, false, "untrusted", "delivery_not_pinned", ah);
    }
    const [delivery, selected] = hashes.get(dh)!;
    checks.artifacts = "verified";
    for (const f of selected.artifacts) {
      const data = options.artifacts?.get(f.digest);
      if (data === undefined) {
        checks.artifacts = "missing";
        break;
      }
      if (
        !(data instanceof Uint8Array) ||
        data.byteLength !== f.size ||
        digest(data) !== f.digest
      ) {
        checks.artifacts = "mismatch";
        break;
      }
    }
    const chosen = decisions.get(dh);
    fresh(chosen ? chosen[0] : delivery);
    if (options.now)
      checks.time = chosen ? "live_decision_window" : "live_delivery_window";
    let state = chosen ? chosen[1].decision : "delivered";
    checks.criteria = chosen ? "attested" : "not_checked";
    if (b.disputes.length) state = "disputed";
    const accepted = state === "accepted" && checks.artifacts === "verified";
    checks.policy = accepted ? "satisfied" : "unsatisfied";
    return result(true, accepted, state, "verified", ah, dh);
  } catch (e) {
    return result(
      false,
      false,
      "invalid",
      e instanceof Invalid ? e.message : "malformed_exchange",
    );
  }
}
