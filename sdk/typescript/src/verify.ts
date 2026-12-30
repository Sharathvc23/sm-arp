import { chainLink, verifySignature } from "./crypto.js";
import { Invalid, snapshot } from "./json.js";
import {
  HIGH_STAKES_CATEGORIES,
  Receipt,
  checkAuthority,
  checkEnvelope,
  checkOwnAuthority,
  checkStructure,
} from "./receipt.js";
import { arpTime, categories, dateMicros } from "./schema.js";

/**
 * `unsupported` is a refusal: the receipt, or its grant or predecessor, uses
 * something this SDK does not implement (`arp/0.1`, a reversal, a post-quantum
 * signature, a DAT), so it cannot say the receipt is valid. The other stages are
 * those of the Python SDK.
 */
export type VerifyStage =
  | "accepted"
  | "unsupported"
  | "structure"
  | "signature"
  | "freshness"
  | "authority_chain"
  | "policy"
  | "hash_chain";
export interface VerifyResult {
  ok: boolean;
  stage: VerifyStage;
  /** A stable code. At stage `policy` it is one of `POLICY_REASONS`. */
  reason: string;
}
export const POLICY_REASONS = Object.freeze([
  "missing_context",
  "unexpected_category",
  "grant_after_action",
  "revocation_evidence_missing",
  "revocation_evidence_stale",
  "revocation_evidence_future",
]);
export interface VerifyOptions {
  /** Your current time: refuse an `issued_at` outside the window around it. */
  now?: Date;
  /** Default 300. */
  max_skew_seconds?: number;
  /** The `authority_granted` receipts you hold, by `receipt_id`. */
  grants?: Map<string, Receipt>;
  /** The `authority_revoked` receipts you hold. */
  revocations?: Receipt[];
  /** Compare `previous_receipt_hash` with `prior` (absent or null: a genesis). */
  check_chain?: boolean;
  prior?: Receipt | null;
  /** Local policy, off by default (spec/arp/0.2/policy.md). */
  expected_categories?: readonly string[] | ReadonlySet<string>;
  require_grant_precedes_action?: boolean;
  require_revocation_evidence?: boolean;
  /**
   * Your own statement that `revocations` holds every revocation the grant's
   * principal had issued with an `issued_at` earlier than this instant.
   */
  revocations_complete_as_of?: Date;
  /** Default 0. */
  max_revocation_age_seconds?: number;
}
export interface RelyingPartyOptions {
  now?: Date | null;
  expected_categories?: readonly string[] | ReadonlySet<string> | null;
  grants?: Map<string, Receipt> | null;
  revocations?: Receipt[] | null;
  revocations_complete_as_of?: Date | null;
  prior?: Receipt | null;
  /** You know this issuer has no earlier receipt, or keeps no chain. */
  expect_genesis?: boolean;
  max_skew_seconds?: number;
  max_revocation_age_seconds?: number;
  require_grant_precedes_action?: boolean;
}

const OPTIONS = new Set([
  "now",
  "max_skew_seconds",
  "grants",
  "revocations",
  "check_chain",
  "prior",
  "expected_categories",
  "require_grant_precedes_action",
  "require_revocation_evidence",
  "revocations_complete_as_of",
  "max_revocation_age_seconds",
]);
const RELYING_PARTY_OPTIONS = new Set([
  "now",
  "expected_categories",
  "grants",
  "revocations",
  "revocations_complete_as_of",
  "prior",
  "expect_genesis",
  "max_skew_seconds",
  "max_revocation_age_seconds",
  "require_grant_precedes_action",
]);
const SECOND = 1_000_000n;
const ACCEPTED: VerifyResult = Object.freeze({
  ok: true,
  stage: "accepted",
  reason: "accepted",
});
const refuse = (stage: VerifyStage, reason: string): VerifyResult => ({
  ok: false,
  stage,
  reason,
});

/** A mistake in the caller's own arguments. Thrown, never turned into a verdict. */
function argument(condition: unknown, name: string): asserts condition {
  if (!condition) throw new TypeError(`invalid option: ${name}`);
}
function known(options: object, names: Set<string>): void {
  argument(options && typeof options === "object", "options");
  // A misspelled option would silently skip the check it names.
  for (const k of Object.keys(options)) argument(names.has(k), k);
}
function date(v: unknown, name: string): bigint | undefined {
  if (v === undefined) return undefined;
  argument(v instanceof Date && Number.isFinite(v.getTime()), name);
  return dateMicros(v);
}
function seconds(v: unknown, name: string, missing: number): bigint {
  if (v === undefined) return BigInt(missing) * SECOND;
  argument(Number.isSafeInteger(v) && (v as number) >= 0, name);
  return BigInt(v as number) * SECOND;
}
function flag(v: unknown, name: string): boolean {
  argument(v === undefined || typeof v === "boolean", name);
  return v === true;
}

interface Checked {
  now?: bigint;
  window: bigint;
  grants?: Map<string, Receipt>;
  revocations?: Receipt[];
  chain: boolean;
  prior?: unknown;
  expected?: ReadonlySet<string>;
  precedes: boolean;
  evidence: boolean;
  complete?: bigint;
  maxAge: bigint;
  relyingParty: boolean;
}
function checked(o: VerifyOptions, relyingParty: boolean): Checked {
  argument(o.grants === undefined || o.grants instanceof Map, "grants");
  argument(
    o.revocations === undefined || Array.isArray(o.revocations),
    "revocations",
  );
  argument(o.revocations === undefined || o.grants, "revocations need grants");
  const precedes = flag(
    o.require_grant_precedes_action,
    "require_grant_precedes_action",
  );
  argument(!precedes || o.grants, "require_grant_precedes_action needs grants");
  const evidence = flag(
    o.require_revocation_evidence,
    "require_revocation_evidence",
  );
  const now = date(o.now, "now");
  argument(
    o.max_skew_seconds === undefined || now !== undefined,
    "max_skew_seconds needs now",
  );
  argument(
    evidence ||
      (o.revocations_complete_as_of === undefined &&
        o.max_revocation_age_seconds === undefined),
    "require_revocation_evidence is off",
  );
  let expected: Set<string> | undefined;
  if (o.expected_categories !== undefined) {
    argument(
      Array.isArray(o.expected_categories) ||
        o.expected_categories instanceof Set,
      "expected_categories",
    );
    expected = new Set(o.expected_categories);
    argument(
      expected.size && [...expected].every((c) => categories.has(c)),
      "expected_categories",
    );
  }
  const chain = flag(o.check_chain, "check_chain");
  return {
    now,
    window: seconds(o.max_skew_seconds, "max_skew_seconds", 300),
    grants: o.grants,
    revocations: o.revocations,
    chain,
    prior: o.prior ?? undefined,
    expected,
    precedes,
    evidence,
    complete: date(o.revocations_complete_as_of, "revocations_complete_as_of"),
    maxAge: seconds(
      o.max_revocation_age_seconds,
      "max_revocation_age_seconds",
      0,
    ),
    relyingParty,
  };
}
const code = (e: unknown): string =>
  e instanceof Invalid ? e.message : "receipt_structure";

function verify(input: unknown, o: Checked): VerifyResult {
  let r: Receipt;
  try {
    r = snapshot(input as Receipt, true);
  } catch (e) {
    return refuse("structure", code(e));
  }
  if (r?.version === "arp/0.1")
    return refuse("unsupported", "unsupported_version");
  try {
    checkEnvelope(r);
  } catch (e) {
    const reason = code(e);
    if (reason.startsWith("unsupported_")) return refuse("unsupported", reason);
    return refuse(
      reason === "receipt_signature" ? "signature" : "structure",
      reason,
    );
  }
  const { category, granted_by_receipt_id: gid } = r.action;
  if (o.expected && !o.expected.has(category))
    return refuse("policy", "unexpected_category");
  const issued = arpTime(r.issued_at);
  if (o.now !== undefined) {
    const skew = issued - o.now;
    if (skew > o.window || -skew > o.window)
      return refuse("freshness", "outside_window");
  }
  const authority = checkGrant(r, issued, o);
  if (authority) return authority;
  if (
    o.evidence &&
    (HIGH_STAKES_CATEGORIES.has(category) || gid !== undefined)
  ) {
    if (o.revocations === undefined || o.complete === undefined)
      return refuse("policy", "revocation_evidence_missing");
    if (o.now !== undefined && o.complete - o.now > o.window)
      return refuse("policy", "revocation_evidence_future");
    if (issued - o.complete > o.maxAge)
      return refuse("policy", "revocation_evidence_stale");
  }
  return (o.chain && checkChain(r, o)) || ACCEPTED;
}

function checkGrant(
  r: Receipt,
  issued: bigint,
  o: Checked,
): VerifyResult | undefined {
  try {
    checkOwnAuthority(r);
  } catch (e) {
    return refuse("authority_chain", code(e));
  }
  const gid = r.action.granted_by_receipt_id;
  if (gid === undefined) return undefined;
  if (o.grants === undefined)
    // Required and not held: refused. Optional: not evaluated (§4).
    return HIGH_STAKES_CATEGORIES.has(r.action.category)
      ? refuse("authority_chain", "receipt_authority_chain")
      : undefined;
  let grant: Receipt;
  try {
    const held = o.grants.get(gid);
    if (held === undefined)
      return refuse("authority_chain", "receipt_authority_chain");
    grant = snapshot(held, true);
    if (grant?.version === "arp/0.1")
      return refuse("unsupported", "unsupported_grant_version");
    checkAuthority(r, new Map([[gid, grant]]), o.revocations);
  } catch (e) {
    const reason = code(e);
    return refuse(
      reason.startsWith("unsupported_") ? "unsupported" : "authority_chain",
      reason,
    );
  }
  if (o.precedes && arpTime(grant.issued_at) > issued)
    return refuse("policy", "grant_after_action");
  const payload = grant.action.machine_payload;
  if (
    o.relyingParty &&
    (Object.hasOwn(payload, "dat_grant_id") ||
      Object.hasOwn(payload, "dat_digest"))
  )
    return refuse("unsupported", "unsupported_dat");
  return undefined;
}

function checkChain(r: Receipt, o: Checked): VerifyResult | undefined {
  const declared = r.previous_receipt_hash;
  if (o.prior === undefined)
    return declared === undefined
      ? undefined
      : refuse("hash_chain", "genesis_declares_predecessor");
  if (declared === undefined)
    return refuse("hash_chain", "missing_predecessor_link");
  let prior: Receipt;
  try {
    prior = snapshot(o.prior as Receipt, true);
    if (chainLink(prior) !== declared)
      return refuse("hash_chain", "predecessor_mismatch");
  } catch {
    return refuse("hash_chain", "malformed_predecessor");
  }
  if (!o.relyingParty) return undefined;
  if (prior.version === "arp/0.1")
    return refuse("unsupported", "unsupported_prior_version");
  try {
    checkStructure(prior);
  } catch {
    return refuse("hash_chain", "malformed_predecessor");
  }
  if (prior.issuer_did !== r.issuer_did)
    return refuse("hash_chain", "predecessor_of_another_issuer");
  if (!verifySignature(prior))
    return refuse("hash_chain", "predecessor_signature");
  return undefined;
}

/**
 * Verify an `arp/0.2` receipt: structure, signature and the authority rules of
 * spec 0.2 §3 and §4, which need `grants` for a high-stakes action. The other
 * checks run when you supply their context. With the same input the verdict and
 * stage are those of Python's `verify_receipt(..., accept_versions=("arp/0.2",))`,
 * except where this SDK answers `unsupported`.
 *
 * Nothing in the receipt, a grant, a revocation or a predecessor throws. A mistake
 * in the options throws `TypeError`.
 */
export function verifyReceipt(
  receipt: unknown,
  options: VerifyOptions = {},
): VerifyResult {
  known(options, OPTIONS);
  return verify(receipt, checked(options, false));
}

/**
 * The strict preset, `verify_as_relying_party` in Python: every check above, and a
 * refusal (`policy` / `missing_context`) when the caller left out something a check
 * needs. It does not detect replays or limit amounts.
 */
export function verifyAsRelyingParty(
  receipt: unknown,
  options: RelyingPartyOptions = {},
): VerifyResult {
  known(options, RELYING_PARTY_OPTIONS);
  const genesis = flag(options.expect_genesis, "expect_genesis");
  argument(
    !genesis || options.prior === undefined || options.prior === null,
    "expect_genesis together with prior",
  );
  const { expect_genesis: _, ...rest } = options;
  const given = Object.fromEntries(
    Object.entries(rest).filter(([, v]) => v !== undefined && v !== null),
  ) as VerifyOptions;
  const missing = (
    [
      "now",
      "expected_categories",
      "grants",
      "revocations",
      "revocations_complete_as_of",
    ] as const
  ).some((k) => given[k] === undefined);
  if (missing || (!genesis && given.prior === undefined))
    return refuse("policy", "missing_context");
  return verify(
    receipt,
    checked(
      { ...given, check_chain: true, require_revocation_evidence: true },
      true,
    ),
  );
}
