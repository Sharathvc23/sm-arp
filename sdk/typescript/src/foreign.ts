import { verify } from "node:crypto";
import { canonical, snapshot, parseJson, need } from "./json.js";
import { digest, publicKey } from "./crypto.js";
import { foreignSchema, instant } from "./schema.js";
export interface ForeignReference {
  format: "agent-receipts";
  version: "0.7.0";
  canonicalization: "rfc8785/full-receipt";
  digest: string;
  issuer: string;
  receipt_id: string;
  relationship: "supporting_evidence";
}
export type GrantResolver = (
  reference: string,
  principal: string,
) => Record<string, unknown> | null;
export interface ForeignOptions {
  keys: ReadonlyMap<string, Uint8Array>;
  expected?: ForeignReference;
  grant_resolver?: GrantResolver;
  require_authority?: boolean;
  clock_skew_ms?: number;
}
export interface ExternalResult {
  ok: boolean;
  reason: string;
  signature: string;
  authority: string;
  chain: string;
  timestamp: string;
  custody: string;
}
export function keyBinding(issuer: string, method: string): string {
  return JSON.stringify([issuer, method]);
}
export function foreignReference(receipt: unknown): ForeignReference {
  const r: any = snapshot(receipt, true);
  need(
    r?.version === "0.7.0" && foreignSchema(r),
    "unsupported_or_malformed_receipt",
  );
  return {
    format: "agent-receipts",
    version: "0.7.0",
    canonicalization: "rfc8785/full-receipt",
    digest: digest(canonical(r, true)),
    issuer: r.issuer.id,
    receipt_id: r.id,
    relationship: "supporting_evidence",
  };
}
function authority(r: any, resolver: GrantResolver, skew: number): string {
  try {
    const s = r.credentialSubject,
      auth = s.authorization ?? {};
    if (typeof auth.grant_ref !== "string" || !auth.grant_ref)
      return "UNGROUNDED_PRINCIPAL";
    const g: any = snapshot(resolver(auth.grant_ref, s.principal.id));
    if (
      !g ||
      !["subject", "issuer"].every((k) => typeof g[k] === "string" && g[k]) ||
      !Array.isArray(g.scopes) ||
      !g.scopes.length ||
      !g.scopes.every((x: unknown) => typeof x === "string" && x) ||
      !["not_revoked", "revoked", "unknown"].includes(g.revocation)
    )
      return "UNGROUNDED_PRINCIPAL";
    const start = instant(g.valid_from),
      expiry = g.expires_at === undefined ? null : instant(g.expires_at),
      revoked = g.revoked_at === undefined ? null : instant(g.revoked_at);
    if (
      (expiry !== null && expiry <= start) ||
      (revoked !== null && g.revocation !== "revoked")
    )
      return "UNGROUNDED_PRINCIPAL";
    if (g.subject !== s.principal.id) return "PRINCIPAL_GRANT_MISMATCH";
    const at = instant(s.action.timestamp),
      end = Math.min(expiry ?? Infinity, revoked ?? Infinity),
      low = at - skew,
      high = at + skew;
    if (end <= start || low >= end || high < start)
      return "GRANT_NOT_VALID_AT_ACTION_TIME";
    if (
      low < start ||
      high >= end ||
      g.revocation === "unknown" ||
      (g.revocation === "revoked" && revoked === null)
    )
      return "GRANT_VALIDITY_UNRESOLVED";
    if (!auth.scopes.every((x: string) => g.scopes.includes(x)))
      return "GRANT_SCOPE_EXCEEDED";
    return "valid_at_claimed_time";
  } catch {
    return "UNGROUNDED_PRINCIPAL";
  }
}
export function verifyExternal(
  receipt: unknown,
  options: ForeignOptions,
): ExternalResult {
  const result: ExternalResult = {
    ok: false,
    reason: "malformed_receipt",
    signature: "not_checked",
    authority: "not_checked",
    chain: "not_checked",
    timestamp: "issuer_asserted",
    custody: "not_checked",
  };
  const fail = (reason: string) => ({ ...result, reason });
  const skew = options.clock_skew_ms === undefined ? 0 : options.clock_skew_ms,
    required =
      options.require_authority === undefined
        ? false
        : options.require_authority;
  if (!Number.isSafeInteger(skew) || skew < 0 || skew > 86400000)
    return fail("invalid_clock_skew");
  if (typeof required !== "boolean") return fail("invalid_authority_policy");
  try {
    const r: any =
      typeof receipt === "string" || receipt instanceof Uint8Array
        ? parseJson(receipt, true)
        : snapshot(receipt, true);
    if (r?.version !== "0.7.0") return fail("unsupported_version");
    if (!foreignSchema(r)) return fail("malformed_receipt");
    if (
      JSON.stringify(r["@context"]) !==
      JSON.stringify([
        "https://www.w3.org/ns/credentials/v2",
        "https://agentreceipts.ai/context/v4",
      ])
    )
      return fail("unsupported_context");
    const s = r.credentialSubject,
      proof = r.proof;
    if (/[\r\n]/.test(r.id) || /[\r\n]/.test(s.action.id))
      return fail("malformed_receipt");
    if (
      options.expected &&
      !canonical(options.expected).equals(canonical(foreignReference(r)))
    )
      return fail("reference_mismatch");
    const raw = options.keys.get(
      keyBinding(r.issuer.id, proof.verificationMethod),
    );
    let key;
    try {
      need(raw instanceof Uint8Array, "untrusted_key");
      key = publicKey(raw);
    } catch {
      return fail("untrusted_key");
    }
    const encoded = proof.proofValue;
    if (!/^u[A-Za-z0-9_-]{86}$/.test(encoded) || encoded.length !== 87)
      return fail("invalid_signature");
    const sig = Buffer.from(encoded.slice(1), "base64url");
    if ("u" + sig.toString("base64url") !== encoded)
      return fail("invalid_signature");
    const body = { ...r };
    delete body.proof;
    if (!verify(null, canonical(body, true), key, sig))
      return fail("invalid_signature");
    result.signature = "verified";
    if ("trusted_timestamp" in s.action) return fail("unsupported_timestamp");
    if ("keyRotation" in s) return fail("unsupported_key_rotation");
    if ("delegation" in s) return fail("unsupported_delegation");
    if (required && !options.grant_resolver) return fail("authority_required");
    if (
      options.grant_resolver &&
      (required || ["high", "critical"].includes(s.action.risk_level))
    ) {
      result.authority = authority(r, options.grant_resolver, skew);
      if (result.authority !== "valid_at_claimed_time")
        return fail(result.authority);
    } else if (options.grant_resolver) result.authority = "not_applicable";
    return { ...result, ok: true, reason: "schema_and_signature_verified" };
  } catch {
    return fail("malformed_receipt");
  }
}
