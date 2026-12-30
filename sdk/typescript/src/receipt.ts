import { randomUUID } from "node:crypto";
import {
  Signer,
  canonicalReceipt,
  verifySignature,
  keyFromDid,
  verifyBytes,
} from "./crypto.js";
import { Invalid, need, snapshot } from "./json.js";
import { receiptSchema, instant, arpTime } from "./schema.js";
export type Receipt = {
  version: string;
  receipt_id: string;
  issuer_did: string;
  principal_did: string;
  issued_at: string;
  action: {
    category: string;
    human_summary: string;
    outcome: string;
    [key: string]: any;
  };
  signature: string;
  [key: string]: any;
};
export interface IssueOptions {
  principal_did: string;
  action: Receipt["action"];
  receipt_id?: string | null;
  issued_at?: string | null;
  previous_receipt_hash?: string | null;
  /** The receipt's jurisdiction object (spec §8). Signed; checked against its schema. */
  jurisdiction?: {
    principal_residence?: string;
    action_locus?: string;
    data_residency?: string[];
    applicable_regimes?: string[];
    consent_evidence_hash?: string;
  } | null;
  /** The receipt's accessibility object (spec §9). Signed; checked against its schema. */
  accessibility?: {
    summary_language?: string;
    alt_summaries?: { lang: string; summary: string }[];
    screen_reader_hints?: {
      aria_label?: string;
      pronunciation?: Record<string, string>;
      priority?: "routine" | "notable" | "urgent";
    };
    complexity_level?: "simple" | "moderate" | "complex";
    requires_review?: boolean;
  } | null;
  extensions?: Record<string, unknown> | null;
}
export const HIGH_STAKES_CATEGORIES: ReadonlySet<string> = new Set([
  "purchase",
  "payment_sent",
  "payment_received",
  "commitment_entered",
]);
/** The receipt's own shape (spec §3): schema, whole-value identifiers, a real instant. */
export function checkStructure(r: Receipt): void {
  need(receiptSchema(r), "receipt_structure");
  for (const [obj, fields] of [
    [
      r,
      [
        "receipt_id",
        "issuer_did",
        "principal_did",
        "issued_at",
        "previous_receipt_hash",
      ],
    ],
    [
      r.action,
      ["counterparty_did", "reversal_of_receipt_id", "granted_by_receipt_id"],
    ],
  ] as const)
    for (const field of fields)
      if (obj[field] !== undefined)
        need(!/[\r\n]/.test(obj[field]), "receipt_structure");
  instant(r.issued_at);
}
/** Structure, what this SDK does not support, then the issuer's signature. */
export function checkEnvelope(r: Receipt): void {
  checkStructure(r);
  need(
    !r.action.reversal_of_receipt_id && r.action.outcome !== "reversed",
    "unsupported_reversal",
  );
  // Hybrid receipts require the Python PQ verifier until this SDK has a PQ backend.
  // Presence decides, not truthiness: `null`, `0`, `false` and `""` are still a
  // post-quantum member this SDK cannot judge.
  need(
    !(
      r.extensions &&
      Object.hasOwn(r.extensions, "stellarminds.ai.hybrid_signatures")
    ),
    "unsupported_pq",
  );
  need(verifySignature(r), "receipt_signature");
}
/** The two `arp/0.2` rules that can be read off the receipt alone (§3, §4 item 1). */
export function checkOwnAuthority(r: Receipt): void {
  if (["authority_granted", "authority_revoked"].includes(r.action.category))
    need(r.issuer_did === r.principal_did, "receipt_authority_chain");
  if (HIGH_STAKES_CATEGORIES.has(r.action.category))
    need(r.action.granted_by_receipt_id, "receipt_authority_chain");
}
/**
 * Structure, signature, and that a high-stakes action *names* a grant. It does not
 * look at the grant, so on its own it is not verification of an `arp/0.2` receipt
 * (spec 0.2 §4 item 3): a purchase whose grant is forged, expired, revoked or not
 * held passes. Use `verifyReceipt`, or call `checkAuthority` as well.
 */
export function checkReceipt(r: Receipt): void {
  checkEnvelope(r);
  checkOwnAuthority(r);
}
// Optional members given empty are treated as not given, as sm_arp.issue_receipt
// does: receipt_id and issued_at take their defaults, the others are left out.
// The same input then gives the same receipt in Python and Node. Emptiness is
// judged on the JSON snapshot, so a value that is not JSON (a Map, a Date, a
// Buffer, a class instance) is still refused, never dropped.
const STRING_OPTIONS = ["receipt_id", "issued_at", "previous_receipt_hash"];
// Python refuses any of these that is not an object.
const OBJECT_OPTIONS = ["jurisdiction", "accessibility", "extensions"];
// Python leaves out any of these that is falsy, whatever its type.
const FALSY_OPTIONS = ["authority_chain", "evidence", "composition"];
const OPTIONS = [...STRING_OPTIONS, ...OBJECT_OPTIONS, ...FALSY_OPTIONS];
function isEmptyJson(v: unknown): boolean {
  return (
    v === "" ||
    (Array.isArray(v) && v.length === 0) ||
    (typeof v === "object" &&
      v !== null &&
      !Array.isArray(v) &&
      Object.keys(v).length === 0)
  );
}
function given(
  options: IssueOptions,
): Pick<IssueOptions, "principal_did" | "action"> & Record<string, any> {
  const o: Record<string, any> = { ...options };
  for (const k of OPTIONS) if (o[k] === undefined || o[k] === null) delete o[k];
  const j: Record<string, any> = snapshot(o, true);
  for (const k of STRING_OPTIONS) if (j[k] === "") delete j[k];
  for (const k of OBJECT_OPTIONS) {
    const v = j[k];
    if (isEmptyJson(v) && typeof v === "object" && !Array.isArray(v))
      delete j[k];
  }
  for (const k of FALSY_OPTIONS) if (k in j && isEmptyJson(j[k])) delete j[k];
  return j as Pick<IssueOptions, "principal_did" | "action"> &
    Record<string, any>;
}
export function issueReceipt(signer: Signer, options: IssueOptions): Receipt {
  const r: Receipt = {
    version: "arp/0.2",
    receipt_id: randomUUID(),
    issued_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    ...given(options),
    issuer_did: signer.did,
    signature: "",
  };
  r.signature = Buffer.from(signer.sign(canonicalReceipt(r))).toString(
    "base64",
  );
  checkReceipt(r);
  return r;
}
export function checkAuthority(
  r: Receipt,
  held: Map<string, Receipt>,
  revocations: Receipt[] = [],
): void {
  const gid = r.action.granted_by_receipt_id;
  if (!gid) {
    need(r.issuer_did === r.principal_did, "missing_grant");
    return;
  }
  const g = held.get(gid);
  need(g, "receipt_authority_chain");
  checkReceipt(g);
  const mp = g.action.machine_payload;
  need(
    g.receipt_id === gid &&
      g.action.category === "authority_granted" &&
      g.action.outcome === "completed" &&
      g.issuer_did === r.principal_did &&
      g.principal_did === r.principal_did &&
      mp.granted_to_did === r.issuer_did,
    "receipt_authority_chain",
  );
  need(
    mp.granted_scope.includes(r.action.category) ||
      mp.granted_scope.includes("*"),
    "receipt_authority_chain",
  );
  let expires: bigint;
  try {
    expires = arpTime(mp.grant_expires_at);
  } catch {
    throw new Invalid("receipt_authority_chain");
  }
  need(expires > arpTime(r.issued_at), "receipt_authority_chain");
  for (const rev of revocations) {
    if (
      rev?.issuer_did !== g.principal_did ||
      rev?.principal_did !== g.principal_did ||
      rev?.action?.category !== "authority_revoked" ||
      rev?.action?.machine_payload?.revokes_receipt_id !== gid
    )
      continue;
    let before = true;
    try {
      before = arpTime(rev.issued_at) < arpTime(r.issued_at);
    } catch {
      /* unknown time withdraws authority */
    }
    need(!before || !verifySignature(rev), "receipt_authority_chain");
  }
}
export function corroborated(r: Receipt): boolean {
  const cp = r.action.counterparty_did;
  if (!cp || cp === r.issuer_did) return false;
  try {
    return (
      r.evidence?.witness_signatures?.some(
        (w: any) =>
          (w.witness_did ?? w.signer_did) === cp &&
          verifyBytes(keyFromDid(cp), canonicalReceipt(r), w.signature),
      ) ?? false
    );
  } catch {
    return false;
  }
}
export function witnessReceipt(
  signer: Signer,
  receipt: Receipt,
  grants: Receipt[] = [],
  revocations: Receipt[] = [],
): Receipt {
  const r = snapshot(receipt);
  checkReceipt(r);
  checkAuthority(r, new Map(grants.map((g) => [g.receipt_id, g])), revocations);
  need(
    r.action.counterparty_did === signer.did && r.issuer_did !== signer.did,
    "wrong_counterparty",
  );
  const witness = {
    witness_did: signer.did,
    signature: Buffer.from(signer.sign(canonicalReceipt(r))).toString("base64"),
  };
  r.evidence ??= {};
  r.evidence.witness_signatures ??= [];
  r.evidence.witness_signatures.push(witness);
  need(corroborated(r), "invalid_witness");
  return r;
}
