/** Experimental verification and monitor replay for checkpointed task bundles. */

import { createHash } from "node:crypto";
import { canonical, Invalid, need, parseJson, snapshot } from "./json.js";
import { Signer, digest, keyFromDid, verifyBytes } from "./crypto.js";
import {
  Bundle,
  ExchangeOptions,
  ExchangeResult,
  verifyExchange,
} from "./task.js";
import { arpTime, dateMicros } from "./schema.js";

export const STATUS_CHECKPOINT_FORMAT = "arp.task-status-checkpoint/0.1";
export const STATUS_PROOF_FORMAT = "arp.task-status-proof/0.1";
export const STATUS_MONITOR_FORMAT = "arp.task-status-monitor/0.1";
export const STATUS_REGISTRATION_POLICY = "validated-task-bundle/0.1";
const CHECKPOINT_DOMAIN = Buffer.from("ARP task status checkpoint 0.1\0");
const MONITOR_DOMAIN = Buffer.from("ARP task status monitor 0.1\0");
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const CHECKPOINT_KEYS = [
  "format",
  "log_id",
  "policy",
  "tree_size",
  "log_root",
  "map_size",
  "map_root",
  "observed_at",
  "signature",
];
const PROOF_KEYS = [
  "format",
  "checkpoint",
  "view",
  "event_path",
  "map_index",
  "map_path",
  "monitors",
];
const EVENT_KEYS = [
  "agreement",
  "bundle_digest",
  "record_digests",
  "event_index",
];
const MONITOR_KEYS = [
  "format",
  "checkpoint_digest",
  "monitor_did",
  "signature",
];

export interface StatusEvent {
  agreement: string;
  bundle_digest: string;
  record_digests: string[];
  event_index: number;
}
export interface StatusCheckpoint {
  format: string;
  log_id: string;
  policy: string;
  tree_size: number;
  log_root: string;
  map_size: number;
  map_root: string;
  observed_at: string;
  signature: string;
}
export interface MonitorAttestation {
  format: string;
  checkpoint_digest: string;
  monitor_did: string;
  signature: string;
}
export interface TaskStatusProof {
  format: string;
  checkpoint: StatusCheckpoint;
  view: StatusEvent;
  event_path: string[];
  map_index: number;
  map_path: string[];
  monitors: MonitorAttestation[];
}
export interface TaskStatusOptions extends Omit<
  ExchangeOptions,
  "now" | "require_foreign_authority"
> {
  expected_agreement: string;
  expected_delivery: string;
  artifacts: ReadonlyMap<string, Uint8Array>;
  trusted_log_did: string;
  trusted_monitors?: ReadonlySet<string> | readonly string[];
  min_monitors?: number;
  checked_at?: Date;
  max_checkpoint_age_seconds?: number;
}
export interface TaskStatusResult {
  proof_valid: boolean;
  accepted_as_of: boolean | null;
  state: string;
  reason: string;
  coverage: "none" | "operator_only" | "monitored_task_bundles";
  observed_as_of: string | null;
  log_id: string | null;
  monitors: number;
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
function canonicalStatus(value: unknown): Buffer {
  return canonical(value, true);
}
function isDigest(value: unknown): value is string {
  return typeof value === "string" && DIGEST.test(value);
}
function rawHash(value: unknown): Buffer {
  need(isDigest(value), "invalid_digest");
  return Buffer.from(value.slice(7), "hex");
}
function hash(...parts: Uint8Array[]): Buffer {
  const h = createHash("sha256");
  for (const part of parts) h.update(part);
  return h.digest();
}
function leaf(value: Uint8Array): Buffer {
  return hash(Buffer.from([0]), value);
}
function node(left: Uint8Array, right: Uint8Array): Buffer {
  return hash(Buffer.from([1]), left, right);
}
function split(size: number): number {
  // Largest power of two below `size`, in integers: Math.log2 rounds near 2**48.
  let pivot = 1;
  while (pivot * 2 < size) pivot *= 2;
  return pivot;
}
/** RFC 9162 tree hash over raw leaf values. */
export function statusMerkleRoot(values: readonly Uint8Array[]): Buffer {
  if (!values.length) return hash(Buffer.alloc(0));
  if (values.length === 1) return leaf(values[0]);
  const pivot = split(values.length);
  return node(
    statusMerkleRoot(values.slice(0, pivot)),
    statusMerkleRoot(values.slice(pivot)),
  );
}
/** Verify an RFC 9162 inclusion path, including tree size and leaf index. */
export function verifyStatusInclusion(
  value: Uint8Array,
  index: unknown,
  size: unknown,
  path: unknown,
  root: unknown,
): boolean {
  if (
    !Number.isSafeInteger(index) ||
    !Number.isSafeInteger(size) ||
    (size as number) <= 0 ||
    (index as number) < 0 ||
    (index as number) >= (size as number) ||
    !Array.isArray(path) ||
    path.length > 64
  )
    return false;
  try {
    const target = rawHash(root),
      siblings = path.map(rawHash);
    let first = BigInt(index as number),
      last = BigInt((size as number) - 1),
      current = leaf(value);
    for (const sibling of siblings) {
      // RFC 9162 section 2.1.3.2: a path longer than the tree is deep fails.
      if (last === 0n) return false;
      if (first === last || (first & 1n) === 1n) {
        current = node(sibling, current);
        if ((first & 1n) === 0n)
          while (first && (first & 1n) === 0n) {
            first >>= 1n;
            last >>= 1n;
          }
      } else current = node(current, sibling);
      first >>= 1n;
      last >>= 1n;
    }
    return last === 0n && current.equals(target);
  } catch {
    return false;
  }
}
const checkedTime = arpTime;
function body(value: Record<string, any>): Record<string, any> {
  const { signature, ...rest } = value;
  return rest;
}
function verifiedSigned(
  value: Record<string, any>,
  did: string,
  field: string,
  domain: Buffer,
): boolean {
  if (value[field] !== did) return false;
  try {
    return verifyBytes(
      keyFromDid(did),
      Buffer.concat([domain, canonicalStatus(body(value))]),
      value.signature,
    );
  } catch {
    return false;
  }
}
function checkedCheckpoint(value: unknown): StatusCheckpoint {
  need(
    sameKeys(value, CHECKPOINT_KEYS) &&
      value.format === STATUS_CHECKPOINT_FORMAT &&
      value.policy === STATUS_REGISTRATION_POLICY,
    "invalid_checkpoint",
  );
  need(
    Number.isSafeInteger(value.tree_size) &&
      Number.isSafeInteger(value.map_size) &&
      value.tree_size > 0 &&
      value.map_size > 0,
    "invalid_checkpoint",
  );
  rawHash(value.log_root);
  rawHash(value.map_root);
  checkedTime(value.observed_at);
  return value as StatusCheckpoint;
}
function checkedEvent(value: unknown, index: number): value is StatusEvent {
  return (
    sameKeys(value, EVENT_KEYS) &&
    isDigest(value.agreement) &&
    isDigest(value.bundle_digest) &&
    Number.isSafeInteger(value.event_index) &&
    value.event_index === index &&
    Array.isArray(value.record_digests) &&
    value.record_digests.length > 0 &&
    value.record_digests.every(isDigest) &&
    value.record_digests.join("\0") ===
      [...new Set(value.record_digests)].sort().join("\0")
  );
}
function recordDigests(bundle: Bundle): string[] {
  const values = [
    bundle.agreement,
    ...bundle.deliveries,
    ...bundle.decisions,
    ...bundle.disputes,
  ]
    .map((record) => digest(canonicalStatus(record)))
    .sort();
  need(new Set(values).size === values.length, "duplicate_task_record");
  return values;
}
function eventViews(events: StatusEvent[]): Map<string, StatusEvent> {
  const latest = new Map<string, StatusEvent>();
  for (const [index, event] of events.entries()) {
    need(checkedEvent(event, index), "invalid_event");
    const prior = latest.get(event.agreement);
    need(
      !prior ||
        prior.record_digests.every((item) =>
          event.record_digests.includes(item),
        ),
      "omitted_registered_record",
    );
    latest.set(event.agreement, event);
  }
  return latest;
}
function mapValues(views: Map<string, StatusEvent>): Buffer[] {
  return [...views.keys()].sort().map((key) => canonicalStatus(views.get(key)));
}
function rootDigest(values: readonly Uint8Array[]): string {
  return "sha256:" + statusMerkleRoot(values).toString("hex");
}

/** Replay the complete presented event stream and sign its checkpoint projection. */
export function auditAndWitnessStatus(
  events: unknown,
  checkpoint: unknown,
  options: {
    trusted_log_did: string;
    monitor: Signer;
    previous_checkpoint?: unknown;
  },
): MonitorAttestation {
  // A replay signed with the log's own key adds no second party.
  need(options.monitor.did !== options.trusted_log_did, "monitor_is_log");
  const cp = checkedCheckpoint(parsed(checkpoint));
  need(
    verifiedSigned(cp, options.trusted_log_did, "log_id", CHECKPOINT_DOMAIN),
    "untrusted_checkpoint",
  );
  const input = Array.isArray(events) ? events : parsed(events);
  need(
    Array.isArray(input) && input.length === cp.tree_size,
    "incomplete_event_log",
  );
  const checked = input.map((item) => snapshot(item, true)) as StatusEvent[];
  const views = eventViews(checked),
    mapped = mapValues(views);
  need(
    mapped.length === cp.map_size &&
      rootDigest(checked.map(canonicalStatus)) === cp.log_root &&
      rootDigest(mapped) === cp.map_root,
    "checkpoint_projection_mismatch",
  );
  if (options.previous_checkpoint !== undefined) {
    const prior = checkedCheckpoint(parsed(options.previous_checkpoint));
    need(
      verifiedSigned(
        prior,
        options.trusted_log_did,
        "log_id",
        CHECKPOINT_DOMAIN,
      ),
      "untrusted_previous_checkpoint",
    );
    need(
      prior.tree_size <= checked.length &&
        checkedTime(prior.observed_at) <= checkedTime(cp.observed_at),
      "checkpoint_regression",
    );
    const prefix = checked.slice(0, prior.tree_size),
      priorMapped = mapValues(eventViews(prefix));
    need(
      rootDigest(prefix.map(canonicalStatus)) === prior.log_root &&
        priorMapped.length === prior.map_size &&
        rootDigest(priorMapped) === prior.map_root,
      "inconsistent_history",
    );
  }
  const attestation = {
    format: STATUS_MONITOR_FORMAT,
    checkpoint_digest: digest(canonicalStatus(cp)),
    monitor_did: options.monitor.did,
  };
  return {
    ...attestation,
    signature: Buffer.from(
      options.monitor.sign(
        Buffer.concat([MONITOR_DOMAIN, canonicalStatus(attestation)]),
      ),
    ).toString("base64"),
  };
}

/** Verify one selected exchange under a caller-trusted log and monitor policy. */
export function verifyTaskStatus(
  input: unknown,
  proof: unknown,
  options: TaskStatusOptions,
): TaskStatusResult {
  let bundle: Bundle;
  try {
    bundle = parsed(input);
  } catch {
    const exchange = verifyExchange(input);
    return {
      proof_valid: false,
      accepted_as_of: null,
      state: "unknown",
      reason: exchange.reason,
      coverage: "none",
      observed_as_of: null,
      log_id: null,
      monitors: 0,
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
      proof_valid: false,
      accepted_as_of: null,
      state: "unknown",
      reason: exchange.reason,
      coverage: "none",
      observed_as_of: null,
      log_id: null,
      monitors: 0,
      exchange,
    };
  try {
    const threshold = options.min_monitors ?? 1;
    need(
      Number.isSafeInteger(threshold) && threshold >= 1,
      "invalid_monitor_threshold",
    );
    need(
      options.checked_at === undefined ||
        (options.checked_at instanceof Date &&
          Number.isFinite(options.checked_at.getTime())),
      "invalid_check_time",
    );
    need(
      options.max_checkpoint_age_seconds === undefined ||
        (Number.isSafeInteger(options.max_checkpoint_age_seconds) &&
          options.max_checkpoint_age_seconds >= 0 &&
          options.checked_at !== undefined),
      "invalid_checkpoint_window",
    );
    const p = parsed(proof);
    need(
      sameKeys(p, PROOF_KEYS) && p.format === STATUS_PROOF_FORMAT,
      "invalid_proof",
    );
    const cp = checkedCheckpoint(p.checkpoint);
    need(
      verifiedSigned(cp, options.trusted_log_did, "log_id", CHECKPOINT_DOMAIN),
      "untrusted_checkpoint",
    );
    const observed = checkedTime(cp.observed_at);
    if (options.checked_at !== undefined) {
      need(
        observed <= dateMicros(options.checked_at) + 300000000n,
        "future_checkpoint",
      );
      need(
        options.max_checkpoint_age_seconds === undefined ||
          dateMicros(options.checked_at) - observed <=
            BigInt(options.max_checkpoint_age_seconds) * 1000000n,
        "stale_checkpoint",
      );
    }
    const view = p.view;
    need(
      sameKeys(view, EVENT_KEYS) &&
        Number.isSafeInteger(view.event_index) &&
        checkedEvent(view, view.event_index),
      "invalid_view",
    );
    need(
      view.agreement === options.expected_agreement &&
        view.bundle_digest === digest(canonicalStatus(bundle)) &&
        JSON.stringify(view.record_digests) ===
          JSON.stringify(recordDigests(bundle)),
      "bundle_not_registered",
    );
    const encoded = canonicalStatus(view);
    need(
      verifyStatusInclusion(
        encoded,
        view.event_index,
        cp.tree_size,
        p.event_path,
        cp.log_root,
      ) &&
        verifyStatusInclusion(
          encoded,
          p.map_index,
          cp.map_size,
          p.map_path,
          cp.map_root,
        ),
      "invalid_inclusion_proof",
    );
    need(
      Array.isArray(p.monitors) && p.monitors.length <= 16,
      "invalid_monitors",
    );
    const seen = new Set<string>(),
      trusted = new Set(options.trusted_monitors ?? []);
    const checkpointDigest = digest(canonicalStatus(cp));
    for (const item of p.monitors) {
      need(
        sameKeys(item, MONITOR_KEYS) && item.format === STATUS_MONITOR_FORMAT,
        "invalid_monitor",
      );
      const did = item.monitor_did;
      need(
        typeof did === "string" &&
          !seen.has(did) &&
          item.checkpoint_digest === checkpointDigest &&
          verifiedSigned(item, did, "monitor_did", MONITOR_DOMAIN),
        "invalid_monitor",
      );
      seen.add(did);
    }
    // The log cannot be its own monitor, even if a caller lists its key as one.
    const count = [...seen].filter(
      (did) => trusted.has(did) && did !== options.trusted_log_did,
    ).length;
    if (count < threshold)
      return {
        proof_valid: true,
        accepted_as_of: null,
        state: "unknown",
        reason: "monitor_threshold_unmet",
        coverage: "operator_only",
        observed_as_of: cp.observed_at,
        log_id: options.trusted_log_did,
        monitors: count,
        exchange,
      };
    return {
      proof_valid: true,
      accepted_as_of: exchange.accepted,
      state: exchange.state,
      reason: "verified_registered_view",
      coverage: "monitored_task_bundles",
      observed_as_of: cp.observed_at,
      log_id: options.trusted_log_did,
      monitors: count,
      exchange,
    };
  } catch (e) {
    return {
      proof_valid: false,
      accepted_as_of: null,
      state: "unknown",
      reason: e instanceof Invalid ? e.message : "malformed_status_proof",
      coverage: "none",
      observed_as_of: null,
      log_id: null,
      monitors: 0,
      exchange,
    };
  }
}
