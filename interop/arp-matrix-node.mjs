// The Node side of interop/arp_matrix.py: one JSON case per line in, one verdict
// per line out. It adds no judgement of its own.
import { createInterface } from "node:readline";
import * as core from "../sdk/typescript/dist/index.js";

const byId = (list) =>
  list === undefined ? undefined : new Map(list.map((g) => [g.receipt_id, g]));
const date = (text) => (text === undefined ? undefined : new Date(text));
const put = (options) =>
  Object.fromEntries(
    Object.entries(options).filter(([, v]) => v !== undefined),
  );

const commands = {
  verify: (c) => {
    const { preset, accept_versions: _, ...policy } = c.policy ?? {};
    const options = put({
      ...policy,
      revocations_complete_as_of: date(policy.revocations_complete_as_of),
      now: date(c.now),
      grants: byId(c.grants),
      revocations: c.revocations,
      prior: c.prior,
      check_chain: preset ? undefined : c.check_chain,
    });
    const result = preset
      ? core.verifyAsRelyingParty(c.receipt, options)
      : core.verifyReceipt(c.receipt, options);
    return { ...result, signature: core.verifySignature(c.receipt) };
  },
  parse: (c) => {
    try {
      return {
        ok: true,
        canonical: core.canonical(core.parseJson(c.text, true), true) + "",
      };
    } catch (error) {
      return { ok: false, reason: error.message };
    }
  },
  canonical: (c) => ({
    ok: true,
    canonical: core.canonical(c.value, true).toString("base64"),
  }),
  // No micros when the text is not a timestamp a receipt may carry.
  instant: (c) => {
    try {
      return { ok: true, micros: String(core.arpTime(c.text)) };
    } catch {
      return { ok: false };
    }
  },
  exports: () => ({ ok: true, names: Object.keys(core).sort() }),
};

for await (const line of createInterface({ input: process.stdin })) {
  const request = JSON.parse(line);
  let reply;
  try {
    reply = commands[request.command](request);
  } catch (error) {
    reply = { ok: false, threw: `${error.name}: ${error.message}` };
  }
  process.stdout.write(JSON.stringify(reply) + "\n");
}
