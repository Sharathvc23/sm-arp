import {
  canonical,
  parseJson,
  chainLink,
} from "../sdk/typescript/dist/index.js";
import {
  verifyExchange,
  verifyExternal,
  keyBinding,
} from "../sdk/typescript-task/dist/index.js";
const LIMIT = 1048576;
function execute(request) {
  if (
    !request ||
    typeof request !== "object" ||
    Array.isArray(request) ||
    !Object.hasOwn(request, "input") ||
    Object.keys(request).some(
      (k) => !["operation", "input", "context"].includes(k),
    )
  )
    throw new Error("invalid_request");
  if (
    Object.hasOwn(request, "context") &&
    (!request.context ||
      typeof request.context !== "object" ||
      Array.isArray(request.context))
  )
    throw new Error("invalid_request");
  const { operation, input } = request,
    c = { ...request.context };
  if (operation === "canonicalize")
    return { canonical: canonical(input, true).toString() };
  if (operation === "receipt.hash") {
    if (!input || typeof input !== "object" || Array.isArray(input))
      throw new Error("invalid_request");
    return { digest: chainLink(input) };
  }
  if (c.foreign_keys)
    c.foreign_keys = new Map(
      c.foreign_keys.map((x) => [
        keyBinding(x.issuer, x.method),
        Buffer.from(x.key, "base64"),
      ]),
    );
  if (c.foreign_grants) {
    const grants = c.foreign_grants;
    delete c.foreign_grants;
    c.foreign_grant_resolver = (ref, principal) =>
      grants.find((x) => x.reference === ref && x.principal === principal)
        ?.grant ?? null;
  }
  if (operation === "foreign.verify") {
    const { foreign_keys, foreign_grant_resolver, ...rest } = c;
    return verifyExternal(input, {
      keys: foreign_keys ?? new Map(),
      grant_resolver: foreign_grant_resolver,
      ...rest,
    });
  }
  if (operation !== "task.verify") throw new Error("unsupported_operation");
  if (c.artifacts)
    c.artifacts = new Map(
      Object.entries(c.artifacts).map(([k, v]) => [
        k,
        Buffer.from(v, "base64"),
      ]),
    );
  if (c.grants) c.grants = new Map(Object.entries(c.grants));
  if (Object.hasOwn(c, "now")) {
    if (typeof c.now !== "string" || Number.isNaN(Date.parse(c.now)))
      throw new Error("invalid_request");
    c.now = new Date(c.now);
  }
  return verifyExchange(input, c);
}
let pending = Buffer.alloc(0);
function line(raw) {
  try {
    console.log(JSON.stringify({ result: execute(parseJson(raw, true)) }));
  } catch {
    console.log('{"error":"invalid_request"}');
  }
}
for await (const chunk of process.stdin) {
  pending = Buffer.concat([pending, chunk]);
  let index;
  while ((index = pending.indexOf(10)) >= 0) {
    if (index + 1 > LIMIT) {
      console.log('{"error":"request_limit"}');
      process.exit(0);
    }
    line(pending.subarray(0, index));
    pending = pending.subarray(index + 1);
  }
  if (pending.length > LIMIT) {
    console.log('{"error":"request_limit"}');
    process.exit(0);
  }
}
if (pending.length) line(pending);
