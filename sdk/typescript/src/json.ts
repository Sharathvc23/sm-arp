export type Json =
  null | boolean | number | string | Json[] | { [key: string]: Json };
export const LIMITS = Object.freeze({
  bytes: 1048576,
  depth: 24,
  nodes: 20000,
});
export class Invalid extends Error {}
export function need(condition: unknown, reason: string): asserts condition {
  if (!condition) throw new Invalid(reason);
}
function text(value: string): string {
  need(value.isWellFormed(), "invalid_unicode");
  return JSON.stringify(value);
}
export function canonical(value: unknown, allowFloats = false): Buffer {
  let nodes = 0,
    size = 0;
  const add = (s: string): string => {
    size += Buffer.byteLength(s);
    need(size <= LIMITS.bytes, "json_limit");
    return s;
  };
  const walk = (v: unknown, depth: number): string => {
    need(++nodes <= LIMITS.nodes && depth <= LIMITS.depth, "json_limit");
    if (v === null || typeof v === "boolean") return add(String(v));
    if (typeof v === "string") return add(text(v));
    if (typeof v === "number") {
      need(
        Number.isFinite(v) && (allowFloats || Number.isSafeInteger(v)),
        "unsupported_number",
      );
      need(!Number.isInteger(v) || Number.isSafeInteger(v), "unsafe_integer");
      return add(JSON.stringify(v));
    }
    need(typeof v === "object" && v !== null, "not_json");
    if (Array.isArray(v)) {
      need(
        v.length <= LIMITS.nodes && Object.keys(v).length === v.length,
        "invalid_array",
      );
      add("[" + ",".repeat(Math.max(0, v.length - 1)) + "]");
      return "[" + v.map((x) => walk(x, depth + 1)).join(",") + "]";
    }
    need(
      Object.getPrototypeOf(v) === Object.prototype ||
        Object.getPrototypeOf(v) === null,
      "not_json",
    );
    need(Reflect.ownKeys(v).length === Object.keys(v).length, "not_json");
    const keys = Object.keys(v).sort();
    need(keys.length <= LIMITS.nodes, "json_limit");
    add("{" + ",".repeat(Math.max(0, keys.length - 1)) + "}");
    return (
      "{" +
      keys
        .map((k) => {
          const d = Object.getOwnPropertyDescriptor(v, k)!;
          need("value" in d, "not_json");
          return add(text(k) + ":") + walk(d.value, depth + 1);
        })
        .join(",") +
      "}"
    );
  };
  return Buffer.from(walk(value, 0));
}
export function snapshot<T>(value: T, allowFloats = false): T {
  return JSON.parse(canonical(value, allowFloats).toString());
}
// Recursive descent preserves duplicate-member errors that JSON.parse discards.
export function parseJson(raw: string | Uint8Array, allowFloats = false): any {
  need(typeof raw === "string" || raw instanceof Uint8Array, "not_json");
  need(Buffer.byteLength(raw) <= LIMITS.bytes, "json_limit");
  const s =
    typeof raw === "string"
      ? raw
      : new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
  let i = 0,
    nodes = 0;
  const ws = () => {
    while (/[\t\r\n ]/.test(s[i] ?? "x")) i++;
  };
  const string = (): string => {
    const start = i++;
    while (i < s.length) {
      if (s[i] === "\\") {
        i += 2;
        continue;
      }
      if (s[i++] === '"') {
        const v = JSON.parse(s.slice(start, i));
        need(v.isWellFormed(), "invalid_unicode");
        return v;
      }
    }
    throw new Error("invalid_json");
  };
  const value = (depth: number): any => {
    need(depth <= LIMITS.depth && ++nodes <= LIMITS.nodes, "json_limit");
    ws();
    if (s[i] === '"') return string();
    if (s[i] === "{") {
      i++;
      const o = Object.create(null);
      ws();
      if (s[i] === "}") {
        i++;
        return o;
      }
      while (true) {
        ws();
        need(s[i] === '"', "invalid_json");
        const k = string();
        ws();
        need(!Object.hasOwn(o, k), "duplicate_json_key");
        need(s[i++] === ":", "invalid_json");
        o[k] = value(depth + 1);
        ws();
        if (s[i] === "}") {
          i++;
          return o;
        }
        need(s[i++] === ",", "invalid_json");
      }
    }
    if (s[i] === "[") {
      i++;
      const a: any[] = [];
      ws();
      if (s[i] === "]") {
        i++;
        return a;
      }
      while (true) {
        a.push(value(depth + 1));
        ws();
        if (s[i] === "]") {
          i++;
          return a;
        }
        need(s[i++] === ",", "invalid_json");
      }
    }
    const token =
      /^(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/.exec(
        s.slice(i),
      );
    need(token, "invalid_json");
    i += token[0].length;
    const v = JSON.parse(token[0]);
    if (typeof v === "number") {
      need(
        Number.isFinite(v) && (allowFloats || Number.isSafeInteger(v)),
        "unsupported_number",
      );
      need(!Number.isInteger(v) || Number.isSafeInteger(v), "unsafe_integer");
    }
    return v;
  };
  const result = value(0);
  ws();
  need(i === s.length, "invalid_json");
  return snapshot(result, allowFloats);
}
