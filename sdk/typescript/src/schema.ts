import { readFileSync } from "node:fs";
import { Ajv2020 } from "ajv/dist/2020.js";
import { need } from "./json.js";
export function instant(s: unknown): number {
  need(
    typeof s === "string" &&
      /^[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:[Zz]|[+-][0-9]{2}:[0-9]{2})$/.test(
        s,
      ) &&
      !/[\r\n]/.test(s),
    "invalid_time",
  );
  const [year, month, day, hour, minute, second] = s
    .slice(0, 19)
    .split(/[-Tt:]/)
    .map(Number);
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  need(
    year >= 1 &&
      month >= 1 &&
      month <= 12 &&
      day >= 1 &&
      day <= days[month - 1] &&
      hour < 24 &&
      minute < 60 &&
      second < 60,
    "invalid_time",
  );
  if (!/[Zz]$/.test(s))
    need(
      Number(s.slice(-5, -3)) < 24 && Number(s.slice(-2)) < 60,
      "invalid_time",
    );
  const n = Date.parse(s);
  need(
    Number.isFinite(n) &&
      new Date(n).getUTCFullYear() >= 1 &&
      new Date(n).getUTCFullYear() <= 9999,
    "invalid_time",
  );
  return n;
}
const ajv = new Ajv2020({
  strict: false,
  allErrors: false,
  ownProperties: true,
});
ajv.addFormat("date-time", (s: string) => {
  try {
    instant(s);
    return true;
  } catch {
    return false;
  }
});
const read = (name: string) =>
  JSON.parse(
    readFileSync(new URL(`../schemas/${name}`, import.meta.url), "utf8"),
  );
// The base receipt schema marks a grant's `grant_expires_at` with
// `format: date-time`. The reference verifier reads that as an annotation: a
// grant is a well-formed receipt whatever the text, and the authority check
// refuses it when an action relies on it. Asserting the format here would make
// this SDK refuse receipts the reference verifier accepts.
const base = new Ajv2020({
  strict: false,
  allErrors: false,
  ownProperties: true,
  validateFormats: false,
});
for (const name of [
  "common",
  "action",
  "evidence",
  "jurisdiction",
  "accessibility",
])
  base.addSchema(read(`arp/0.1/${name}.schema.json`));
export const receiptSchema = base.compile<any>(
  read("arp/0.2/receipt.schema.json"),
);
export const profileSchema = ajv.compile<any>(
  read("profile/task-acceptance-0.1.json"),
);
export const foreignSchema = ajv.compile<any>(
  read("profile/agent-receipts-upstream.json"),
);

/**
 * The instant in whole microseconds, the precision the Python SDK compares at.
 * `instant` alone stops at milliseconds, so two SDKs given a bound that falls
 * between two milliseconds would otherwise answer differently.
 */
export function micros(value: unknown): bigint {
  const ms = instant(value);
  const fraction = /\.([0-9]+)/.exec(value as string)?.[1] ?? "";
  const part = Number(fraction.padEnd(6, "0").slice(0, 6));
  return BigInt(ms) * 1000n + BigInt(part % 1000);
}
/** A `Date` (millisecond precision) on the same microsecond scale. */
export function dateMicros(value: Date): bigint {
  return BigInt(value.getTime()) * 1000n;
}
export function arpTime(value: unknown): bigint {
  need(typeof value === "string" && !/[tz]/.test(value), "invalid_time");
  return micros(value);
}
