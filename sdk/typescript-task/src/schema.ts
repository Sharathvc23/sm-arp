import { readFileSync } from "node:fs";
import { Ajv2020 } from "ajv/dist/2020.js";
import { instant } from "@stellarminds/sm-arp";
// Profile schemas assert `format: date-time` with the core SDK's RFC 3339
// reader, so a profile time the core would refuse is refused here as well.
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
export const profileSchema = ajv.compile<any>(read("task-acceptance-0.1.json"));
export const foreignSchema = ajv.compile<any>(
  read("agent-receipts-upstream.json"),
);
