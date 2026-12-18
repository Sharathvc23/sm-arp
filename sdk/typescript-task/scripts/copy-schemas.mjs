import { cpSync, mkdirSync, rmSync } from "node:fs";
const schemas = new URL("../schemas", import.meta.url);
rmSync(schemas, { recursive: true, force: true });
mkdirSync(schemas, { recursive: true });
for (const [source, target] of [
  ["packages/sm-arp-task/sm_arp_task/schemas", "schemas"],
  ["LICENSE", "LICENSE"],
])
  cpSync(
    new URL(`../../../${source}`, import.meta.url),
    new URL(`../${target}`, import.meta.url),
    { recursive: true },
  );
