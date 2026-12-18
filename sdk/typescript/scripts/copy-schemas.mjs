import { cpSync, mkdirSync, rmSync } from "node:fs";
// The core package carries the receipt schemas only. Task profile schemas
// ship with @stellarminds/sm-arp-task.
const schemas = new URL("../schemas", import.meta.url);
rmSync(schemas, { recursive: true, force: true });
mkdirSync(schemas, { recursive: true });
for (const [source, target] of [
  ["schema/arp", "schemas/arp"],
  ["LICENSE", "LICENSE"],
])
  cpSync(
    new URL(`../../../${source}`, import.meta.url),
    new URL(`../${target}`, import.meta.url),
    { recursive: true },
  );
