import { cpSync, mkdirSync } from "node:fs";
mkdirSync(new URL("../schemas", import.meta.url), { recursive: true });
for (const [source, target] of [
  ["sm_arp/schemas", "schemas/profile"],
  ["schema/arp", "schemas/arp"],
  ["LICENSE", "LICENSE"],
])
  cpSync(
    new URL(`../../../${source}`, import.meta.url),
    new URL(`../${target}`, import.meta.url),
    { recursive: true },
  );
