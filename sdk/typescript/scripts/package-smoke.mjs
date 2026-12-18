import { mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
const temp = mkdtempSync(join(tmpdir(), "sm-arp-package-"));
function run(command, args, cwd) {
  const r = spawnSync(command, args, { cwd, encoding: "utf8" });
  if (r.status !== 0) throw new Error(r.stderr || r.stdout);
  return r.stdout;
}
try {
  const pkg = Object.values(
    JSON.parse(
      run(
        "npm",
        ["pack", "--json", "--pack-destination", temp],
        new URL("../", import.meta.url),
      ),
    ),
  )[0];
  const files = pkg.files.map((f) => f.path);
  const leaked = files.filter(
    (f) =>
      f.startsWith("schemas/profile") ||
      /^dist\/(task|status|evaluator|foreign)\./.test(f) ||
      !/^(dist\/|schemas\/arp\/|LICENSE$|README\.md$|package\.json$)/.test(f),
  );
  if (leaked.length) throw new Error("core package ships " + leaked.join(", "));
  writeFileSync(
    join(temp, "package.json"),
    JSON.stringify({ type: "module", private: true }),
  );
  run(
    "npm",
    ["install", "--ignore-scripts", "--no-audit", join(temp, pkg.filename)],
    temp,
  );
  const installed = readdirSync(join(temp, "node_modules", "@stellarminds"));
  if (installed.join() !== "sm-arp")
    throw new Error("core package pulled in " + installed.join(", "));
  writeFileSync(
    join(temp, "smoke.mjs"),
    `import * as arp from '@stellarminds/sm-arp';
const a=new arp.Identity(), b=new arp.Identity();
const r=arp.issueReceipt(a,{principal_did:a.did,action:{category:'message_sent',human_summary:'Sent the report',outcome:'completed',counterparty_did:b.did}});
arp.checkReceipt(r);
if(!arp.verifySignature(r)) throw new Error('installed core failed to verify');
if(!arp.corroborated(arp.witnessReceipt(b,r))) throw new Error('installed core failed to witness');
for (const name of ['verifyExchange','verifyExternal','verifyTaskStatus','verifyEvaluations'])
  if (name in arp) throw new Error('core exports task API '+name);
`,
  );
  run(process.execPath, ["smoke.mjs"], temp);
  console.log(
    "Installed core npm package issued, verified and witnessed a receipt without the task package.",
  );
} finally {
  rmSync(temp, { recursive: true, force: true });
}
