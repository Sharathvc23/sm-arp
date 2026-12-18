import { mkdtempSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
const temp = mkdtempSync(join(tmpdir(), "sm-arp-task-package-"));
function run(command, args, cwd) {
  const r = spawnSync(command, args, { cwd, encoding: "utf8" });
  if (r.status !== 0) throw new Error(r.stderr || r.stdout);
  return r.stdout;
}
try {
  const pack = (dir) =>
    Object.values(
      JSON.parse(
        run(
          "npm",
          ["pack", "--json", "--pack-destination", temp],
          new URL(dir, import.meta.url),
        ),
      ),
    )[0];
  // The task package is installed from its tarball next to the core tarball,
  // so the check uses no workspace link and no file from the checkout.
  const core = pack("../../typescript/"),
    task = pack("../");
  writeFileSync(
    join(temp, "package.json"),
    JSON.stringify({ type: "module", private: true }),
  );
  run(
    "npm",
    [
      "install",
      "--ignore-scripts",
      "--no-audit",
      join(temp, core.filename),
      join(temp, task.filename),
    ],
    temp,
  );
  writeFileSync(
    join(temp, "fixture.json"),
    readFileSync(
      new URL(
        "../../../vectors/task-acceptance/0.1/accepted.json",
        import.meta.url,
      ),
    ),
  );
  writeFileSync(
    join(temp, "evaluator.json"),
    readFileSync(
      new URL(
        "../../../vectors/task-evaluation/0.1/python-signed.json",
        import.meta.url,
      ),
    ),
  );
  writeFileSync(
    join(temp, "status.json"),
    readFileSync(
      new URL(
        "../../../vectors/task-status/0.1/python-signed.json",
        import.meta.url,
      ),
    ),
  );
  writeFileSync(
    join(temp, "smoke.mjs"),
    `import {Identity} from '@stellarminds/sm-arp';
import {verifyExchange,verifyEvaluations,verifyTaskStatus,auditAndWitnessStatus} from '@stellarminds/sm-arp-task';
import {readFileSync} from 'node:fs';
const v=JSON.parse(readFileSync('fixture.json'));
const c={...v.context,artifacts:new Map(Object.entries(v.context.artifacts).map(([k,v])=>[k,Buffer.from(v,'base64')]))};
if(!verifyExchange(v.bundle,c).accepted) throw new Error('installed SDK failed');
const e=JSON.parse(readFileSync('evaluator.json'));
const selected=e.cases.find(x=>x.id==='pass');
const result=verifyEvaluations(v.bundle,selected.evaluations,e.policy,{...c,trusted_policy_digest:e.trusted_policy_digest,checked_at:new Date(e.checked_at),max_age_seconds:e.max_age_seconds});
if(!result.ok||result.assurance!=='attested_pass') throw new Error('installed evaluator failed');
const s=JSON.parse(readFileSync('status.json'));
const proof=s.cases.find(x=>x.id==='accepted').proof;
const status=verifyTaskStatus(v.bundle,proof,{...c,trusted_log_did:s.log_id,trusted_monitors:[s.monitor_id],checked_at:new Date(s.checked_at),max_checkpoint_age_seconds:s.max_checkpoint_age_seconds});
if(!status.proof_valid||!status.accepted_as_of||status.coverage!=='monitored_task_bundles') throw new Error('installed status verifier failed');
const witness=auditAndWitnessStatus(s.historical_events,s.historical_checkpoint,{trusted_log_did:s.log_id,monitor:new Identity(Buffer.alloc(32,'m'))});
if(witness.signature!==s.historical_monitor.signature) throw new Error('installed monitor replay failed');
`,
  );
  run(process.execPath, ["smoke.mjs"], temp);
  console.log(
    "Installed npm packages verified the Python exchange, evaluator, and status proof outside the checkout.",
  );
} finally {
  rmSync(temp, { recursive: true, force: true });
}
