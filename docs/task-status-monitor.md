# Task status monitor reference operation

The Python reference monitor reads signed task-status checkpoints and
checkpoint-pinned event pages, replays the registered history, and stores its
own verified history before signing `arp.task-status-monitor/0.1`. Its database
and signing key must be controlled separately from the producer. Two processes
under one administrator do not establish independent operation. No external
independent operator is part of this release.
The [external operator handoff](task-status-external-operator.md) defines the
separation and acceptance drill for an independently run deployment.

Install the wheel, create a producer database with `SqliteTaskStatusLog`,
register a bundle, and call `checkpoint()` or `prove()`. Keep a random feed
token and a monitor Ed25519 seed in separate files with mode `0600`. The seed
is 32 raw bytes or 64 hex digits. Keep the monitor seed outside the producer's
database, backups and host.

```sh
arp-status feed --db producer.sqlite --log-did 'did:key:...' --token-file feed.token
arp-status monitor --db monitor.sqlite --log-did 'did:key:...' \
  --seed-file monitor.seed --feed-url http://127.0.0.1:8765 \
  --token-file feed.token
```

The feed binds only to loopback. Use TLS termination or a private tunnel for
remote access. The client refuses redirects, so the URL it is given must be the
final one; a redirect would otherwise carry its token to another address.
The producer must issue a checkpoint (`checkpoint()` or `prove()`) within the
monitor's `--max-age-seconds`, or the monitor reports `stale_checkpoint`; no
command in this release does that on a schedule. The SQLite producer refuses a
checkpoint dated more than five minutes ahead of its clock. `arp-status monitor` also accepts `--interval-seconds`,
`--max-age-seconds`, `--peer-url`, `--peer-token-file`, and `--require-peer`.
The last option withholds a new attestation until an authenticated peer's
separately held checkpoint has been compared. The peer's checkpoint is not
checked for age: a peer that stopped syncing compares as consistent up to the
size it holds, so alert on the peer's own health as well. Serve a monitor's held database
with `arp-status peer-feed`. Peer URLs outside loopback require HTTPS. Feed
tokens authorize transport; relying parties pin log and monitor DIDs themselves.

The command prints the signed attestation and health JSON. `syncing` means a
verified checkpoint awaits an attestation; `healthy` means an attestation was
stored; `degraded` means the latest sync could not attest; and `forked` is
sticky. Preserve a forked database and export `TaskStatusMonitor.conflicts()`
before review. `arp-status verify-conflict --log-did 'did:key:...' --file
conflict.json` checks evidence offline. There is no automatic reset.

## Private publication and recovery

An external operator can add `--publish-dir /private/monitor-export` to the
`monitor` command. After each signed checkpoint, the worker exports a
[publication envelope](../spec/task-status-publication/0.1/spec.md) containing
the signed checkpoint and attestation. It also exports retained fork evidence
under `/private/monitor-export/conflicts/`. The directory is owned by the
operator and must have mode `0700`; files have mode `0600`. The export needs a
POSIX system and reports `publication_requires_posix` elsewhere. Existing files are
never overwritten. A conflicting file or failed export makes the worker exit
nonzero, so its service manager can alert. `healthy` refers to the stored
attestation; check the command's publication result before treating the
artifact as delivered.

After a process crash or transport outage, reconcile the stored database to
that directory without fetching or signing a new checkpoint:

```sh
arp-status publish --db monitor.sqlite --log-did 'did:key:...' \
  --seed-file monitor.seed --out-dir /private/monitor-export
arp-status verify-publication --log-did 'did:key:...' \
  --monitor-did 'did:key:...' --file /private/monitor-export/CHECKPOINT_DIGEST.json
```

The second command requires caller-held log and monitor DIDs. The operator
chooses a protected distribution channel for the file; this reference does
not expose the private directory as a public website. A supervising service
should restart the worker, alert on nonzero exit or `degraded`/`forked` status,
back up its SQLite database and seed under its own administration, and retain
fork evidence for review. Use SQLite's online backup API for a running WAL
database; copying only the main `.sqlite` file may lose committed state. Test
a restore with `TaskStatusMonitor.audit_storage()` while the worker is stopped.
The audit checks every retained checkpoint against the event history it claims,
including checkpoints older than the latest one.
Running the one-shot command from a supervisor or scheduler makes a nonzero
sync/export result directly alertable. Also alert if no successful run arrives
within the relying party's freshness window. The CLI uses a private seed file.
Operators using a
hardware or hosted signer can inject a `Signer` through the Python API; key
rotation and external key management need an explicit deployment policy.

The worker rejects gaps, malformed events, changed page bindings, invalid log
signatures, bad roots or map projections, stale/future checkpoints, and history
regressions. It recomputes the full Merkle tree and task map on every sync;
this reference is not an optimized large-scale service. A signed
`register_with_ack(bundle, inclusion_deadline=...)` promise binds a bundle
digest to an index. `verify_registration_challenge` proves a different signed
event at that index (`conflict`), or a checkpoint the operator dated after the
deadline that still stops short of the index (`deadline_missed`). Feed silence,
or a short checkpoint dated at or before the deadline, remains unresolved
without separate availability/time evidence.

The feed exposes agreement and record digests. These can correlate parties or
reveal low-entropy content. Restrict access, token distribution, logs and
backups; assess retention before sharing conflict evidence. The monitor checks
registered event-to-map history, not every historical bundle signature or
whether every party submitted a record. Relying parties set their own
freshness and trusted-monitor threshold.
