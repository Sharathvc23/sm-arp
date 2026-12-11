# Task status monitor reference operation

The Python reference monitor reads signed task-status checkpoints and
checkpoint-pinned event pages, replays the registered history, and stores its
own verified history before signing `arp.task-status-monitor/0.1`. Its database
and signing key must be controlled separately from the producer. Two processes
under one administrator do not establish independent operation. No external
independent operator is part of this release.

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
remote access. `arp-status monitor` also accepts `--interval-seconds`,
`--max-age-seconds`, `--peer-url`, `--peer-token-file`, and `--require-peer`.
The last option withholds a new attestation until an authenticated peer's
separately held checkpoint has been compared. Serve a monitor's held database
with `arp-status peer-feed`. Peer URLs outside loopback require HTTPS. Feed
tokens authorize transport; relying parties pin log and monitor DIDs themselves.

The command prints the signed attestation and health JSON. `syncing` means a
verified checkpoint awaits an attestation; `healthy` means an attestation was
stored; `degraded` means the latest sync could not attest; and `forked` is
sticky. Preserve a forked database and export `TaskStatusMonitor.conflicts()`
before review. `arp-status verify-conflict --log-did 'did:key:...' --file
conflict.json` checks evidence offline. There is no automatic reset.

The worker rejects gaps, malformed events, changed page bindings, invalid log
signatures, bad roots or map projections, stale/future checkpoints, and history
regressions. It recomputes the full Merkle tree and task map on every sync;
this reference is not an optimized large-scale service. A signed
`register_with_ack(bundle, inclusion_deadline=...)` promise binds a bundle
digest to an index. `verify_registration_challenge` proves a different signed
event at that index. Feed silence or a checkpoint below the index remains
unresolved without separate availability/time evidence.

The feed exposes agreement and record digests. These can correlate parties or
reveal low-entropy content. Restrict access, token distribution, logs and
backups; assess retention before sharing conflict evidence. The monitor checks
registered event-to-map history, not every historical bundle signature or
whether every party submitted a record. Relying parties set their own
freshness and trusted-monitor threshold.
