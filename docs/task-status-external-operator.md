# External task-status monitor handoff

This runbook is for an organization operating a task-status monitor outside
the log producer's administration. The software supplies verification and
private evidence export. The organization supplies the independent account,
staff, key custody, storage, clock, monitoring and distribution channel.

## Separation and enrollment

1. The operator installs reviewed `sm-arp` and `sm-arp-task` wheels in its own environment and
   creates a monitor signing key there. The producer must not have access to
   that key, the monitor database, backups, deployment credentials or incident
   controls. The reference CLI accepts a private seed file; an operator using
   a hardware or hosted signer injects a `Signer` through the Python API.
2. The operator pins the log DID from an independently checked enrollment
   record. It obtains a read-only feed token and HTTPS or private-tunnel URL.
   The producer serves only checkpoint and event pages. The feed token must
   not give write access to producer storage or signing operations.
3. The operator enrolls a peer endpoint and its owner independently of the
   producer. `--require-peer` blocks a new attestation until comparison
   completes. A producer-controlled mirror cannot establish peer diversity.
4. Relying parties separately pin the log DID, external monitor DID, checkpoint
   freshness window and monitor threshold. The monitor's publication envelope
   cannot enroll its own identities.

## Run and publish

Use the [monitor command](task-status-monitor.md) with `--publish-dir` pointing
to private, operator-owned storage. Run the one-shot command from a scheduler
or supervisor so each nonzero result is visible. Alert on `degraded`, `forked`,
failed export, and absence of a successful run within the chosen freshness
window. Keep the worker's local clock synchronized; checkpoint `observed_at` is
still an operator assertion, and the 0.1 attestation contains no independent
observation time.

The export directory is mode `0700`, with immutable mode `0600` files. A file
contains a signed checkpoint and a signed monitor attestation bound to it.
Deliver a copy through an authenticated channel chosen by the operator.
Recipients use `arp-status verify-publication` with independently trusted DIDs,
then attach the attestation to the matching task-status proof. The reference
CLI does not expose the private directory on a public network.

After a crash, run `arp-status publish` against the retained monitor database
and export directory. It reconciles files idempotently and refuses conflicting
existing content. Back up a running SQLite WAL database through SQLite's
online backup API; test restore with `TaskStatusMonitor.audit_storage()` before
restarting the worker. Keep the signing key and backup under the operator's
own custody. Key rotation creates a new DID and requires fresh relying-party
enrollment; it must not silently inherit trust from the previous DID.

## Incident and acceptance drill

Before relying parties count this monitor, the operator and producer jointly
run an isolated drill covering a valid append-only extension, a same-size
fork, a differing-size prefix conflict, a malformed page, stale checkpoint,
feed outage, restart after signing but before export, and restore from backup.
The operator should retain the fork evidence under `conflicts/` and verify it
offline with `arp-status verify-conflict`. A forked worker must remain stopped
for review; do not delete its database to clear the state.

The handoff is complete when the operator can run and recover the service
without producer administration, a relying party verifies its publication
under caller-held identities, and the fork drill produces portable evidence.
The publication, conflict and registration checks are Python only in this
release; both SDKs verify the attestation once it is attached to a
task-status proof. Existing 0.1 attestations remain historical signatures
after a fork; the format has no revocation field. The operator must notify
relying parties of an incident through its chosen channel, and live decisions
must apply a current health and freshness policy.

The monitor verifies registered event-to-map history. It cannot prove that
every party submitted a record, that the producer stayed available, or that
an event is absent from another log. The feed and fork evidence contain
correlatable digests; restrict their distribution and retention accordingly.
