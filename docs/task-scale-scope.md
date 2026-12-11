# Task acceptance at trillion-receipt scale: scoped roadmap

Status: roadmap with an experimental Python
[status proof](../spec/task-status/0.1/spec.md). The durable service, independent
monitoring, cross-language verification and scale targets remain unimplemented.
This plan extends the [task-acceptance/0.1 working draft](../spec/task-acceptance/0.1/spec.md)
without changing its signed records or redefining `verify_exchange(...).accepted`.

## Goal and planning workload

Make an acceptance result portable across organizations while stating exactly
which evidence, policy, and observed history support it. Preserve offline
verification. A relying party should be able to check a task's signed records,
artifact digests, evaluator evidence when required, and its recorded status at
a named checkpoint without trusting the party that handed it the bundle.

The planning workload is **10^12 signed receipts per year across participating
deployments**, not 10^12 records in one bundle or a promise of one global service.
That is about 31,700 receipts/second averaged over 365 days. At an illustrative
2 KB per receipt, raw receipt bytes alone are about 2 PB/year; three copies are
about 6 PB before indexes, proofs, artifacts, backups, and protocol overhead.
Use a 10x burst (about 317,000 receipts/second aggregate) as a design scenario,
then replace these assumptions with traces from pilots. No current benchmark
demonstrates this capacity.

## Current boundary

- `task-acceptance/0.1` verifies supplied, bounded evidence. It checks signed
  roles and authority, caller-held agreement/delivery pins, artifact bytes,
  decision consistency, and supplied disputes and revocations.
- Its `accepted=true` means the selected recipient decision and supplied
  artifacts satisfy the profile. It does not establish complete history,
  independent time, criterion execution, or real-world completion.
- `TaskLog` is a local SQLite helper for atomic claims and retries. The CLI is
  an offline audit tool that reads artifact files into bounded memory. Neither
  is a distributed ingestion or artifact-retention service.
- Python and Node share a maintainer; independent external verification of the
  task profile is not yet established.

## Workstream 1: checkpointed task status

**Deliverable:** a versioned, detached status-proof profile and independent
reference verifier. A proof names a task, a log or transparency service, its
registration policy, a signed checkpoint, the records observed through that
checkpoint, and the proof type. It binds the state to the same agreement and
delivery hashes used by `task-acceptance/0.1`.

The reference service may partition by tenant and task and batch commitments;
the protocol must not require one worldwide sequencer. Route records for one
task through a canonical task key, while retaining issuer-chain evidence and
detecting forks across copies. Original signed bytes remain in durable storage;
the public proof can carry hashes. Independent monitors compare checkpoints
and report inconsistent views. A verifier must have a trusted service key and
an explicit acceptable-checkpoint policy.

For the reference prototype, commit an append-only event log and an authenticated
task-state map under the same signed checkpoint. The map answers a task-key query;
monitors replay the log to check that its map root is faithful. Keep proof types
versioned so another service can implement the same claims with a different
verifiable data structure.

An inclusion proof demonstrates that a record was registered. It **does not**
prove that no later dispute or revision exists. The profile therefore needs a
verifiable latest-state or complete-task-query proof at a specified checkpoint,
including a way to represent absence of a *recorded* dispute. The result must
say `observed_as_of`, identify the service and checkpoint, and state whether
coverage is sufficient under the relying party's policy. It must never claim
that an issuer submitted every event or that no event exists elsewhere.

The first draft must decide: task-key ownership, ordering versus issuer-asserted
time, maximum checkpoint age, registration deadline, delayed submissions,
cross-service evidence, monitor requirements, and what happens when the service
is unavailable. Later dispute resolution or decision supersession would require
an explicit new task profile; a 0.1 dispute cannot be silently discarded.

**Exit gate:** independent implementations reject wrong-task, stale, forked,
missing, and contradictory proofs; two independent monitors detect a split
view; the verifier reports `unknown` when coverage or freshness is insufficient.

## Workstream 2: criterion evaluator evidence

**Deliverable:** a versioned evaluator-attestation profile, separate from the
recipient's acceptance decision. A signed result binds the agreement, selected
delivery, criterion ID and description digest, artifact digests, evaluator
identity and authorization, verifier implementation digest and version, input
and environment commitments, observed result, and evidence references. Its
policy names which evaluators count for which criteria.

The verifier authenticates the evaluator and checks these bindings; an
application may also rerun deterministic checks. For a human or nondeterministic
assessment, report an attestation by that evaluator, not reproducible proof or
objective truth. `fail`, `not_checked`, unavailable evidence, and unknown
evaluator status must never become `pass`. A task may be accepted by its
recipient while independent criterion assurance is unavailable.

**Exit gate:** shared positive and negative vectors cover substitution of task,
artifact, criterion, evaluator, implementation, and policy; at least one
evaluator outside the SDK team produces evidence that both SDKs verify.

## Workstream 3: privacy, retention, and key history

**Deliverable:** a deployment profile that keeps task content and artifacts
outside public logs by default. Define encrypted artifact storage, authorized
retrieval, retention and deletion behavior, and availability reporting. A hash
alone can leak low-entropy content or allow correlation; specify when a
randomized commitment or private index is needed. Separate immutable proof
metadata from data that must be deleted or access-controlled.

Define a trusted issuer/service/evaluator key-history input, rotation and
compromise handling, and verification at an observed checkpoint. A `did:key`
authenticates a key; organizational or legal identity remains a relying-party
trust decision. Record which key and policy version were trusted for each
result. A post-quantum policy is optional and must be explicit; do not infer
its use from a receipt that happens to carry a hybrid signature.

**Exit gate:** privacy review for sensitive and low-entropy task data, key
rotation and compromise exercises, and an artifact-loss test that returns
`unavailable` rather than silently reporting acceptance assurance.

## Workstream 4: reference service and scale evidence

**Deliverable:** a replaceable ingestion and query service with stateless
verification, idempotent writes, bounded queues, per-task indexing, immutable
record storage, checkpoint generation, and monitor APIs. Keep the signed ARP
format independent of the database, queue, and cloud vendor. Define a recovery
procedure for replay, duplicate delivery, delayed disputes, shard loss, and
partial regional outage. The service must expose backpressure instead of
dropping signed events.

Publish a reproducible workload generator and results for steady rate, 10x
bursts, long-lived tasks, artifact-size distribution, adversarial inputs,
storage growth, proof generation and verification, recovery, and cost. Measure
end-to-end latency percentiles, checkpoint age, queue depth, proof size, false
acceptance under fault injection, and cost per million records. Set numeric
service-level targets from pilot traces before claiming production capacity.
Do not extrapolate a local `verify_exchange` benchmark into service throughput.

**Exit gate:** repeatable per-shard load and failure results, a documented
aggregate capacity model, an independent operator replaying the tests, and
no claim of trillion-scale operation until measured deployments support it.

## Delivery sequence and decisions

| Stage | Output | Gate to proceed | Planning estimate* |
|---|---|---|---|
| 0. Claims and workload | Assurance matrix, threat-model update, pilot traces or a declared synthetic proxy, service-level targets | Reviewers agree on the exact meaning of every result and on the planning workload | 2–4 weeks |
| 1. Proof drafts | Status and evaluator profiles, trust-policy inputs, vectors | Cross-language verification of positive and adversarial cases | 6–10 weeks |
| 2. Reference system | Sharded service, proof producer, independent monitor, artifact/retention profile | Fault injection and privacy review pass | 8–16 weeks |
| 3. External pilot | Outside verifier/operator, published benchmarks and limits | Independently reproduced results at target workload | 8–16 weeks |

*Estimates overlap and assume a small dedicated team: one protocol/security
lead, two backend engineers, one SDK/interop engineer, and part-time privacy
and operations reviewers. Procurement, independent operator availability, and
pilot data may extend the schedule. A prototype could arrive in months;
credible production claims need an external pilot and measured operations.

The initial API should expose separate fields for supplied-record validity,
recipient acceptance, evaluator assurance, observed status, checkpoint time,
coverage, and relying-party policy. Keep `verify_exchange`'s 0.1 result intact;
offer a new verifier that composes it with optional, detached status and
evaluator proofs. Existing 0.1 records and vectors must keep verifying unchanged.
If a proof is missing, stale, or from an untrusted service, return `unknown` for
that assurance instead of upgrading `accepted=true` into a finality claim.

## Deliberate exclusions

This scope does not put artifact bytes on a public log, require a global
blockchain, claim global nonrevocation, establish legal identity, automatically
prove real-world task completion, or award task-profile conformance badges.
It does not replace the current ARP JSON envelope with COSE. An optional
transparency adapter can use the inclusion and consistency ideas in
[RFC 9162](https://www.rfc-editor.org/rfc/rfc9162.html) and the
[SCITT architecture](https://www.rfc-editor.org/rfc/rfc9943.html) with
[COSE receipts](https://www.rfc-editor.org/rfc/rfc9942.html); those sources
do not remove the need for task-specific latest-state and coverage rules.
