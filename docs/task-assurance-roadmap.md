# Task assurance roadmap

Status: roadmap with experimental Python/Node
[status proof](../spec/task-status/0.1/spec.md) verification, a local SQLite
reference producer and a [durable Python monitor](task-status-monitor.md).
The distributed service and independently operated monitors remain unimplemented.
This plan extends the [task-acceptance/0.1 working draft](../spec/task-acceptance/0.1/spec.md)
without changing its signed records or redefining `verify_exchange(...).accepted`.

## Goal

Make an acceptance result portable across organizations while stating exactly
which evidence, policy, and observed history support it. Preserve offline
verification. A relying party should be able to check a task's signed records,
artifact digests, evaluator evidence when required, and its recorded status at
a named checkpoint without trusting the party that handed it the bundle.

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

The experimental Python producer and Python/Node verifiers now share frozen
positive and adversarial cases. Node can replay and attest the presented log.
Python's SQLite producer retains bundles, events and checkpoints, with atomic
registration and restart recovery. A Python monitor persists verified history,
attests checkpoints and compares peer-held branches. The producer can sign an
index/deadline acknowledgment; an offline challenge can prove a conflicting
event. Replicated operation, independent deployment and cross-deployment
validation remain open.
The [monitor scope](task-status-monitor-scope.md) defines the feed, durable
worker, peer comparison, omission challenge, and acceptance gates.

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

The experimental Python and Node [task-evaluation/0.1 profile](../spec/task-evaluation/0.1/spec.md)
implements the signed claim and caller-pinned policy boundary. Both SDKs share
frozen verification cases, but external evaluator validation remains to be done.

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

## Workstream 4: reference service and operations

**Deliverable:** a replaceable ingestion and query service with stateless
verification, idempotent writes, bounded queues, per-task indexing, immutable
record storage, checkpoint generation, and monitor APIs. Keep the signed ARP
format independent of the database, queue, and cloud vendor. Define a recovery
procedure for replay, duplicate delivery, delayed disputes, shard loss, and
partial regional outage. The service must expose backpressure instead of
dropping signed events.

Test steady and burst traffic, long-lived tasks, adversarial inputs, recovery,
artifact availability, and storage growth. Measure checkpoint age, queue depth,
proof size, verification latency and failure behavior. Keep deployment targets
and workload assumptions in the internal test plan.

**Exit gate:** repeatable failure and recovery results, an independent operator
replaying the tests, and a documented operational envelope.

## Delivery sequence and decisions

| Stage | Output | Gate to proceed |
|---|---|---|
| 0. Claims | Assurance matrix and threat-model update | Reviewers agree on the exact meaning of every result |
| 1. Proofs | Status and evaluator profiles, trust-policy inputs, vectors | Independent verification of positive and adversarial cases |
| 2. Reference system | Durable service, proof producer, independent monitor, artifact and retention profile | Fault injection and privacy review pass |
| 3. External pilot | Outside verifier and operator | Independently reproduced results and documented limits |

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
