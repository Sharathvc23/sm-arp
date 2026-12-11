# Task status proof 0.1

Status: experimental Python in-memory and SQLite producers, a durable Python
monitor reference, and Python/Node verifiers. This detached proof composes
with [task-acceptance/0.1](../../task-acceptance/0.1/spec.md). It describes the
latest **registered task bundle at one checkpoint**. It does not establish
global task finality, complete submission by all parties, real-world task
completion, or service throughput. The Node SDK can independently replay and
attest a presented log; no external monitor has yet implemented this draft.

## Trust and result

The relying party supplies an agreement hash, delivery hash, artifact bytes,
trusted log `did:key`, trusted monitor `did:key` values, monitor threshold and
freshness policy. The proof does not enroll its own keys. The verifier first
runs `verify_exchange` under the classical Ed25519 policy, then verifies the
detached proof. Missing or invalid task evidence produces `proof_valid=false`.
A valid operator checkpoint with fewer trusted monitors than required gives
`proof_valid=true`, `accepted_as_of=null`, `state=unknown`, and
`coverage=operator_only`. With the threshold met, `accepted_as_of` and `state`
are the base exchange result for the bundle in the checkpoint map, with
`coverage=monitored_task_bundles`. `observed_as_of` is the operator's signed
timestamp, not an independent clock reading. A valid older proof remains a
historical result even after a newer dispute is registered.

The monitor replays the event log and verifies that the task map is its exact
projection. This check depends on the operator publishing every event it has
accepted, the monitor's independent operation, and the relying party's trusted
monitor list. The Python reference monitor can compare peer-held checkpoints
and retain offline-verifiable [conflict evidence](../../task-status-conflict/0.1/spec.md).
A separately operated peer is needed to observe a split view. A signed
[registration acknowledgment](../../task-status-registration/0.1/spec.md)
can show a conflicting event at its promised index; it cannot prove omission
from feed silence. An application must apply its
own checkpoint freshness and trust policy before acting.

## Wire objects

All objects use RFC 8785 canonical JSON, lowercase `sha256:` plus 64 hex digits,
and strict RFC 3339 timestamps. The bounded JSON parser limits each bundle or
proof to 1 MiB, depth 24 and 20,000 nodes. Unknown object members are refused
for checkpoints, proofs, events and monitor attestations.

Each event is `{agreement, bundle_digest, record_digests, event_index}`. The
agreement is the task agreement's `chain_link`. `bundle_digest` is SHA-256 of
the canonical **entire** exchange bundle, including detached witness evidence,
grants and foreign evidence. `record_digests` is the sorted, unique list of
SHA-256 digests of the canonical agreement, deliveries, decisions and disputes,
including detached witness evidence. `event_index` is zero based. A later event
for the same agreement MUST include every task-record digest from the previous
event. Exact duplicate bundles are idempotent. The producer validates each
bundle with `verify_exchange` before registration, but does not check artifact
bytes, caller pins, or records outside the submitted bundle. This policy is
`validated-task-bundle/0.1`.

The checkpoint is a JSON object with exactly `format`, `log_id`, `policy`,
`tree_size`, `log_root`, `map_size`, `map_root`, `observed_at`, and `signature`.
Its format is `arp.task-status-checkpoint/0.1`. The event tree contains events
in append order. The task map contains the last event for each agreement,
sorted by agreement hash. Both are committed under one checkpoint. `tree_size`
and `map_size` are positive. A Merkle leaf is
`SHA256(0x00 || canonical_object)`; an internal node is
`SHA256(0x01 || left_hash || right_hash)`, using the RFC 9162 largest-power-of-two
split. Checkpoint `signature` is base64 Ed25519 over
`"ARP task status checkpoint 0.1\0" || canonical(checkpoint_without_signature)`.

A proof has exactly `format`, `checkpoint`, `view`, `event_path`, `map_index`,
`map_path`, and `monitors`. Its format is `arp.task-status-proof/0.1`. `view` is
the latest event for the agreement under the checkpoint's map. `event_path`
proves this event was appended at `event_index`; `map_path` proves it occupies
`map_index` in the map. Each path is a bottom-up array of `sha256:` sibling
hashes; the verifier checks index, size, shape and root. The bundle must match
the view's agreement, full bundle digest and record-digest list.

A monitor attestation has exactly `format`, `checkpoint_digest`,
`monitor_did`, and `signature`. Its format is `arp.task-status-monitor/0.1`.
`checkpoint_digest` hashes the entire canonical signed checkpoint. The
signature is base64 Ed25519 over
`"ARP task status monitor 0.1\0" || canonical(attestation_without_signature)`.
Repeated monitor identities do not count twice. Only caller-trusted identities
count toward the threshold, and the log's own key never does, even when a caller
lists it as a monitor. A monitor replay under the log's key is refused
(`monitor_is_log`). A checkpoint or monitor signature is accepted in one
spelling only, the canonical padded base64 of its 64 bytes. The reference verifier limits a proof to 16
attestations and an inclusion path to 64 hashes.

## Registration and monitoring rules

The Python SQLite reference producer persists canonical complete bundles, events,
latest-task pointers and signed checkpoints in one transactionally updated file.
It serializes competing registrations, audits stored commitments on open, and
refuses checkpoint time regression. A crash cannot leave a committed event without
its latest pointer. This local durability does not establish that an operator
published every submission, maintained all historical copies, or served one
consistent view to every monitor. A monitor must retain its prior checkpoint
outside the producer database to detect a rewritten prefix.

1. Validate the supplied task bundle as a coherent 0.1 exchange. A producer
   MUST refuse invalid records and omission of any previously registered task
   record for that agreement.
2. Append one event, update that agreement's latest map entry, and sign a
   checkpoint over both roots. Registration order is event order; receipt
   `issued_at` and checkpoint `observed_at` are signer assertions.
3. A monitor MUST verify the checkpoint's trusted log signature, receive all
   events through `tree_size`, check consecutive indices and per-task monotonic
   record sets, and recompute both roots before signing its attestation. When
   it has a previously trusted checkpoint, it MUST require its complete log
   and map projection to match the new event stream's prefix. It MUST reject
   tree-size or observed-time regression.
4. A relying party MUST verify the full selected exchange and caller-held pins,
   checkpoint signature, view binding, both inclusion paths and monitor
   threshold. It SHOULD enforce a maximum checkpoint age using a trusted local
   clock. Checkpoint timestamps more than five minutes in the future are
   refused when a check time is supplied. Times are compared to the
   microsecond; further fractional digits are ignored. An inclusion path
   longer than its tree is deep fails, as in RFC 9162.

The proof cannot cover grant revocations outside the submitted bundle, lost
artifact bytes, evaluator execution, organization identity, or records sent
to another log. The monitor verifies the event-to-map projection, not the
signatures of every historical bundle. Key rotation, optimized consistency
proofs, broad gossip, sharding, retention, privacy review, service failure
behavior and independent deployments
remain [roadmap work](../../../docs/task-assurance-roadmap.md).
