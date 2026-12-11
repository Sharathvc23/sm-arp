# Independent task-status monitor scope

Status: reference implementation and remaining deployment gates for the
experimental [task-status/0.1 proof](../spec/task-status/0.1/spec.md).
The [operations guide](task-status-monitor.md) describes the runnable feed and
worker. This scope does not change the signed task records, checkpoint, proof
or monitor-attestation formats.

## Claim and trust boundary

A monitor may sign the existing `arp.task-status-monitor/0.1` attestation only
after it has independently verified a log operator's signed checkpoint, every
event in the covered sequence, the event-tree root, the latest-task map root,
and continuity with its own previously accepted checkpoint. The attestation
binds only the signed checkpoint digest. It does not carry the monitor's audit
history, observation time, or a claim that all parties submitted their records.

The monitor runs under a key, storage, administration and deployment boundary
separate from the producer. The relying party enrolls log and monitor identities
outside the proof and applies its own freshness and monitor-threshold policy.
A second process sharing the producer's database or signing key does not add an
independent trust boundary. The existing Python and Node replay functions are
cryptographic building blocks, not an operated monitor.

The operator may withhold events, serve different signed checkpoints to
different clients, become unavailable, or sign an incorrect map projection.
The monitor can detect a bad projection among events it receives and a rewrite
of a prefix it already holds. Comparing checkpoints across independent
monitors is required to detect a split view served to different audiences.

## Operator feed needed by the monitor

The Python reference has a read-only, versioned feed that serves canonical event objects and the
already signed checkpoint. Its transport can change without changing the
task-status wire objects. The first implementation should expose:

| Operation | Required behavior |
|---|---|
| Fetch latest checkpoint | Return the complete signed checkpoint and its canonical digest. |
| Fetch checkpoint by digest | Return the immutable signed object or an explicit unavailable result. |
| Fetch event range | Accept a checkpoint digest, `start` index and bounded `limit`; return consecutive events within that checkpoint's `tree_size`, with an unambiguous next index. |

Every page is tied to the requested checkpoint digest and has an exact index
range. The monitor rejects gaps, duplicates with different bytes, out-of-range
events, malformed objects, and a page that changes during retrieval. It checks
the final signed roots itself; TLS or a server response hash is not a substitute
for that check. Feed authorization and retention must account for the fact that
agreement and record digests can reveal relationships or low-entropy content.
The monitor does not need the complete stored bundles to check the 0.1
event-to-map projection. It must not claim to have reverified historical bundle
signatures unless a separate audit profile and evidence source are added.

The SQLite reference producer currently has `events()` and `checkpoint()` as
local methods. The feed is a new adapter over a stable database snapshot, with
bounded pages and explicit backpressure. Serving a live sequence piecemeal
without pinning a checkpoint would allow mixed snapshots.

## Monitor state and replay

Persist state under the trusted log DID in storage controlled by the monitor:

- The last accepted signed checkpoint bytes and digest, tree size, observed
  time, event-tree frontier or equivalent incremental commitment, and the
  latest-task map projection.
- Event bytes or a sufficient independently retained commitment history to
  compare prefixes and explain a conflict after restart.
- An audit journal, issued attestations, and any conflict evidence. Keep the
  monitor signing key outside the producer's storage and key-management path.

For each candidate checkpoint, the worker must:

1. Validate its exact shape, log DID, registration policy, signature, and a
   configured local-clock policy. An operator's `observed_at` remains an
   assertion. Reject tree-size or observed-time regression relative to the
   monitor's held checkpoint.
2. Read the exact missing event range. Check consecutive indices, event shape,
   sorted unique record digests, and per-task record-set monotonicity. Extend
   the held event commitment and latest-task map. A checkpoint at the same tree
   size requires no new events but must match both held roots.
3. Recompute and compare `log_root`, `map_size`, and `map_root`. Preserve the
   prior checkpoint so a later branch can be compared with it.
4. Commit the verified state durably **before** signing or publishing the
   existing monitor attestation. If signing or publication fails, retry from
   the committed state without accepting a different branch. Never advance
   stored state because a page was fetched but not fully verified.

An initial import replays from index zero. Resume after restart begins from the
durably committed index and can verify a repeated page without changing state.
The worker exposes `syncing`, `healthy`, `degraded`, and `forked` health states
with a reason and last verified checkpoint. Invalid input, missing pages,
timeouts, stale checkpoints, or unavailable signing result in no new
attestation. A `forked` state is sticky until an operator reviews and retains
the evidence; automatic reset would erase the monitor's memory of a branch.

## Checkpoint comparison and conflict evidence

The monitor exchanges signed checkpoints with at least one separately operated
peer through an authenticated, allowlisted channel. It verifies every received
operator signature. For one log DID:

- At the same tree size, different `log_root` or `map_root` values are a
  conflict. Different signatures or `observed_at` values alone are not.
- At different sizes, compare the smaller event-tree root with the larger
  tree's prefix. A verified [RFC 9162 consistency proof](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1.4)
  can establish append-only consistency with a bounded witness; an independently
  retained event prefix can also do so. The latest-task map is checked through
  event replay, since ordinary updates change its root.
- If a consistency proof or matching prefix cannot be obtained, mark the peer
  comparison unresolved. Do not label a larger checkpoint a fork solely because
  its root differs. Withhold a new attestation if the deployment policy requires
  completed peer comparison before signing.

Persist the two signed checkpoints and the mismatching prefix/proof in a
versioned conflict artifact that another verifier can check offline. Define
that artifact separately from the existing 0.1 attestation, which has no
fields for conflict evidence. Peer exchange and conflict artifacts need a
privacy review before public distribution.

## Withheld submissions are a separate check

A monitor cannot infer an event that the operator never exposed. The current
`register_bundle` result is an unsigned index, so a submitter also lacks a
portable promise that its bundle will appear. To make omission challengeable,
add an operator-signed registration acknowledgment binding log DID, bundle
digest, assigned event index, and an inclusion deadline. The submitter retains
it independently. A later checkpoint with a different event at that index and
an inclusion proof can demonstrate a conflicting commitment. A checkpoint
that has not reached the promised index, or an operator that refuses the
event range, requires separate time and availability evidence; silence alone
is not a cryptographic omission proof. Define the acknowledgment, deadline,
and monitor-observed time policy as a new profile; do not silently expand the
meaning of `arp.task-status-monitor/0.1`.

## Build sequence and acceptance gates

1. **Feed and fixture:** implement checkpoint-pinned, bounded event pages over
   the SQLite producer. Freeze a cross-language fixture with page gaps, replay,
   altered bytes, and changed checkpoint digests. Gate: no mixed snapshot or
   unbounded response can produce an attestation.
2. **Durable worker:** run the monitor with its own key and database. Reuse the
   Python or Node replay rules, then persist incremental state and attestation
   history. Gate: restart and failures at each fetch, commit, sign, and publish
   boundary never lose a held checkpoint or sign an unverified view.
3. **Peer comparison:** implement signed checkpoint exchange, consistency
   checks, and offline-verifiable conflict artifacts. Gate: two independent
   monitors detect an injected same-size fork and a non-prefix larger branch,
   while accepting a valid append-only extension.
4. **Independent deployment (open):** have an operator outside the producer's
   administration run a monitor with separately enrolled keys and storage.
   Gate: a relying party verifies its attestation under caller-held policy,
   observes `unknown` when the threshold or freshness fails, and reproduces
   the fork test from retained evidence.
5. **Inclusion challenge:** add the signed registration acknowledgment and
   deadline rules. Gate: a conflicting event at an acknowledged index yields
   portable evidence; an unavailable feed is reported as an availability
   failure, and an unacknowledged submission does not become an omission claim.

The first four steps establish monitored **registered** history under a
specific log and checkpoint. The fifth adds evidence about a promised
submission. Neither changes the base recipient-acceptance result or proves
task completion in the world.
