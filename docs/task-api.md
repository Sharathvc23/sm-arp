# Task receipt API

Candidate versions: Python `sm-arp-task 0.1.0rc1` (on `sm-arp 0.9.1`); Node
`@stellarminds/sm-arp-task 0.1.0-rc.1` (on `@stellarminds/sm-arp 0.9.1`). Use the
[checkout examples](../examples/README.md) until registry publication is confirmed.
The installed Python [task verifier command](task-cli.md) accepts caller-held
pins and artifact files and prints a structured verdict.

## Builders

Python functions below are exported from `sm_arp_task` (package `sm-arp-task`); receipts and identities come from `sm_arp`. Node task functions come from
`@stellarminds/sm-arp-task`; `Identity`, `issueReceipt`, `witnessReceipt`, `chainLink`
and `digest` come from `@stellarminds/sm-arp`. Builders return signed receipt objects. They validate structure and
roles; use the exchange verifier before relying on the complete evidence.

| Python | Node | Inputs beyond signer |
|---|---|---|
| `create_agreement` | `createAgreement` | `principal_did`, `provider_did`, `provider_principal_did`, `task_id`, `task_digest`, `criteria`, `grant_id`; optional `decision_did`, `deadline` |
| `record_delivery` | `recordDelivery` | Agreement; `artifacts`; optional `revision` (default 1), `previous_delivery`, `external_receipts` |
| `issue_decision` | `issueDecision` | Agreement, delivery; `decision`, `results`, `accepted_artifacts` |
| `issue_dispute` | `issueDispute` | Agreement; `target`, `evidence_digests` |
| `export_bundle` | `exportBundle` | Agreement; optional `deliveries`, `decisions`, `disputes`, `grants`, `foreign_receipts` |
| `artifact` | `artifact` | Artifact ID, raw bytes, media type → metadata with size and SHA-256 |
| `criteria_digest` | `criteriaDigest` | Criteria array → SHA-256 of canonical JSON |
| `chain_link` | `chainLink` | Signed ARP receipt → stable reference excluding detached witnesses |
| `digest` | `digest` | Raw bytes → `sha256:<hex>` |

Python builders use keyword arguments. Node uses an options object after positional
signer/agreement/delivery arguments. Common issuance options are `grant_id`,
`previous_receipt_hash`, `issued_at`; Node also exposes `receipt_id` on task builders.
`decision_did` defaults to the requester. Builders require a grant when signer and
principal differ; agreement issuance always requires one.

Criterion: `{id, description_digest, verifier, verifier_version, required}`.
Result: `{criterion_id, status, evidence_digests}`, where status is
`pass`, `fail` or `not_checked`. Decision values are `accepted`,
`partially_accepted`, `rejected`. See the [profile](../spec/task-acceptance/0.1/spec.md)
for binding and evidence requirements.

Python `Signer` exposes a `did` property and `sign(bytes) -> bytes`; Node exposes
`did` and synchronous `sign(Uint8Array) -> Uint8Array`. `Identity` supplies an
Ed25519 implementation. Production key custody remains the application's concern.

## Provider confirmation

Python: call `witness_receipt(agreement, provider, confirm=..., grants=...)`, check
its `ok` and `witness`, then call `attach_witness(agreement, witness)` and check the
return value. The confirmation callback must reflect the provider's actual decision.

Node: `witnessReceipt(provider, agreement, grantsArray, revocationsArray)` returns
a new receipt carrying the witness. Calling it is the application's confirmation
step. Existing witness evidence is preserved. Both paths authenticate the receipt
and check applicable grants before producing a witness.

## Exchange verification

`verify_exchange(bundle, **context)` / `verifyExchange(bundle, context)` accepts a
bundle object or bounded JSON text/bytes. No artifacts, keys or grants are fetched.

| Context | Python | Node |
|---|---|---|
| `expected_agreement`, `expected_delivery` | Caller-held chain-link strings | Same |
| `artifacts` | Mapping of digest to `bytes` | `ReadonlyMap<string, Uint8Array>` |
| `grants` | Mapping of receipt ID to signed grant | `ReadonlyMap<string, Receipt>` |
| `revocations` | Reusable sequence of signed withdrawals | Array of signed withdrawals |
| `now` | Timezone-aware `datetime` | Valid `Date` |
| `foreign_keys` | Mapping keyed by `(issuer, method)` | Map keyed by `keyBinding(issuer, method)` |
| `foreign_grant_resolver` | Trusted synchronous callback | Trusted synchronous callback |
| `require_foreign_authority` | Boolean, default `False` | Boolean, default `false` |
| `pq_policy`, `pq_key_resolver`, `pq_binding_store` | Optional Python PQ controls | Unsupported; rejected |

Python returns frozen `ExchangeResult`; Node returns an object with the same fields:
`ok`, `accepted`, `state`, `reason`, `checks`, `agreement`, `delivery`.
`checks` separates signatures, authority, artifacts, criteria, policy, revocations
and time; foreign checks appear when foreign evidence is used. Criterion success
is reported as `attested`, not executed.

Typical reasons include `agreement_not_pinned`, `delivery_not_pinned`,
`agreement_unconfirmed`, `delivery_binding`, `decision_conflict`, `grant_time_order`,
`delivery_time_order`, `decision_time_order`, `receipt_freshness`,
`foreign_evidence_missing` and `unsupported_verification_option`. Python can report
`receipt_<stage>` for base-verifier failures. Malformed-input reason details can
differ between SDKs; use structured status fields, not exception-text parsing.

Invalid evidence returns `ok=false`; builder misuse raises an exception. Do not
weaken policy through unknown options, alternate profile versions or tolerant mode.

## Durable decisions: Python

`TaskLog(path).record(bundle, **verification)` verifies and atomically stores task
records and their conflict keys. It refuses invalid/unpinned exchanges and rewrites.
A valid pending, rejected or artifact-incomplete exchange may be stored; storage
does not imply acceptance. It does not store artifact bytes or automatically add
previously stored grants, foreign evidence or disputes to a later verification.
Retain complete exchange bundles and application evidence separately.

`TaskLog.decide(signer, bundle, delivery=hash, decision=..., results=...,
accepted_artifacts=..., verification=context, **issuance)` creates or returns one
durable decision. Both trusted pins must be in `verification`. Retry with the same
pending bundle and decision content; competing changed decisions raise
`AppendRefused` with reason `rewrite`. Conflicting supplied decisions are rejected.
`decision_for(agreementHash, deliveryHash)` retrieves the held decision or `None`.

## Experimental task status proof: Python and Node

`sm_arp_task.task_status.TaskStatusLog(signer)` is an in-memory reference producer.
For a durable local reference producer, use `sm_arp_task.SqliteTaskStatusLog(path, signer)`.
It retains the complete signed bundles, append-only events, latest-task pointers,
and signed checkpoints in one SQLite file. It binds the file to the log key and
audits stored commitments on open. `register_bundle` serializes competing writers
and is idempotent for the same bundle; `prove` persists a checkpoint and builds
both paths from the same transaction snapshot. Checkpoint time cannot regress.
The `bundle_at(event_index)` method retrieves the retained complete bundle.
Call `register_bundle(bundle)` to append a validated exchange, then `prove(agreement_hash)`
to get a signed checkpoint with event and latest-task map inclusion paths. A separate
monitor can call `audit_and_witness(log.events(), proof["checkpoint"],
trusted_log_did=..., monitor=...)` after replaying the complete presented event log.
For subsequent checks, pass its held `previous_checkpoint=...` to detect
rewritten history. Attach its attestation to `proof["monitors"]`.

For a durable monitor, use `TaskStatusMonitor(monitor_db, signer=monitor_key,
trusted_log_did=log_key.did).sync(feed, checked_at=..., peer_feed=...,
require_peer=...)`. `SqliteTaskStatusFeed(producer_db,
trusted_log_did=log_key.did)` reads committed checkpoints and bounded event
pages without the producer signing key. `StatusFeedClient` retrieves the same
pages over an authenticated HTTP endpoint; its `timeout` (10 seconds) is for each
whole request. A page can hold fewer events than asked for, to stay within the
JSON limits: continue from its `next_index`. A separately controlled monitor
database and key are required for independent assurance. The
[operations guide](task-status-monitor.md) covers the installed `arp-status`
command, peer feed, health states and network boundary. `register_with_ack`
atomically records a bundle and signs an index/deadline promise;
`verify_registration_challenge` distinguishes included, conflicting,
deadline-missed, unresolved and invalid evidence. Registration refuses a bundle
whose canonical form exceeds the 1 MiB parser limit, so everything stored can
be read back. A conflict is independently checkable with
`verify_status_conflict`.

`publish_status_evidence(monitor, private_directory)` reconciles every stored
checkpoint-attestation publication and fork artifact to immutable files.
`verify_status_publication(value, trusted_log_did=...,
trusted_monitor_did=...)` checks both signatures and their digest binding.
The CLI exposes `--publish-dir`, `publish`, and `verify-publication`; it leaves
delivery of the private export to the external operator.

`verify_task_status(bundle, proof, expected_agreement=..., expected_delivery=...,
artifacts=..., trusted_log_did=..., trusted_monitors=..., checked_at=...,
max_checkpoint_age_seconds=...)` returns `TaskStatusResult`. Inspect `proof_valid`,
`accepted_as_of`, `coverage`, `observed_as_of`, and the nested `exchange` result.
Without enough caller-trusted monitors, `accepted_as_of` is `None` even when the
operator signature and inclusion paths verify. The caller supplies a trusted local
time and freshness limit; the proof's timestamp is operator asserted. See the
[experimental profile](../spec/task-status/0.1/spec.md) for the exact claim and
limitations. The SQLite producer recomputes Merkle paths from a snapshot and is
still a local reference, not a distributed ingestion service. Protect and back
up its database, including the complete retained bundles. A separately held
monitor checkpoint remains necessary to detect an operator rewrite or withheld
submission.

Node exports `verifyTaskStatus`, `auditAndWitnessStatus`, `statusMerkleRoot`,
and `verifyStatusInclusion` from the package root. `verifyTaskStatus(bundle,
proof, options)` uses the Python wire rules and result fields. Supply artifact
bytes as `ReadonlyMap<string, Uint8Array>`, `checked_at` as a valid `Date`,
and caller-held log and monitor identities in `trusted_log_did` and
`trusted_monitors`. `auditAndWitnessStatus(events, checkpoint, options)`
replays every presented event and can check continuity against a held
`previous_checkpoint` before its `monitor` signer attests. The two SDKs verify
the same [Python-signed status cases](../vectors/task-status/0.1/python-signed.json).

## Experimental evaluator attestation: Python and Node

`sm_arp_task.task_evaluator` offers `evaluator_policy_digest`, `issue_evaluation`,
and `verify_evaluations`. The caller holds a policy that names permitted
evaluator `did:key` values and implementation, input and environment digests
for every agreement criterion. Pin its digest independently; pass it as
`trusted_policy_digest` to verification. The evaluator signs one statement for
one criterion and delivery. Supply artifact bytes and any separate evidence
bytes when verifying.

`EvaluatorAssurance.assurance` is `attested_pass`, `attested_fail`, `unknown`,
or `invalid`. Inspect `criteria` for missing, stale or unavailable evidence and
`exchange` for the separate recipient-acceptance result. An attested pass is
an authenticated evaluator claim; the SDK does not run the evaluator. See the
[profile](../spec/task-evaluation/0.1/spec.md) for wire fields and trust rules.

Node exports `evaluatorPolicyDigest`, `issueEvaluation`, and `verifyEvaluations`
from the package root. `verifyEvaluations(bundle, statements, policy, options)`
uses the same bindings and result fields. In `options`, artifact and evidence
bytes are `ReadonlyMap<string, Uint8Array>`, `checked_at` is a valid `Date`,
and the other context names match the Python verifier. The two SDKs verify the
same [Python-signed evaluator cases](../vectors/task-evaluation/0.1/python-signed.json).

## Capability matrix

| Capability | Python | Node |
|---|---|---|
| Runtime | Python ≥3.11 | Node ≥22 |
| Base wire versions | ARP 0.1 and 0.2 | ARP 0.2 task SDK |
| Task profile / foreign adapter | Yes | Yes |
| Injected Ed25519 signer | Yes | Yes |
| SQLite task storage and durable decision helper | Yes | No |
| Experimental registered-task status proof | In-memory and SQLite producers; durable monitor, feed, peer comparison, registration acknowledgment; verifier | Verifier and offline monitor replay |
| Experimental criterion evaluator attestation | Yes | Yes |
| Optional post-quantum verification | With `pq` extra and trust inputs | Hybrid receipts / PQ requirements rejected |
| Base reversal verification | Yes, with originals | Unsupported |

For cross-SDK exchanges, issue carried grants as `arp/0.2`. Python can also use
qualifying `arp/0.1` grants; Node rejects that wire version.

The Node SDK does not claim full Python-library parity or base-ARP badge coverage.
[Capability metadata](../packages/sm-arp-task/sm_arp_task/schemas/capabilities.json) records the candidate's
supported contracts and unchecked assurances.
