# Changelog — sm-arp-task

Task acceptance, evaluator attestations and task status over Agency Receipt Protocol
receipts. Receipt-core changes are in the [sm-arp changelog](../../CHANGELOG.md).

## Unreleased — 0.1.0rc1, a package of its own

The task profiles move out of `sm-arp` into this package. No wire change: receipts,
bundles, vectors and schemas are byte-for-byte unchanged.

- Python `sm-arp-task 0.1.0rc1` (import name `sm_arp_task`, in `packages/sm-arp-task`)
  contains the task-acceptance, evaluator and task-status code, the foreign-receipt
  adapter, the bounded JSON parser, their schemas and capability metadata, the
  `arp-task` and `arp-status` commands, and their tests. It depends on
  `sm-arp>=0.9.1,<0.10`; `sm-arp` does not depend on it. Import task names from
  `sm_arp_task` instead of `sm_arp`.
- Strict RFC 3339 parsing (`rfc3339`) and the public reason codes (`reason_code`,
  `code_text`) move here, to `sm_arp_task.task_support`.
- Node `@stellarminds/sm-arp-task 0.1.0-rc.1` (`sdk/typescript-task`) contains the
  task, status, evaluator and foreign-receipt code and the profile schemas. It depends
  on `@stellarminds/sm-arp >=0.9.1 <0.10.0`.
- A test requires this package to use only public `sm_arp` names. Its install checks
  install it with `sm-arp` and verify the Python-signed task, evaluator and status
  vectors.
- The capabilities file names `sm-arp-task` and `@stellarminds/sm-arp-task` and the
  `sm-arp` versions each requires.
- The package releases on its own, from `task-v<version>` tags through
  `release-task.yml`, with its own manifest, `release/sm-arp-task.json`.
- It has its own README, changelog and threat model.
- **Evaluator and status signatures are verified by the Ed25519 rule of spec §6.3**
  (`task_support.verify_ed25519`), as receipts are and as the Node package verifies
  them: the key and R are points not of small order and S < L, before the equation.
  Python checked the equation alone, so an evaluator result, checkpoint or monitor
  statement signed with a zero nonce (R the identity point) was accepted in Python
  and refused in Node. The package requires sm-arp 0.9.1, the first release with
  that check. The shared vectors add `zero-nonce-signature`,
  `zero-nonce-checkpoint-signature` and `zero-nonce-monitor-signature`.

- **A status history too large for one response can be read.** A page of 128 events can
  pass the limits on one JSON document (1 MiB, 20,000 values), and the feed server's code
  to shorten it never ran: it answered `json_limit` to the same request every time, so a
  monitor could not sync. Every feed and store now ends a page at the last event that
  fits and says so in `next_index`, which readers already follow; one event over the
  limit by itself is `event_too_large`. A caller of `event_page` can therefore receive
  fewer events than it asked for.
- **`StatusFeedClient(timeout=...)` bounds the whole request.** It was the time allowed
  between two bytes, so a feed that sent its headers or body a byte at a time held the
  monitor indefinitely. The timeout now covers connecting, the request and the complete
  answer. When it passes, and when a feed closes the connection early or does not speak
  HTTP (which raised `http.client` and socket errors), the client raises
  `feed_unavailable`. Raise the timeout for a feed that is honestly slower than 10
  seconds a page.
- **Hour 24 is `invalid_time` on Python 3.14 too**, as on earlier versions and in Node.
- **The 1 MiB limit is counted on the canonical text**, as sm-arp now does and Node did:
  a bundle that arrives under the limit and is over it in canonical form (`1e-06` is
  written `0.000001`) is refused when it is verified, not only when it is registered.

## Before the split: sm-arp 0.9.0rc1 — task receipts and Node SDK candidate

The task profiles first shipped in this `sm-arp` candidate. The entry is kept here as
it was written; module paths such as `sm_arp.timestamps.rfc3339` are the names at the
time.


Source/build candidate; registry publication is a separate release step.
Node package version: `0.9.0-rc.1`. Base `arp/0.1` and `arp/0.2` are unchanged, except for
the timestamp range under "Found by running the two SDKs against each other" below.

- Add agreements, provider co-signatures, deliveries, decisions and disputes under
  `task-acceptance/0.1`; separate evidence validity from acceptance.
- Verify artifact bytes, caller-held agreement/delivery hashes, direct authority,
  signed time ordering, revision links and criterion-result consistency.
- Add atomic Python `TaskLog` records and durable decision retries; expose signer injection.
- Add a standalone Node task SDK with packaged schemas and typed APIs.
- Verify original Agent Receipts 0.7.0 evidence through full-receipt references,
  caller-bound keys and optional caller-resolved grants.
- Add 110 shared interoperability vectors, 224 signed-body mutation cases, clean
  wheel/npm installation checks and source/artifact manifests.
- Reject invalid/null policy settings, invalid timestamp offsets, oversized JSON
  and supported revocation attacks consistently across the task implementations.
- Add an installed `arp-task verify` command for offline, caller-pinned acceptance
  checks with artifact files and a fixed Ed25519 signature policy.
- Add an experimental SQLite task-status producer with atomic registration,
  retained bundles and checkpoints, restart recovery and the existing portable proof format.
- Add a checkpoint-pinned read-only status feed, durable Python monitor,
  authenticated peer comparison and offline-verifiable fork evidence.
- Add atomic signed registration acknowledgments and index-conflict challenges;
  feed silence remains unresolved without separate availability evidence.
- Add private, immutable monitor publication exports with crash reconciliation,
  offline verification and fork-evidence preservation for external operators.

Criteria remain attestations. Foreign timestamp/rotation/delegation evidence is
unsupported; foreign chains/custody are unchecked. Node rejects PQ requirements,
base reversals and `arp/0.1`. Independent external conformance is not established.

### Found by running the two SDKs against each other

More than 60,000 generated cases (validly signed task exchanges with one to three
changes each, re-signed so the rules are reached, plus raw JSON for
`canonicalize` and `receipt.hash`) went through `python -m conformance.task_runner`
and `node interop/node-runner.mjs`, and the verdicts were compared. Canonical
JSON agreed on every case. The differences below are fixed, each with a test and
a vector under `cross-sdk/` in `interop/vectors.json`.

- **A dispute filed before any delivery was dropped (both SDKs).** A pinned
  agreement with a valid dispute and no delivery returned `state=agreed`. Rule 8 of
  the profile says any supplied dispute makes the exchange `disputed`. It now
  returns `state=disputed`, `reason=no_delivery`.
- **Node accepted a record carrying a post-quantum member with a falsy value.**
  `extensions["stellarminds.ai.hybrid_signatures"]` set to `null`, `0`, `false` or
  `""` passed Node's check, which tested truthiness, while Python refused the
  record at `pq_signature`. Node now refuses by presence (`unsupported_pq`).
- **A timestamp past year 9999 or before year 0001 in UTC was read by Python and
  refused by Node.** `9999-12-31T23:59:59-01:00` is year 10000 in UTC. Python
  compared it as a far-future instant, so a grant with that expiry authorized and
  a revocation with that `issued_at` revoked nothing; Node could not represent it,
  refused the grant and treated the revocation as earlier. Both now refuse it:
  `sm_arp.timestamps.rfc3339` raises `invalid_time`, and the base verifier's
  parser returns no instant, so `verify_receipt` rejects such an `issued_at` at
  `structure` and such a `grant_expires_at` at `authority_chain`. This is the one
  change to base `arp/0.1` and `arp/0.2` verification in this release. Three
  signed `arp/0.2` authority vectors now pin an offset that overflows the UTC
  year and the accepted last second of year 9999. Base `arp/0.1` receipt
  timestamps require `Z`, so its corpus and badge `suite_digest` are unchanged.
- **Node refused a carried grant that no record names when its expiry was not a
  time.** Node asserted the schema's `format: date-time` on `grant_expires_at` for
  every `authority_granted` receipt; Python reads the format as an annotation and
  reads the expiry when an action relies on the grant. Node now does the same, so
  `checkReceipt` and `verify_receipt` agree on a grant receipt. A grant with such
  an expiry still authorizes nothing in either SDK.
- **Reasons.** Python reported `malformed_exchange` for faults its own helpers
  had named (`invalid_profile`, `category_mismatch`, `outcome_mismatch`,
  `invalid_time`); it now reports the code, as Node does. In the other direction,
  `verify_evaluations` and `verify_task_status` returned the text of any
  `ValueError` as `reason`, including decoder messages that quote the input
  (`'utf-8' codec can't decode byte 0xff ...`). A reason is now always a code;
  anything else becomes `malformed_evaluation` or `malformed_status_proof`.
  Verifier reasons now also require an explicitly known code: a single word
  supplied by a decoder or feed cannot become a public reason by matching the
  code character pattern alone.
- **The interop checker miscounted replies.** `interop/check.py` split runner
  output with `str.splitlines`, which also breaks on U+2028, U+2029 and U+0085.
  RFC 8785 leaves those unescaped and the Node runner prints them raw, so a
  vector containing one would have failed as "expected N replies, got N+1". It
  splits on the line feed only, and `canonical/line-separators` covers it.
- **`receipt.hash` of something that is not a receipt.** The Python runner
  answered `invalid_request` for most non-objects and the hash of `{}` for `[]`
  and `""`; the Node runner hashed whatever it was given. Both now answer
  `invalid_request`. The Node runner also answers `invalid_request` for a `now`
  that is not a timestamp string, as the Python runner did.

Found by reading the experimental status and evaluator modules. The Node
verifiers, added later in this release, follow the same rules and share the cases:

- **Detached signatures had sixteen accepted spellings.** Checkpoint, monitor and
  evaluator signatures were decoded with a lenient base64 decoder. They now need
  the canonical spelling, as a receipt's own signature has since 0.6.1. Before,
  a respelled copy of a valid evaluator statement beside the original was reported
  as `conflicting_evaluations`.
- **The log could be its own monitor.** A caller that listed the log's key among
  `trusted_monitors` got `coverage=monitored_task_bundles` from an attestation the
  log signed itself. The log's key no longer counts toward the threshold.
- **A signed `fail` was downgraded when its evidence was not supplied.** The
  spec keeps assurance `unknown` for a `pass` whose evidence is unavailable; the
  code did the same for a `fail`, so a failing evaluator that cited a log the
  caller did not hold produced `unknown` where one that cited nothing produced
  `attested_fail`. A signed `fail` now stands. Supplied evidence bytes that do
  not match their digest are `invalid` even when other evidence is missing.

Found by reviewing the Node status and evaluator verifiers, the SQLite producer,
the monitor and its feed. Each has a test; those that involve both SDKs are also
cases in `vectors/task-evaluation/0.1/` and `vectors/task-status/0.1/`.

- **A valid bundle could stop the SQLite log from opening.** The producer stores
  the canonical form of a bundle and reads it back through the 1 MiB parser. The
  canonical form can be longer than what arrived (`1e-06` is written
  `0.000001`), so a bundle of 1,046,576 bytes that passed `verify_exchange` was
  stored as 1,100,576 bytes, after which `bundle_at` and every reopen failed with
  `json_limit`, and the append-only triggers kept the row. Both producers now
  refuse a bundle whose canonical form is over the limit (`json_limit`).
- **One checkpoint dated far ahead stalled the log and its monitors.** Checkpoint
  time cannot regress, so after `prove(observed_at="9999-...")` the SQLite
  producer could never issue a current checkpoint and a monitor reported
  `future_checkpoint` on every sync. The SQLite producer refuses an `observed_at`
  more than five minutes ahead of its clock (`future_checkpoint`).
- **The feed client followed redirects and resent its bearer token.** A feed
  answering `302` made `StatusFeedClient` send `Authorization: Bearer ...` to
  another host and port, or to plain HTTP. It refuses every redirect
  (`feed_redirect_refused`).
- **Text from the feed became the monitor's health reason.** An error body from
  the feed, or a decoder message, was stored and printed as `reason`. Only a
  code is kept; anything else is `feed_http_error` or `monitor_error`. Malformed
  JSON is `invalid_json` from the bounded parser, in every caller.
- **A short feed error still reached the CLI.** A remote `error` such as
  `customerSecret` matched the old code-shaped text check and was printed by
  the monitor command even though its stored health reason was sanitized. Feed
  errors and monitor command errors now use explicitly known codes.
- **Restore audits checked only the latest checkpoint's event projection.** An
  earlier signed checkpoint with a different root could survive a database
  restore if a later checkpoint matched the stored events. The producer and
  monitor now check every retained checkpoint against its event prefix, sharing
  the calculation across checkpoints at the same tree size.
- **The feed server dropped a request whose `Authorization` header was not
  ASCII** without answering. It answers `401`. Tokens must be ASCII.
- **Time bounds were compared in milliseconds by Node and microseconds by
  Python.** An `observed_at` half a millisecond past the five-minute allowance
  was refused by Python and accepted by Node, for evaluations and checkpoints.
  Node compares in microseconds, including task freshness and delivery deadlines.
- **A replay or a monitor under the log's own key.** `audit_and_witness`,
  `auditAndWitnessStatus` and `TaskStatusMonitor` refuse a monitor whose key is
  the log's (`monitor_is_log`).
- **A promise the operator's own checkpoint breaks was `unresolved`.**
  `verify_registration_challenge` returns `deadline_missed` when a checkpoint the
  log dated after the acknowledged deadline still stops short of the promised
  index. Both statements carry the log's signature, so no outside clock is
  needed. Silence, or a short checkpoint dated at or before the deadline, is
  still `unresolved`.
- **Inclusion paths.** Both verifiers apply RFC 9162's check that a path is no
  longer than the tree is deep. Node finds the tree's split point in integers.
- **`arp-status verify-conflict`** read its file with a permissive, unbounded
  parser. It uses the bounded one, as `verify-publication` does, so an object
  with a member written twice is not a valid conflict.
- A malformed DID in an evaluator policy is `invalid_did` in both SDKs.
  `publish_status_evidence` reports `publication_requires_posix` where ownership
  and modes are not available. A failed transaction reports its own error when
  SQLite has already rolled back.

Still different between the SDKs, by design: Node refuses `arp/0.1` grants, base
reversals and any post-quantum member. Reasons for an invalid grant still differ
in places (`receipt_authority_chain` in Python, `invalid_grant` or
`receipt_structure` in Node); the interop contract pins `ok`, `accepted` and
`state`, not `reason`.
