# Changelog — sm-arp

## 0.9.2 — opt-in checks for a relying party, in Python and Node

Everything merged since 0.9.1. No default changes: `arp/0.1` and `arp/0.2` receipts get the
verdicts they got, and every existing vector keeps its outcome. One exception is a correction
on Python 3.14 (hour 24, below). Code written for 0.9.1 needs no change: every new argument is
optional. `sm-arp-task 0.1.0rc1`, not yet published, requires this release (`sm-arp>=0.9.2,<0.10`).

The conformance harness, the vectors and the `arp` command-line tool are in the repository, not
in the published package. Entries about them apply to a checkout.

### Added
- **Local policy, opt-in** (`spec/arp/0.2/policy.md`, informative). New arguments of
  `verify_receipt`, all off by default; a refusal is at the new stage `policy`, with its code
  in `VerifyResult.policy_reason` (`sm_arp.POLICY_REASONS`):
  - `expected_categories` refuses a category the caller does not act on. The issuer writes
    the category, so spending can be recorded as `other`.
  - `require_grant_precedes_action` refuses an action dated before its grant. It relies on
    two claimed dates.
  - `require_revocation_evidence`, with `revocations_complete_as_of` and
    `max_revocation_age_seconds`, refuses an action under a grant when the caller cannot say
    its revocations are complete up to the action.
- **`verify_as_relying_party`**, a strict preset: `arp/0.2` only, strict mode, freshness,
  expected categories, grants, revocation evidence and the hash chain. It refuses
  (`missing_context`) when the caller leaves out what a check needs. It also refuses a
  reversal whose original is not held, a grant whose DAT is not evaluated, and a predecessor
  that is not the issuer's own signed receipt.
- **Node: `verifyReceipt` and `verifyAsRelyingParty`.** The Node SDK had no function that
  verifies a receipt with its grant. `checkReceipt` accepted 18 of the 22 `arp/0.2` vectors
  that must be refused, because it does not look at grants, and nothing said so. It is
  unchanged, and its documentation now says what it leaves out. What the SDK does not
  implement is refused at stage `unsupported` with a named reason. Also exported:
  `POLICY_REASONS`, `HIGH_STAKES_CATEGORIES`.
- **Vectors:** `vectors/arp/0.2-policy/` (22), and `36-issued-at-hour-24` in
  `vectors/arp/0.2/` (now 36). The harness runs the policy vectors with its own
  implementation (`conformance/arp/policy.py`).
- **`interop/arp_matrix.py` and `interop/arp_fuzz.py`** put every vector, and seeded random
  receipts, through Python and Node (and the vectors through the harness), and fail on a
  difference. They run in CI.

### Fixed
- **A timestamp at hour 24 is refused on every Python.** RFC 3339 has no hour 24.
  `datetime.fromisoformat` reads `T24:00:00` as the next midnight from Python 3.14, so there
  the library accepted a receipt with that `issued_at`. It refused it on 3.11 to 3.13, and
  so do the harness and the Node SDK.
- **`arp verify`** and the other commands that read a file report a document nested too deep
  to parse as invalid JSON (exit 2) instead of ending in a `RecursionError`.
- **`arp walk-authority` accepted grants that authorize nothing**: one that was altered,
  revoked, or made to another agent, and an expired one whose date has a time zone offset. It
  now verifies every receipt on the way with the library, as spec 0.1 §4.5 says, and must end
  at a grant the principal issued. It names a delegate it had to follow, refuses an action that
  names no grant, and no longer runs forever on grants that name each other.
- **`arp render` showed an authorized `arp/0.2` purchase as UNVERIFIED**, "none is held", with
  its grant in the same file. It now uses the grants, revocations and reversed originals in
  the file, as `arp verify` does, and shows a purchase its grant does not cover as
  NOT AUTHORIZED.

### Documentation
- Vector counts match the files again, and a test compares them
  (`conformance/arp/test_documented_counts.py`).
- `docs/action-outcomes.md`: what the values of `action.outcome` say, and a proposed
  extension for "waiting for approval" and "outcome unknown". The enumeration is unchanged.
- `docs/composing-with-capability-tokens.md`: an ARP grant as the root of a chain of
  attenuating tokens, and why amounts, lifetimes, hops and audiences are not in `arp/0.2`.
  Spec 0.2 §9.1 suggests an amount limit for a later version; it is not normative.
- README and docs: a receipt with post-quantum signatures never goes in an HTTP header. Send
  a reference.
- `docs/middleware-scope.md`: scope of an Authority & Receipt middleware. Nothing is implemented.
- The README no longer says `pip install 'sm-arp[cli]'` installs `arp`. The tool is
  not in the published package. It runs from a checkout as `python -m arp_cli`.
- The README's `arp/0.2` example used a grant that expired on 2027-01-01. Seven tests had the
  same kind of fixed date and failed from that day. The library was right to refuse them.
- Two broken links in the `arp/0.1` README and `governance.md` work again.

## 0.9.1 — one reading of a receipt's numbers, currencies and signatures

Released 2026-12-27. Everything merged since 0.9.0. Receipts a verifier accepted
under 0.9.0 and refuses now: a whole number beyond ±(2^53 − 1), an `amount.currency`
that is not an ISO 4217 currency, and a signature whose `R` is a point of small order.

### Receipt core
- **One stored receipt outside the JSON limits no longer breaks reading a log.**
  The logs read every stored row with the per-receipt limits of spec §6.1, which
  `append` did not apply, so one row holding, for example, an integer beyond
  ±(2^53 - 1) made `list_recent`, `list_for_issuer` and `list_for_principal` raise
  `ValueError` for the whole listing and `get` raise for that receipt. Logs written
  by sm-arp 0.9.0 can hold such rows. Rows are now read as one JSON document
  (`bounded_json.loads_document`: duplicate member names and non-finite numbers are
  still refused), so they come back exactly as stored and are refused where they
  are verified.
- **`ReceiptLog.append` refuses a receipt outside the JSON limits of spec §6.1**
  (`AppendRefused`, reason `"malformed"`), as `issue_receipt` and `verify_receipt`
  already do, so no new such row is stored. `IssuerLog`, `AgencyLog` and
  `sm_arp_task.TaskLog` inherit it.
- **`issue_receipt` refuses a non-empty `composition`** (`ValueError`). It is not a
  receipt member: the spec defines none, the schemas reject it, and strict
  `verify_receipt` rejected every receipt carrying it at stage `structure`, so the
  library signed receipts no strict verifier accepts (Node's `issueReceipt` already
  refused). Carry such data in `extensions` under a namespaced key. An empty value
  (`None`, `{}`) is still left out, and the keyword stays, so calls that pass it
  empty are unchanged. Receipts issued before keep verifying as they did (tolerant
  accepts them, strict rejects them).

### Wire: one spelling of a receipt hash

A change to `arp/0.1` and `arp/0.2` (spec §6.4, `cosign.md` §3.4; issue #60).

- Every record cites a receipt as `sha256:<64 lowercase hex>`, its chain link.
- `verify_counterpart` and `apply_cosign_response` (and the conformance harness) take a
  `receipt_hash` written either way and compare the digits; `sm_arp.cosign.cited_digest`
  reads one. What they write is unchanged, the digits alone, so `sm-arp` 0.9.0 still
  reads it. `receipt_hash()` still returns the digits.
- `sm_arp.vrp` reputation references cited a receipt by the SHA-256 of all of it,
  witnesses included: a different digest under the same name, which changed whenever a
  co-signature was added. They now carry the receipt's chain link. For a receipt with no
  witnesses the value is the same.

### Wire: one Ed25519 rule

A change to `arp/0.1` and `arp/0.2` (spec §6.3; issue #58).

- **A signature's `R` must be a point of more than small order, and its `S` below L.**
  OpenSSL accepts a signature whose `R` is the identity point, which is what a signer
  with a zero nonce writes (and which reveals its key); libsodium refuses it. Both
  SDKs now check `R` and `S` before the equation, for receipts, witnesses, VRP
  attestations and corroboration: `sm_arp.identity.verify_ed25519` and
  `ed25519_signature_problem` in Python, `verifyBytes` in Node.
- **A `did:key` must decode to a point of the curve.** `pubkey_from_did` and Node's
  `keyFromDid` refused small-order keys and y >= p; an encoding with no point (y = 2,
  for one) now fails too, instead of resolving to a key no signature verifies under.
- `sm-arp-task` verifies its evaluator and status signatures by the same rule. It
  requires this release (`sm-arp>=0.9.1,<0.10`).

### Wire: currencies are ISO 4217 currencies

A change to `arp/0.1` and `arp/0.2` (spec §4.2; issue #57).

- **`amount.currency` must be an ISO 4217 currency.** Three capital letters are no
  longer enough: `BTC`, `ETH`, `XAU` or `XTS` are refused by `issue_receipt` and at
  stage `structure` of `verify_receipt`. The list is
  `spec/arp/0.1/iso4217.json` (ISO 4217 List One of 2026-09-17, 155 currencies);
  `sm_arp.currencies.MINOR_UNITS` and the schema are generated from it by
  `conformance/arp/_iso4217_gen.py`.
- **`cents` is the currency's minor unit.** `arp inspect` now prints `JPY 1,500` and
  `KWD 1.005` instead of assuming two decimal places.

### Wire: numbers and JSON text a signature can commit to

A change to `arp/0.1` and `arp/0.2` (spec §6.1, §6.3; issues #56, #59).

- **A receipt with a whole number beyond ±(2^53 − 1) is refused.** RFC 8785 writes
  numbers as doubles, so `amount.cents = 9007199254740993` and `9007199254740992`
  canonicalized to the same bytes and one signature verified both. `issue_receipt`
  now raises `ValueError` for such a receipt, `verify_receipt` rejects it at stage
  `structure`, and `verify_signature` refuses it whatever `jcs` version is
  installed. The same holds for size limits of 1 MiB, nesting depth 24 and 20,000
  values. The TypeScript SDK already behaved this way. `canonical_bytes` itself is
  unchanged: other packages canonicalize their own objects with it.
- **`sm_arp.bounded_json`**, the task package's parser brought into the core: `loads`
  (bounded, duplicate member names refused), `loads_document` (duplicates refused, no
  size limit, for files and logs holding many receipts), `check`, `canonicalize` and
  `snapshot`. `sm-arp-task` still keeps its own copy; a test holds the two copies to the
  same verdicts.
- The `arp` CLI and `IssuerLog`/`AgencyLog` parse with it, so a receipt file with two
  members of the same name is refused instead of silently keeping the last.
- Vectors `42` and `43` in `vectors/arp/0.1/`, and JSON-text vectors in
  `vectors/arp/0.1-json/`, run by both SDKs.

### Node receipt core
- **`issueReceipt` treats an empty optional member as not given**, as
  `sm_arp.issue_receipt` does, so the same input gives the same signed receipt in
  Python and Node. `jurisdiction`, `accessibility` and `extensions` that are
  `undefined`, `null` or `{}` are left out (they were signed in as `{}`, or refused);
  `previous_receipt_hash` that is `undefined`, `null` or `""` is left out; and
  `receipt_id` and `issued_at` that are `undefined`, `null` or `""` take their
  defaults (they were refused). `authority_chain`, `evidence` and `composition`
  that are `undefined`, `null`, `""`, `[]` or `{}` are left out too. Emptiness is
  judged on the JSON value, so a member that is not JSON (a `Map`, `Date`, `Set`,
  `Buffer`, `RegExp` or class instance) is refused as before, never dropped, and an
  object member that is not an object is still refused. `IssueOptions` admits
  `null` for these members. The Python package is unchanged; the Node package has
  not been published.

## 0.9.0 — the receipt core stands alone

Released 2026-12-22. The first release since 0.8.0: `0.9.0rc1` below was a source
candidate and was never published, so its changes ship in 0.9.0 too.

The task profiles move out of `sm-arp` into their own package, `sm-arp-task`, which
depends on `sm-arp`. No wire change: receipts, bundles, vectors and schemas are
byte-for-byte unchanged. Task-profile changes are recorded in
[`packages/sm-arp-task/CHANGELOG.md`](packages/sm-arp-task/CHANGELOG.md).

### Receipt core

- Move strict RFC 3339 parsing (`rfc3339`) and the public reason codes
  (`reason_code`, `code_text`) out of `sm_arp.timestamps`, which keeps only
  `in_utc_range`, the one function the receipt core uses. They now live in
  `sm_arp_task.task_support`. Neither was in a published release.
- Make the canonical base64 decoder public as `sm_arp.b64decode_canonical`. The task
  profiles and `vrp` already used it. `_b64decode_canonical`, the name 0.8.0 shipped,
  stays as an alias for one release.
- Remove the task profiles from `sm-arp`. Import task names from `sm_arp_task`
  instead (for example `from sm_arp_task import verify_exchange, TaskLog`); the
  `arp-task` and `arp-status` commands come with that package. No published release
  contained them in `sm-arp`, so there is no compatibility shim.
- `sm-arp` no longer depends on `jsonschema`. Only the task profiles used it.
- `issue_receipt` takes `jurisdiction=` (§8) and `accessibility=` (§9). The receipt
  always carried both, and the verifier and schemas checked them, but writing them
  meant assembling and signing the receipt by hand. They are copied into the signed
  body; a member or value their schemas reject is refused with `ValueError`, and an
  empty object is left out, as for `evidence`. No wire change: a receipt issued
  without them is byte-for-byte what it was.
- Add `sm_arp/tests/test_core_boundary.py`. It requires `sm_arp` to contain only
  receipt-core modules, forbids imports of `sm_arp_task` or `jsonschema`, and checks
  that `import sm_arp` loads neither.

### Node receipt core

- `@stellarminds/sm-arp 0.9.0` (`sdk/typescript`) keeps identities, canonical
  JSON and `arp/0.2` receipts; the task code moves to `@stellarminds/sm-arp-task`.
  The Node package was never published, so there is no compatibility re-export.
- `schema.ts` no longer compiles the task profile schemas, and the package ships only
  `schemas/arp`. It now also exports `keyFromDid`, `publicKey`, `verifyBytes`,
  `need`, `Invalid`, `LIMITS`, `snapshot`, `checkReceipt`, `checkAuthority`,
  `instant`, `micros`, `dateMicros` and `arpTime`.
- `IssueOptions` types `jurisdiction` and `accessibility`, so `issueReceipt` takes
  them like the Python `issue_receipt`; both are signed and schema-checked.
- Its install smoke check installs `@stellarminds/sm-arp` alone, issues, verifies and
  witnesses a receipt, and fails if the tarball carries task code or schemas.

### Repository and release

- The two Node packages are npm workspaces under `sdk/` with one lockfile,
  `sdk/package-lock.json`; third-party versions are unchanged.
- Release the two units separately. `sm-arp` (Python and `@stellarminds/sm-arp`) is
  tagged `v<version>` and published by `release.yml`; `sm-arp-task` is tagged
  `task-v<version>` and published by `release-task.yml`. Both workflows refuse a tag
  that does not name the version in `pyproject.toml`, and manual runs accept PEP 440
  versions such as `0.9.0rc1`.
- Replace `release/manifest.json` with one manifest per unit, `release/sm-arp.json` and
  `release/sm-arp-task.json` (format `arp.release-manifest/0.2`). Each records its tag
  and checks that the unit's Python and Node versions match. The core manifest also
  hashes the `vectors/arp` corpus.
- `conformance.package_check` takes the unit first: `core` installs the `sm-arp` wheel
  alone and verifies a receipt; `task` checks the `sm-arp-task` wheel installed with
  `sm-arp`. `conformance.artifact_manifest` takes `--package`.
- CI: a `core-only` job runs the receipt core's tests on Python 3.11 and 3.12 with
  `sm-arp-task` not installed. The Node job splits into `sdk-core` and `sdk-task`.
  `receipt-packages` builds a separate candidate for each unit. The required
  `conformance (3.11)` and `conformance (3.12)` checks are unchanged.
- Repository-level tests that use the task package live in
  `packages/sm-arp-task/tests/`, so `tests/` runs without it. pytest puts the
  repository root on `sys.path` (`pythonpath = ["."]`).
- Split the documentation: this README, changelog and threat model cover receipts;
  the task profiles have their own in `packages/sm-arp-task/`.

## 0.9.0rc1 — Node SDK candidate and a timestamp-range fix

Source/build candidate; registry publication is a separate release step.
Node package version: `0.9.0-rc.1`. This candidate also first carried the
`task-acceptance/0.1` profile, which now lives in `sm-arp-task`; its full entry,
including the task-profile fixes, is in
[`packages/sm-arp-task/CHANGELOG.md`](packages/sm-arp-task/CHANGELOG.md). The
receipt-core changes were:

- Add a Node SDK that issues, verifies and witnesses `arp/0.2` receipts. It refuses
  `arp/0.1`, base reversals and any post-quantum member.
- More than 60,000 generated cases were run through the Python and Node SDKs and the
  verdicts compared. Canonical JSON agreed on every case. The receipt-level
  differences found, each fixed with a test:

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

## 0.8.0 — the library rejects every receipt the schemas reject

### Behaviour change: `verify_receipt` checks the shape of every member (spec §3)

Until now the structure stage checked the required members, the category, the outcome
and the identifiers. The shape of everything else was left to the JSON Schemas in
`schema/arp/0.1/`, which only the conformance harness applies. So
`sm_arp.verify_receipt` accepted validly signed receipts that
`conformance.arp.verify_receipt` rejects, for example:

- `action.amount` as text, without `cents`, or with `"cents": 9.5`;
- a member inside `action` that the schema does not define;
- the category `other` without `machine_payload.action_type_label`, or
  `authority_granted` without a scope, a grantee and an expiry;
- `evidence`, `jurisdiction` or `accessibility` of the wrong type or with unknown
  members, a region code in lower case, an evidence hash that is not `sha256:`;
- an extension key that is not `<namespace>.<field>`.

A caller that reads `receipt["action"]["amount"]["cents"]` after a successful
`verify_receipt` could get text, or a `KeyError`.

The structure stage now applies every rule in the schemas (`sm_arp/_shape.py`), so the
library rejects exactly the receipts the schemas reject. In a run of 270,000 randomly
altered, validly signed receipts the two gave the same answer on every one. With the
new check switched off they disagree on about one such receipt in three.

- **Strict and tolerant mode alike.** Tolerant mode forgives a top-level member this
  version does not know and a category it does not know (spec §3, §7). It no longer
  accepts an unknown member inside `action` or a malformed optional member.
- Failures are at stage `structure`, with the member's path in the detail
  (`action.amount.cents is not an integer`).
- A whole number of cents written with a decimal point (`500.0`) is the same JSON
  number as `500`, has the same canonical bytes, and is accepted, as the schemas do.
- A grant is checked the same way before it can authorize anything (it already had to
  pass the structure stage), so a principal-signed grant with a malformed payload is
  reported as `is not a valid receipt` at stage `authority_chain`.

### Behaviour change: `issue_receipt` refuses to sign what the verifier rejects

`issue_receipt` checked `receipt_id`, `issued_at` and the `arp/0.2` rules, and signed
anything else: an outcome that is not one of the five, `other` without a label, a
fractional amount. It now runs the structure stage on the finished receipt and raises
`ValueError("not a valid receipt: ...")`. Two things a strict verifier rejects can
still be written, as before, because tolerant verifiers accept them: a category this
version does not know, and `composition`.

### A co-signature under `signer_did` is valid in the schema too (spec §5.1)

The spec says readers accept `signer_did` as an alias for `witness_did`, and the
library does. `schema/arp/0.1/evidence.schema.json` required `witness_did` and refused
any other member, so the harness rejected such a receipt. A co-signature entry now
needs `signature` and at least one of the two names. Writers still emit `witness_did`.

A co-signature entry must also be well formed for the receipt to verify: a co-signer
that is a `did:key` and a signature of the right length. Whether the co-signature
verifies is still not part of receipt verification (spec §5.1).

### Vectors

`vectors/arp/0.1/` has 41 vectors. New:

| Vector | What it carries | Verdict |
|---|---|---|
| `35-witness-under-signer-did` | a co-signature whose co-signer is under `signer_did` | accepted |
| `36-unknown-action-member` | `action.order_id` | schema |
| `37-amount-cents-not-a-whole-number` | `"cents": -950.5` | schema |
| `38-other-without-action-type-label` | category `other`, no label | schema |
| `39-region-code-in-lower-case` | `action_locus` is `us-ma` | schema |
| `40-extension-key-without-namespace` | the extension key `workflow_id` | schema |
| `41-evidence-hash-not-a-sha256` | a screenshot hash that is an MD5 digest | schema |

Each negative one is validly signed over the receipt as written. 0.7.0 accepted `36`
to `41`. The badge's `suite_digest` changes with the corpus.

### Tests

`sm_arp/tests/test_schema_shape.py` (155): one signed receipt per rule, each rejected
at `structure` in both modes and by the schemas; what the schemas allow; four seeds of
2,500 altered receipts on which the library and the schemas must agree; what
`issue_receipt` refuses. Tests that issued malformed receipts through `issue_receipt`
now sign them with `sm_arp/tests/unchecked.py`.

## 0.7.0 — `arp/0.2`: a purchase carries the grant it was made under

### New: `arp/0.2` (`spec/arp/0.2/spec.md`)

`arp/0.2` is the `arp/0.1` receipt with another `version` value and two rules a
verifier applies to receipts of that version:

- **A grant or revocation is issued by its principal.** An `authority_granted` or
  `authority_revoked` receipt whose `issuer_did` is not its `principal_did` is
  rejected. There is no delegate exception: `trusted_grant_issuers` is not consulted
  for an `arp/0.2` receipt.
- **A high-stakes action carries its grant.** A receipt in `purchase`,
  `payment_sent`, `payment_received` or `commitment_entered`
  (`HIGH_STAKES_CATEGORIES`) must name a grant in `action.granted_by_receipt_id`, and
  the verifier must hold that grant and find it valid by every step of spec 0.1 §4.5.
  **`verify_receipt` rejects such a receipt when `grants` is not given.**

**The two rules do not apply to an `arp/0.1` receipt**, and `issue_receipt` still
writes `arp/0.1` unless asked. What does change for existing callers is listed under
"Behaviour changes" below.

- `issue_receipt(..., version="arp/0.2")`. It raises `ValueError` for an `arp/0.2`
  receipt that breaks either rule as far as the receipt alone shows, and for a version
  it does not implement.
- `verify_receipt` and `verify_authority_chain` apply the rules to an `arp/0.2`
  receipt. Failures are at stage `authority_chain`.
- `verify_receipt(r, accept_versions=("arp/0.2",))`. The issuer chooses the version,
  so an agent with no grant can still issue a purchase as `arp/0.1`, and it verifies as
  it always has. A verifier that relies on the new rules says which versions it
  accepts; any other is rejected at stage `structure`. The default accepts both.
- `verify_direct_grant` accepts an `arp/0.2` action with its grant and applies the
  two rules to it.
- For an `arp/0.2` action the grant's `outcome` must be `completed`.
- **The issuer also chooses the category.** The grant rule covers the four categories
  above and nothing else. An `arp/0.2` receipt for the same spending under `other` or
  `subscription_changed` verifies without a grant, and tolerant mode treats a
  misspelt category as `other`. Check `action.category` yourself, in strict mode.
- Not checked: that the grant's `issued_at` is before the action's. Both dates are
  self-asserted (`spec/arp/0.2/spec.md` §6).
- New names: `ARP_VERSION_0_2`, `SUPPORTED_VERSIONS`, `HIGH_STAKES_CATEGORIES`,
  `AUTHORITY_CATEGORIES`.

### Behaviour changes for existing callers

- **`arp/0.2` is accepted.** `verify_receipt` rejected any `version` other than
  `arp/0.1` at stage `structure`. A deployment that must keep refusing `arp/0.2`
  receipts passes `accept_versions=("arp/0.1",)`.
- **A grant must itself be a valid receipt (spec 0.1 §4.5 step 2), for `arp/0.1`
  actions too.** The authority check verified the grant's signature and read the
  members it needed. A principal-signed object with an unknown `version`, or with a
  required member missing, could authorize an action. The grant now has to pass the
  structure check of `verify_receipt` (strict) first, and is rejected at stage
  `authority_chain` with `is not a valid receipt` otherwise. An `arp/0.2` grant that
  its principal did not issue authorizes nothing, also for an `arp/0.1` action and
  also when its issuer is in `trusted_grant_issuers`.
- **`verify_authority_chain(r, None)` raises `TypeError`.** It raised `AttributeError`
  by accident before. `grants` must be a mapping; an empty one is a verifier that
  holds no grants.
- **A co-signer's `grants=` index is no longer the only source of grants** when a
  request carries its own (see below). On 0.6.2 a receipt naming a grant outside the
  index was refused. `accept_carried_grants=False` keeps that behaviour.
- **`witness_receipt` pins a post-quantum key only when it co-signs.** With
  `pq_pin_new=True` it pinned the issuer's key as soon as the receipt verified, also
  for a request it then refused as `not_counterparty`, declined or left pending.
  Nothing is pinned for those now, for the issuer or for a grant's issuer.

### New: a grant can travel with the receipt (`spec/arp/0.2/spec.md` §5)

A counterparty asked to co-sign an `arp/0.2` purchase needs the buyer's grant.

- `cosign_request(receipt, grants=[...])` adds an optional `grants` member to the
  request. `answer_cosign_request` adds carried grants to its `grants` option before it
  verifies. A carried grant counts only if the receipt's principal signed it, a grant
  the co-signer already holds under the same `receipt_id` is kept, and revocation
  status is never taken from the request. A malformed `grants` member is
  `malformed_request`.
- A co-signer that passes `revocations` or `trusted_grant_issuers` and no `grants` of
  its own no longer gets `ValueError` from `answer_cosign_request`: the grant index is
  the carried grants, or empty. Otherwise the sender would decide whether the call
  raises, by sending a grant or not. A receipt that names a grant nobody supplied is
  refused as `invalid_receipt`.
- `answer_cosign_request(..., counterpart_grants=[...])` sends the co-signer's own
  grants with its counterpart receipt. `apply_cosign_response(receipt, response,
  **verify_options)` now takes verify options and uses the grants a response carries
  when it checks the counterpart.
- `issue_counterpart(..., verify_options={...})`. Before this, the original and the
  pair were verified with no options, so an `arp/0.2` purchase could not be given a
  counterpart at all.
- `carried_grants(message)` and `MAX_CARRIED_GRANTS` (8). Verify a carried grant
  before you store it in an index you keep.
- `accept_carried_grants=False` on `answer_cosign_request` and
  `apply_cosign_response` ignores the member, so only grants you hold count.
- A request for a receipt this witness already co-signed is answered from its log
  without verifying again, as before: no grant, revocation or `accept_versions` is
  applied to a replay. The co-signature had already been given.
- The request and response `type` values are unchanged. An older counterparty ignores
  the member.

### Conformance harness and CLI

- `conformance.arp.verify_receipt(receipt, grants=..., revocations=...)` and
  `verify_authority`, with failures at stage `authority`. The harness picks the schema
  by `version` and reports an unknown one as `unsupported version`.
  `conformance.arp.cosign.verify_pair` takes `grants` and `revocations`, and
  `check_cosign_request` is the receiver's check of a request that carries grants.
- `schema/arp/0.2/receipt.schema.json` fixes `version` and refers to the 0.1 schemas
  for every other member.
- `arp issue`, `arp grant` and `arp revoke` take `--arp-version`. `arp verify` uses the
  grants and revocations in the file it is given. `arp vectors list` and `arp vectors
  run` take `--corpus 0.2`.

### Vectors

`vectors/arp/0.2/` has 32 vectors, each with the `grants` and `revocations` its
verifier holds: 12 that verify, 19 that fail an authority rule with a valid signature
(`authority_fail`), and one with an unknown version. Nine of them sit on a boundary
(expiry at the action's instant, a revocation at the same instant, a revocation with
a bad signature, a grant of an unknown version) so that a nearly correct verifier
fails at least one. `vectors/arp/0.2-cosign/` has 8 co-sign requests that carry
grants. `vectors/arp/0.1/` is unchanged, and so is the badge's `suite_digest`, which
pins that corpus only.

## 0.6.2 — an identifier has one accepted form

### Behaviour change: `verify_receipt` checks every identifier's format (spec §3.3)

`verify_receipt` now rejects, at stage `structure`, a receipt whose `receipt_id`,
`issuer_did`, `principal_did`, `issued_at`, `previous_receipt_hash`,
`action.counterparty_did`, `action.reversal_of_receipt_id` or
`action.granted_by_receipt_id` does not match its format as a whole. Strict and
tolerant mode apply the same check.

- **What was accepted before.** A `receipt_id` followed by a line feed, validly
  signed. The id was checked with a pattern ending in `$`, and in Python `$` also
  matches before a final line feed. Two receipts could carry what reads as the same
  id. The other identifiers were checked only by the stage that used them, so a
  receipt verified with no `grants`, `originals` or chain context could carry a
  malformed one.
- **`issued_at` must name a real instant.** `2026-13-45T99:99:99Z` has the right
  shape and was accepted when no `now` was supplied. It is rejected, as is a leap
  second (`:60`), which cannot be compared with another instant.
- **Stage names.** A malformed identifier that used to be reported by a later stage
  (`signature` for a bad `issuer_did`, `freshness` for a bad `issued_at`,
  `authority_chain` or `reversal` for a bad reference) is now reported as
  `structure`, because that stage runs first. The standalone functions
  (`verify_signature`, `verify_freshness`, `verify_reversal`,
  `verify_authority_chain`) report as before.
- **Not checked by the library:** the shape of `evidence`, `jurisdiction`,
  `accessibility` and `extensions` members other than the ones named above. The JSON
  Schemas in `schema/arp/0.1/` constrain them, and the conformance harness
  (`conformance.arp.verify_receipt`, the `conformance` extra) validates a receipt
  against those schemas. A witness entry is checked when it is used
  (`sm_arp.vrp.is_corroborated`).

### Conformance harness

- Schema patterns match the whole value. The harness rewrites each pattern's final
  `$` to the end-of-input anchor when it loads the schemas, which covers `pattern`
  and extension keys (`patternProperties`). A patterned member followed by a line
  feed is a `schema` failure.
- `issued_at` must name a real instant (stage `schema`).

### Vectors

`vectors/arp/0.1/` has 34 vectors. New, all negative and all validly signed over what
they say:

| Vector | What it carries | Expected |
|---|---|---|
| `31-small-order-issuer-key` | an issuer key nobody holds; `R = identity, S = 0` | signature |
| `32-issuer-did-trailing-newline` | `issuer_did` plus a line feed | schema |
| `33-receipt-id-trailing-newline` | `receipt_id` plus a line feed | schema |
| `34-issued-at-names-no-instant` | `issued_at` is `2026-13-45T99:99:99Z` | schema |

0.6.1 already rejected `31` and `32`, and accepted `33` and `34`. The badge's
`suite_digest` changes with the corpus.

## 0.6.1 — who may grant, two agents co-signing, `sm-rep/0.3`

### Behaviour change: a grant counts only when its principal issued it (spec §4.5 step 3a)

`verify_authority_chain`, and `verify_receipt(..., grants=...)`, now reject an action
whose grant was not issued by the principal the grant names. Until now the check
verified the grant's signature under the grant's own `issuer_did` and compared the two
`principal_did` values, and nothing tied the two together. An agent could sign an
`authority_granted` receipt that named any principal, name itself as the grantee, and
have its actions pass the chain check. A verifier that took grants from the party
presenting the action was open to this. `verify_direct_grant` already required the
grant's issuer to be its principal and is unchanged.

- **What is rejected now:** a grant whose `issuer_did` differs from its
  `principal_did`. Stage `authority_chain`, detail `grant … was not issued by its
  principal`.
- **If your grants are issued by a delegate** (an operator or a service that signs
  grants on a principal's behalf), pass the DIDs you trust to do that:
  `verify_authority_chain(r, grants, trusted_grant_issuers=[operator_did])`, and the
  same argument on `verify_receipt`. A grant issued by one of them is accepted for any
  principal it names, so list only issuers you trust that far. The list is the
  verifier's own configuration; nothing in a receipt can add to it.
- **Unchanged:** an action with no `granted_by_receipt_id` still passes the chain check
  (authority chains are optional in ARP 0.1). A verifier that requires a grant for
  some category has to refuse such an action itself.

### `revocations` cannot silently lose what it was given

The `revocations` argument (new in this release, below) is read once per call into a
tuple. A single revocation receipt passed on its own counts as one revocation; read as
"a mapping of receipts" it would have been dropped. Text, and a one-shot iterator such
as a generator, raise `TypeError`: an iterator is empty the second time it is read, so
one reused for a second verification would have revoked nothing there.

### `sm-rep/0.3`: the subject's own receipts, and a pair counted once

New opt-in scoring method `sm_arp.vrp.SCORING_METHOD_V3` (`sm-rep/0.3`). It is the 0.2
method (corroborated, collusion-severed) with two more rules:

- **A receipt earns weight only in the ledger of its own issuer or principal.** Under
  0.1 and 0.2 every receipt in the list is scored, whoever issued it: a ledger whose
  `subject` is one agent and whose receipts were all issued by another, for another,
  recomputes and verifies with their weight. Under 0.3 a receipt earns only when the
  ledger's `subject` is its `issuer_did` or its `principal_did`. Other receipts still
  shape the collusion graph; they earn nothing. Changing the `subject` of a 0.3 ledger
  is a `score_mismatch`.
- **A receipt that carries the counterpart link earns nothing and adds no edge to the
  collusion graph** (`spec/arp/0.1/cosign.md` §5). When both agents record one
  interaction, 0.2 counts it twice, and the two edges make an honest pair look like two
  agents vouching for each other, which collusion severance removes.

`corroboration_rate` under 0.3 is the share of the receipts that could earn (valid, the
subject's, not a counterpart) that do. `validity_rate` is unchanged.

New in `sm_arp.vrp`: `SCORING_METHOD_V3`, `reputation_score_v3`,
`corroboration_rate_v3`, `is_pair_aware_method`, `publishes_corroboration_rate`.
`build_ledger(..., method=SCORING_METHOD_V3)` writes it; `verify_ledger` recomputes it
and refuses a 0.3 ledger whose `subject` is not a non-empty string
(`not_recomputable`). The method has one name. Nothing writes it by default, and the
0.1 and 0.2 methods, under both of their names, score exactly as before.
`is_corroborated_method` stays false for `sm-rep/0.3`, so code that uses it to pick the
0.2 formula never applies that formula to a 0.3 ledger. sm-arp 0.6.0 refuses the new
name; 0.5.2 and earlier score any name they do not know with the 0.1 formula, so
upgrade verifiers before any issuer writes it (README, "Upgrading").

### `verify_direct_grant` can refuse a revoked grant

`verify_direct_grant(..., revocations=...)` takes the `authority_revoked` receipts the
verifier holds, as `verify_receipt` does. The grant is refused when its principal
revoked it before the trusted instant `at`, the instant its expiry is measured against,
under the conditions of §4.5 step 8. Without `revocations` nothing changes.

### Two agents: a co-signer that checks, an exchange, and the counterparty's own receipt

New module `sm_arp.cosign`, specified in the new optional companion
`spec/arp/0.1/cosign.md`. Everything is additive: the wire version stays `arp/0.1`,
no existing function changes, and every receipt involved is a valid `arp/0.1` receipt
for a verifier that has never heard of the companion.

- **`witness_receipt(receipt, witness, *, confirm, log=None, **verify_options)`** is
  co-signing that checks first. It verifies the receipt, refuses one that does not name
  the signer as `action.counterparty_did`, asks the application's `confirm` whether the
  interaction happened (`True` co-signs, `False` declines, `None` is "not yet"), stores
  the receipt with the co-signature in `log`, and only then returns the co-signature.
  It refuses a second version of a receipt the log already holds (`conflict`), and says
  so only for a receipt that verified and names the signer, so a forged receipt cannot
  be used to ask what the log holds. A receipt already co-signed is answered from the
  log (`CosignResult.fresh` is `False`): `confirm` is not asked again and the freshness
  window is not applied again, so a retry after the window still gets its answer. The
  existing `sm_arp.vrp.cosign_receipt` is unchanged and still signs whatever it is
  handed; use `witness_receipt` when the receipt came from another agent.
- **Receipts from agents you do not trust.** Before any other work the co-signer
  refuses a receipt nested more than `MAX_RECEIPT_DEPTH` (64) levels deep, one whose
  `receipt_id` or `issuer_did` is not a string, and one whose `evidence` cannot take a
  co-signature. That includes `"evidence": {}`: with a co-signature as its only
  content, `evidence` is dropped from the signed form and the issuer's signature would
  stop verifying. None of these raise. A `signature` longer than a base64 Ed25519
  signature is not decoded.
- **The exchange.** `cosign_request(receipt)`, `answer_cosign_request(request, witness,
  confirm=...)` and `apply_cosign_response(receipt, response)` are the request and
  response one agent sends another. They are plain JSON objects and name no transport;
  `COSIGN_METHOD` (`arp/cosign`) and `COSIGN_CAPABILITY` are the names for transports
  that need one. A response is `cosigned`, `pending` or `refused`. Only a co-signature
  that verifies under the counterparty's key changes the receipt, so a forged response
  cannot add one. `attach_witness(receipt, entry)` is that check on its own. The
  `counterpart` callback of `answer_cosign_request` runs only when the call made the
  co-signature, never for an answer from the log, so a replayed request makes the
  counterparty sign nothing new; if the callback raises, the co-signature (already
  recorded) is still returned. A refusal `reason` outside `COSIGN_REFUSAL_REASONS` is
  reported as plain `refused`.
- **The counterparty's own receipt.** `issue_counterpart(issuer, original,
  principal_did=..., action=...)` issues the counterparty's receipt for its own
  principal, with `extensions["stellarminds.ai.counterpart"]` pointing at the original
  by `receipt_hash`. `verify_counterpart(receipt, original)` (stage `counterpart`)
  checks the link and that the two mirror each other: parties, categories
  (`COUNTERPART_CATEGORIES`), and amounts that add up to zero. `issue_counterpart`
  refuses an original that does not verify. `counterpart_link`,
  `counterpart_of` and `is_counterpart` are the small pieces.
- **Reputation.** `cosign.md` §5 says a scoring profile counts a linked pair once and
  gives the counterpart no weight. `sm-rep/0.3` (above) applies it. The 0.1 and 0.2
  methods predate the extension and do not, so a ledger scored with them should not
  include counterpart receipts.
- **Spec, schema, vectors.** `spec/arp/0.1/cosign.md`; §12.4 of `spec.md` lists the
  extension; `schema/arp/0.1/cosign.schema.json`; `vectors/arp/0.1-cosign/` (11
  vectors, generated by `conformance/arp/_cosign_vector_gen.py`), run through
  `conformance/arp/cosign.py`, which does not import this library, by
  `conformance/arp/test_arp_v01_cosign.py`, and through the library by
  `sm_arp/tests/test_cosign_vectors.py`.

### `receipt_hash(receipt)` — the hash other records cite a receipt by

New `sm_arp.receipt_hash(receipt)`: 64 lowercase hex characters, the §6.4 chain-link
digest without its `sha256:` prefix. It covers the issuer's signature and leaves out
detached witness co-signatures, so a co-signature added later does not change what an
earlier citation points at. It is for a record that cites a receipt as evidence and
needs one agreed way to name it. It adds no new hash:
`"sha256:" + receipt_hash(r) == chain_link(r)`.

### One signature, one spelling (spec §6.3 step 4)

A verifier now rejects a `signature` whose base64 text is not the canonical encoding
of its bytes. Until now 15 other spellings of every signature verified: the last
base64 character of a 64-byte value carries four unused bits, and the decoder ignored
them. The signature is inside the bytes a chain link hashes (§6.4), so anyone holding
a receipt could produce copies that verified and hashed differently. A log or store
keyed by that hash would treat them as different receipts, and a successor's
`previous_receipt_hash` would not match the re-spelled copy.

- **`verify_receipt` and `verify_signature`** reject such a receipt at stage
  `signature`. Receipts issued by this library, at any version, are unaffected:
  `issue_receipt` has always written the canonical encoding, and the 29 existing
  vectors are byte-identical.
- **Witness co-signatures and VRP attestations** follow the same rule:
  `is_corroborated` and the attestation check ignore a non-canonical signature. A
  witness entry is outside the chain link, so this is for consistency, not because
  it changed a hash.
- **Not affected:** the post-quantum `sig`. It sits in `extensions`, inside the body
  the Ed25519 signature covers, so it cannot be re-spelled without breaking that.
- **New vector `30-noncanonical-signature-encoding`** (expected `signature_fail`),
  and the same check in the conformance harness. The corpus is now 30 vectors, which
  changes the badge `suite_digest`. An implementation that passed the 29 and decodes
  base64 leniently fails this one.

### Revoked grants are now rejected (spec §4.5 step 8)

Step 8 of the authority chain check, "confirm no `authority_revoked` receipt has been
issued … before this receipt's `issued_at`", has been in the spec since 0.1 and was
never implemented. A grant the principal had revoked kept authorizing actions until
it expired. The wire format does not change.

- **`verify_receipt(..., grants=, revocations=)`** and
  **`verify_authority_chain(r, grants, revocations=)`**. `revocations` is the
  `authority_revoked` receipts the verifier holds: a list or tuple of receipts, a
  mapping whose values are receipts, or one receipt. An action whose grant was revoked before the
  action's `issued_at` is rejected at stage `authority_chain`.
- **Which revocations count** (new "Revocation rule" in spec §4.5). The receipt names
  the grant in `machine_payload.revokes_receipt_id`; its `principal_did` and
  `issuer_did` are both the grant's `principal_did`; its Ed25519 signature verifies;
  and its `issued_at` is earlier than the action's, compared as instants. Anything
  else is ignored. A revocation at the same instant as the action, or later, does not
  reach back. One whose `issued_at` does not parse is treated as earlier.
- **Opt-in, like `originals` and `prior`.** Without `revocations` the step is not
  evaluated and an accepted result says nothing about revocation. The library does not
  fetch revocations or know whether the set it was given is complete.
  `verify_receipt(revocations=...)` without `grants` raises `ValueError`.
- **Post-quantum policy.** A revocation needs only its Ed25519 signature under every
  `pq_policy`, because honouring it only removes authority. Its signature report is in
  `pq_dependencies` with the new role `"revocation"`.
- **Not covered.** The conformance
  harness and CLI do not check the authority chain at all, so no vector exercises this;
  the coverage is `sm_arp/tests/test_revocation.py`. Both timestamps are self-asserted,
  so a revoked agent can backdate an action; pass `now` when accepting live events.
## 0.6.0 — neutral wire names, phase 1: new names accepted and opt-in

### Changed

- **Two-phase rename of the reputation profile's wire names.**
  `nanda-rep/0.1` → `sm-rep/0.1`, `nanda-rep/0.2` → `sm-rep/0.2`,
  `application/vnd.nanda.receipts-ledger+json` → `application/vnd.sm.receipts-ledger+json`.
  In this release (phase 1) the defaults are unchanged: `SCORING_METHOD`,
  `SCORING_METHOD_V2` and `LEDGER_MEDIA_TYPE` keep their 0.5.2 values, so the default
  output of `build_ledger` and `facet_from_ledger` is what 0.5.2 wrote. In 0.7.0
  (phase 2) the defaults become the new names.
- **`verify_ledger` refuses an unknown scoring method** (new stage
  `unsupported_method`), instead of scoring it with the 0.1 formula. Only the four
  names of 0.1 and 0.2 are accepted; a ledger without `scoring_method` is still the 0.1
  method. `build_ledger` raises `ValueError` for an unknown method, and
  `facet_from_ledger` for an unknown media type. Before, a ledger that claimed a
  corroborated method under a name the verifier did not know passed without the
  corroboration gate.
- The conformance badge path in the README and `spec/arp/0.1/conformance.md` is
  `.sm/conformance.json` (was `.nanda/conformance.json`), as in sm-conformance 0.6.0.

- **`verify_ledger` refuses a `corroboration_rate` on a 0.1 ledger** (`score_mismatch`),
  whether its method is missing or a 0.1 name. The 0.1 method never checks that field,
  so before this a forged `corroboration_rate` survived an accepted verdict.

### Added

- `verify_ledger(..., expected_method=...)`: the method the caller relies on (for
  example a facet's `scoring_method`). A ledger scored with another method is
  `method_mismatch`; the old and new names of a method count as one. An unknown
  `expected_method` raises `ValueError`. `LedgerVerification.method` reports the method
  actually applied, by its new name. The spec now requires a facet's method to be its
  ledger's method (`spec/arp/0.1/README.md`).
- The new names, opt-in for writing: `NEUTRAL_SCORING_METHOD`,
  `NEUTRAL_SCORING_METHOD_V2`, `NEUTRAL_LEDGER_MEDIA_TYPE`;
  `facet_from_ledger(..., ledger_media_type=...)`.
- `LEGACY_SCORING_METHOD`, `LEGACY_SCORING_METHOD_V2`, `LEGACY_LEDGER_MEDIA_TYPE`,
  `SCORING_METHOD_ALIASES`, `KNOWN_SCORING_METHODS`, `LEDGER_MEDIA_TYPES`,
  `canonical_scoring_method`, `is_corroborated_method`, `is_known_scoring_method` and
  `is_ledger_media_type`.

### Compatibility

- Every reader accepts both names and treats each old name exactly as its new name.
  A value already in a ledger, a facet or a signed record is never rewritten, so
  stored data keeps verifying byte for byte.
- **Older verifiers and the new names.** sm-arp 0.5.2 and earlier score `sm-rep/0.2`
  (and every name they do not know) with the 0.1 formula and do not check
  corroboration, so a ledger labelled `sm-rep/0.2` can pass them without the
  corroboration gate. Upgrade every verifier (and every sm-parc gate, to 0.5.x) before
  any issuer writes the new names. Never upgrade sm-arp alone next to sm-parc 0.4.x.
- `SCORING_METHOD_V2` is the default name: `nanda-rep/0.2` in 0.6.x, `sm-rep/0.2` from
  0.7.0. Compare stored names with `is_corroborated_method`, not by equality with it.

### Deprecated

**Deprecation policy** (worded the same in sm-arp, sm-parc, sm-conformance and
sm-dissociation-receipt):

- **Verifying.** The old names are always accepted when verifying signed or stored
  data. Signed ledgers, credentials and badges live a long time, so verification of
  the old names is not removed.
- **Writing.** The old names stay the default for writing throughout the 0.6.x
  release line, and the new names are opt-in. The new names become the default in
  0.7.0.
- **Badge files.** This package ships no badge file. For a runtime that does, the
  sm-conformance rule applies: a runtime that ships `.nanda/conformance.json` keeps shipping it next to
  `.sm/conformance.json`, with identical bytes, through sm-conformance 0.6.x. From
  sm-conformance 0.7.0, shipping only `.sm/conformance.json` is the default.

The mapping is in `spec/arp/0.1/README.md`.

### Tests

- `sm_arp/tests/test_wire_names.py`, with two stored files:
  `sm_arp/tests/data/vrp-ledger-legacy-names.json`, written by the released 0.5.2 and
  pinned by SHA-256, which the default output of this release reproduces byte for byte;
  and `vrp-ledger-new-names.json`, the same scenario with the new names opted in. It
  includes the forged-ledger downgrade case. `test_scoring.py` and `test_vrp.py` are
  back to their 0.5.2 content and pass unchanged. The ARP receipt vectors are
  unchanged.

## 0.5.2 — key checks, RFC 3339 syntax, ledger verification

### Fixed

- **Ed25519 keys that identify nobody are refused.** `pubkey_from_did` (and so
  `verify_receipt`, `verify_signature`, the grant and original checks, witness
  co-signatures in `is_corroborated`, `verify_attestation` and the conformance harness)
  now rejects a `did:key` whose key is one of the 14 encodings of a small-order
  edwards25519 point, or whose y-coordinate is not below 2^255 - 19. Before, a receipt
  issued under the neutral-point key verified with one constant signature whatever it
  said. The check is `sm_arp.ed25519_key_problem(public_key)`; spec §6.3 step 2 states
  the rule.
- **Timestamps must be RFC 3339.** `grant_expires_at`, the freshness check and
  `verify_direct_grant` parsed with `datetime.fromisoformat`, which also takes ISO 8601
  forms that are not RFC 3339 (`20260103T000000Z`, `2026-01-03 00:00:00Z`,
  `2026-01-03T00:00Z`, week dates, `+01` offsets, comma fractions). They now accept
  exactly the schema's `rfc3339Timestamp` syntax. A leap second (`:60`) is refused, as
  before.
- **`verify_ledger` refuses a ledger that lists a receipt twice** (stage
  `duplicate_receipt`). `behavioral_merkle_root` duplicates the last node of an odd
  level, so repeating the last receipt left the root unchanged while each repeat added
  its weight to the score. `build_ledger` raises `ValueError` for such a list.
- **`verify_ledger` compares published scores as finite numbers.** A published `NaN`
  (or the string `"NaN"`) matched any recomputed score; it is now a `score_mismatch`, as
  is a string, a bool or `null`. A boolean `receipt_count` is a `count_mismatch`.
- `verify_ledger` and `verify_attestation` return a verdict, instead of raising, for a
  ledger, record or attestation that is not an object, receipts that are not objects or
  cannot be ordered, and a signed `version` that is not an integer. A signed claim with
  a `lifecycle` outside `active`/`suspended`/`revoked` or a non-integer `version`
  (`1.9`, `"2"`, `true`) is `attestation_invalid`; `1.9` used to be truncated to 1.
- The collusion-severance step finds strongly connected components without recursion.
  A corroboration path of more than about 1,000 identities raised `RecursionError`.

### Documentation

- `verify_authority_chain` states that §4.5 step 8 (revocation) is not checked there.
- The whitepaper no longer says that reordering a log changes its root (the root is
  order-independent by design) and explains the duplicate-receipt rule.

### Tests

- Reference vectors: RFC 8032 §7.1, RFC 8785 Appendix B and §3.2.3, an independently
  computed `behavioral_merkle_root` table (`tests/vectors/vrp_merkle_root.json`) and every
  rejected Ed25519 key encoding (`tests/vectors/ed25519_rejected_keys.json`). Boundary
  tests for grant expiry, the direct-grant interval, the severance thresholds and the
  ledger checks. Stored protocol vectors are byte-identical.

## 0.5.1 — trust on first use needs an issuer-aware resolver

### Changed

- **`pq_trust_inline_pub=True` together with a `pq_key_resolver` now needs an
  issuer-aware resolver** (spec `pq-signatures.md` §5.2). This tightens an opt-in path.
  A resolver that returns `None` for an unknown `kid` of an issuer whose keys it holds
  cannot be told apart from one that has never heard of the issuer, so with trust on
  first use the receipt's own `pub` could stand in for the enrolled key: accepted under
  `pq-required` and, with `pq_pin_new`, pinned. Such a combination now raises
  `ValueError` at call time, in `verify_receipt`, `verify_signature`,
  `verify_reversal`, `verify_authority_chain`, `verify_direct_grant`, `sm_arp.pq.check`
  and the conformance harness, unless the resolver carries
  `__sm_pq_issuer_aware__ = True`. The check runs with or without the `pq` extra.
- `pq_trust_inline_pub=True` without a resolver is unchanged (trust on first use; a pin
  still guards every later receipt). Verdicts on the default path
  (`pq_trust_inline_pub=False`) do not change.

### Added

- `pq_issuer_key_resolver({issuer_did: [multibase public key, ...]})`: a resolver over
  the ML-DSA keys trusted for each issuer. It returns a key only for the issuer it is
  listed under, raises `PQKeyNotEnrolledError` for any other `kid` of a listed issuer,
  answers `None` for an issuer it does not list, and is marked issuer-aware. It
  validates and bounds its input. `PQ_ISSUER_AWARE_MARKER` names the marker
  (`PQ_ISSUER_AWARE_ATTR` is kept as an alias), and `is_issuer_aware(resolver)` tells
  whether a resolver carries it; all three are exported from `sm_arp`.
- README and spec: `functools.partial`, lambdas and bound methods drop the marker (the
  call then raises); `functools.wraps` and `lru_cache` copy it, so such a wrapper must
  keep the contract. They also state what the helper does for an unknown `kid` of an
  enrolled issuer (`not-checked` under `auto`, rejected under `pq-required`).

The stored vectors are byte-identical, and no vector configuration changes: the one
configuration that sets `pq_trust_inline_pub` has no trusted keys, so no resolver.

## 0.5.0 — optional post-quantum signatures; verifier MUSTs: freshness, reversal issuer, append-only logs

### Post-quantum signatures (optional, additive)

A receipt can now carry a post-quantum signature, ML-DSA (FIPS 204), next to its
Ed25519 signature. Nothing is replaced. The wire version stays `arp/0.1`, identities
stay Ed25519 `did:key` values, and every receipt that verified before verifies now.
Without the new arguments, issuing is byte-for-byte unchanged and the 29 existing
vectors are byte-identical. Specified in `spec/arp/0.1/pq-signatures.md`.

- **The container lives in `extensions`.** A hybrid receipt has
  `extensions["stellarminds.ai.hybrid_signatures"] = {"v": 1, "signatures": [{"alg",
  "kid", "sig", "pub"?}]}`. `extensions` is inside the signed body (spec §12.1), so the
  Ed25519 signature covers the container, and a verifier that has never heard of it
  accepts the receipt as before. The released 0.4.0 verifier was run against the new
  vectors and reaches the documented verdict on each.
- **`issue_receipt(..., pq_signer=, include_pq_pub=True, extensions=)`.** `pq_signer` is
  an ML-DSA signer (or several) from the new `pq` extra. Signing is nested: ML-DSA
  signs the profile prefix plus the receipt's normal canonical bytes without any `sig`;
  the Ed25519 signature is then computed as always, over the finished container.
  `include_pq_pub=False` leaves the 1,952-byte public key out. `extensions` sets the
  receipt's §12.1 extensions object. New `pq_signing_input(receipt)`.
- **`verify_receipt(..., pq_policy="auto", pq_key_resolver=, pq_binding_store=,
  pq_trust_inline_pub=False, pq_pin_new=False)`**, and the same five keyword arguments
  on `verify_signature`, `verify_reversal`, `verify_authority_chain` and
  `verify_direct_grant`. The Ed25519 signature must verify under every policy. Then:
  - `"classical"` ignores the container, the resolver and the store;
  - `"auto"` (default) requires a container that can be checked to verify. A wrong
    signature, a `kid` that does not match the key, a malformed container or an unknown
    `alg` rejects. A container that cannot be checked (no `pq` extra, or no key) leaves
    the receipt accepted on its Ed25519 signature and reported as not checked. Without
    a resolver, the receipt's own `pub` is accepted as the key here, and reported as
    such; with a resolver that has no key for the issuer, it is not (`key-untrusted`);
  - `"pq-required"` requires a post-quantum signature that verifies **under a key the
    verifier trusts for the receipt's issuer**: one returned by `pq_key_resolver`, or
    the one pinned for the issuer in `pq_binding_store`. A missing container, key or
    `pq` extra rejects.
  The same policy, resolver, store and switches authenticate the receipts a verdict
  depends on: the original of a reversal and the grant of an authority chain, each
  under its own issuer. Their reports are in the new `VerifyResult.pq_dependencies`
  (`PQDependency`). An unknown policy raises `ValueError`, and so does
  `pq_trust_inline_pub` or `pq_pin_new` under `"classical"`, where neither could do
  anything. A post-quantum rejection is reported at the new `pq_signature` stage.
- **A key that only the receipt vouches for does not satisfy `pq-required`.** Whoever
  can forge the Ed25519 signature can replace the container with one made by an ML-DSA
  key of their own and put that key in `pub`. Such a signature is reported as
  `pq_status="not-checked"`, `pq_reason="key-untrusted"`, and the receipt is rejected
  unless another signature verifies under a trusted key. With neither a resolver nor a
  pin, `pq-required` rejects every receipt. `pq_trust_inline_pub=True` opts out of the
  rule; the key is then still reported as `inline`.
- **Trust on first use never overrides an enrolled issuer.** `pq_trust_inline_pub`
  applies only to an issuer the verifier has no record of. For a pinned issuer, a
  different key in the receipt is rejected (`binding-mismatch`). For an issuer whose
  keys the resolver holds, it is `not-checked` / `key-untrusted`: rejected under
  `pq-required`, accepted on Ed25519 under `auto`, and never pinned. A resolver tells
  the verifier that it holds keys for an issuer by raising the new
  `PQKeyNotEnrolledError` for a `kid` that is none of them, or by returning the
  issuer's key (the entry then fails, `kid-mismatch`); a resolver that returns `None`
  cannot be told apart from one that has never heard of the issuer.
- **A key is trusted for one issuer.** The resolver is
  `pq_key_resolver(issuer_did, alg, kid) -> bytes | None` and answers for the issuer of
  the receipt being checked: a key the verifier holds for one issuer never verifies a
  receipt, grant or original in another issuer's name, under `pq-required` or under
  `auto`. When it answers `None`, the receipt's own `pub` is not trusted in its place.
- **The key resolver is always asked, and its key wins.** The resolver
  is consulted for every signature, with or without `pub`. A `pub` that is not the key
  the resolver returned rejects the receipt (`key-conflict`). A resolver that raises,
  or returns something other than key bytes or `None`, rejects it (`resolver-error`)
  instead of raising or being read as "no key".
- **`VerifyResult` reports the two signatures separately.** New fields, all with
  defaults: `classical_ok`, `pq_present`, `pq_status` (`verified` / `failed` /
  `not-checked`), `pq_reason`, `pq_detail`, `pq_key_source` (`resolver` / `pinned` /
  `inline`, or `None`), `pq_pin_required`, and the property `pq_verified`. "Not
  checked" is never reported as verified, and `pq_verified` is `True` only for a key
  the verifier vouches for (`resolver` or `pinned`); a signature that verified only
  under the receipt's own key gives `None`. Positional construction and equality with
  `VerifyResult(ok, stage, detail)` are unchanged (the new fields do not take part in
  `==`). `pq_reason` values: `verified`, `policy-classical`, `no-container`,
  `key-unavailable`, `key-untrusted`, `backend-unavailable`, `malformed-container`,
  `unknown-alg`, `kid-mismatch`, `key-conflict`, `bad-signature`, `binding-mismatch`,
  `invalid-subject`, `resolver-error`, `canonicalizer-error`.
- **Key binding, without implicit pinning.** `pq_binding_store` holds one pinned ML-DSA
  key per `issuer_did`, looked up under the receipt's `issuer_did` in its canonical
  spelling (any other spelling of the same key is rejected, `invalid-subject`).
  Verification only reads the store. A pin is written by the caller, or by
  `pq_pin_new=True`: for an issuer without a pin, when the receipt is accepted and every
  post-quantum signature verified under a key the resolver returned for that issuer,
  the key of the strongest parameter set is pinned. A key that only the receipt's own
  `pub` vouches for is pinned only with `pq_trust_inline_pub=True` (trust on first
  use). The pin is written last, after every stage of the call has accepted the
  receipt: a receipt rejected for freshness, reversal, authority chain or hash chain,
  and the grant or original of a rejected receipt, leave no pin. `pq_pin_new` without
  a store raises `ValueError`. Nothing is ever pinned from a receipt whose Ed25519
  signature did not verify: the low-level `sm_arp.pq.check` never pins
  (`pin_new=True` raises `ValueError`), and the harness's `verify_pq_signatures`
  checks the Ed25519 signature first. When one verification pins for two issuers and
  another writer pins one of them in between, the verification is rejected and the
  pin already written for the other issuer stays; the spec (§6.3) and `PinStage`
  document this.
- **A pin makes `auto` strict for that issuer.** When the store holds a pin for the
  issuer, a signature from the pinned key must verify under `auto` as well as
  `pq-required`: a receipt with no container, with its container removed, or that cannot
  be checked is rejected (`pq_pin_required` is true), and a signature from any other key
  is rejected with `binding-mismatch`. Issuers without a pin are unaffected. This also
  holds when the `pq` extra is missing. The spec states the limit plainly: once Ed25519
  is breakable, a binding is only as good as the record of it made before that point.
- **Input limits.** A container is bounded before anything in it is decoded: at most 8
  signatures; `pub` 4,096, `sig` 8,192 and `kid` exactly 71 characters; 32 levels of
  nesting and 1,024 nested objects and arrays. A container over a limit is rejected as
  `malformed-container`. Issuing with more than 8 post-quantum signers is refused.
- **New optional extra `pq`** (`pip install 'sm-arp[pq]'`, which brings in
  `sm-signing[pq]>=0.3.1`). The core dependencies are unchanged. Without the extra the
  library imports and works: a container is reported as not checked under `auto`,
  rejected under `pq-required`, and issuing a hybrid receipt raises
  `PQUnavailableError`. An installed `sm-signing` older than 0.3.1 is treated the same
  way. New exports: `PQ_EXTENSION_KEY`, `PQ_KEY_SOURCES`, `PQ_POLICIES`, `PQ_PROFILE`,
  `PQKeyNotEnrolledError`, `PQKeyResolver`, `PQUnavailableError`, `pq_available`,
  `pq_signing_input`.
- **Verification no longer raises on hostile data.** A receipt that cannot be
  canonicalized (a NaN, a non-string member name, a lone surrogate, nesting too deep to
  process) is rejected at the `signature` stage; a wrong-typed `human_summary`,
  `outcome` or `category` at `structure`; a wrong-typed `granted_by_receipt_id` at
  `authority_chain`; a predecessor that cannot be canonicalized at `hash_chain`. The
  conformance harness returns a verdict for the same inputs.
- **`issuer_did` has one spelling and a length limit.** `pubkey_from_did` (and
  `vrp.pubkey_from_did_key`) refuse a non-string, anything longer than 64 characters
  before decoding it (base58 decoding costs the square of the length), and any spelling
  of a key other than the canonical one, such as one with trailing whitespace. New
  `identity.MAX_DID_KEY_CHARS`.
- **Command line.** `arp verify` gains `--pq-policy` and `--pq-key ISSUER_DID=MULTIBASE`
  and prints, for every accepted receipt, what its post-quantum signature established.
  A signature that was present but not checked is reported as not checked, and the
  summary then does not say "verified"; one that verifies only under the receipt's own
  key is reported as "key NOT trusted" and is not counted as verified. `arp render`
  gains the same `--pq-policy` and `--pq-key` options, marks both kinds of receipt
  `VERIFIED (Ed25519 only)`, and shows a receipt rejected for its post-quantum
  signature as `PQ SIGNATURE FAILED` or `PQ REQUIRED, NOT MET`, never with the
  outcome glyph.
- **Conformance.** Ten vectors for the profile in `vectors/arp/0.1-pq-signatures/`,
  each marked `"profile": "pq-signatures"` and stating both the verdict of a verifier
  without the profile and the verdict of one with it (`conformance.md` §2.1). The
  second is stated per verifier configuration: a vector that carries its key in `pub`
  is rejected under `pq-required` by a verifier with no key of its own
  (`key-untrusted`), and its `pq_variants` give the verdicts of a verifier whose
  resolver holds the key, whose store has a pin for the issuer, or that opted in to
  trusting `pub`, holds the key for a different issuer only, or holds another key for
  this issuer. Trusted keys are given per issuer (`pq_trusted_keys`). The harness gains
  `pq_policy` / `pq_key_resolver` / `pq_binding_store` / `pq_trust_inline_pub` /
  `pq_pin_new`, the `pq_signature` stage, `pq_key_source`, `classical_ok` and
  `pq_pin_required`; it applies the policy to the original of a reversal, writes pins
  only for an accepted receipt, and without the `pq` extra rejects only a pinned issuer,
  as the library does. The `arp/0.1` corpus, its count and its suite digest are
  unchanged. New schema `schema/arp/0.1/pq-signatures.schema.json` for the extension
  value, carrying the limits above; no existing schema changed.

### Verifier MUSTs: freshness, reversal issuer, append-only logs

Public API changes are additive except the log behaviour below. No receipt bytes,
signature or chain link changes; the 25 existing vectors are byte-identical.

- **`verify_receipt(..., now=, max_skew_seconds=)`: `issued_at` freshness** (spec §3.3,
  §6.3 step 6). When `now` (an aware `datetime`) is given, `issued_at` must be within
  `max_skew_seconds` (default 300, inclusive) of it; stale and forward-dated
  receipts fail at the new `freshness` stage. Without `now`, nothing changes and old
  receipts still verify for audit. A naive `now`, a negative or non-int window, or a
  window without `now` raise `ValueError`. New `verify_freshness`,
  `DEFAULT_MAX_SKEW_SECONDS`.
- **`verify_receipt(..., originals=)`: reversal issuer** (spec §4.2). With an index of
  held receipts keyed by `receipt_id`, a reversal whose original is held must come
  from the original's issuer. The original's key must match its `receipt_id` and its
  signature must verify. A self-reversal or non-string reference fails. Failures use
  the new `reversal` stage. A reversal whose original is not held is not evaluated.
  New `verify_reversal`.
- **Receipt logs no longer rewrite or fork.** `ReceiptLog.append` used
  `INSERT OR REPLACE`, so re-appending a different receipt under an existing
  `(issuer_did, receipt_id)` silently replaced it, and nothing checked
  `previous_receipt_hash`. Now, in one write transaction:
  - every log (`ReceiptLog`, `AgencyLog`, `IssuerLog`) refuses a rewrite (same id,
    different signed content), refuses a re-append that would drop witness
    co-signatures, and refuses a fork (a second receipt by one issuer claiming the
    same predecessor). Re-appending an identical receipt is still a no-op. A copy
    with extra witnesses (detached evidence, §5.1) updates the stored copy.
  - `IssuerLog` is now a subclass of `ReceiptLog` that also requires each receipt to
    extend the issuer's current head: no gaps, no link into another issuer's chain,
    no branch off an older receipt, no second genesis once the issuer chains.
    `AgencyLog` stays `ReceiptLog`, because a principal's log holds partial,
    possibly out-of-order chains.
  - malformed key fields (non-string ids, a `previous_receipt_hash` that is present
    but not `sha256:<64 hex>`) are refused instead of raising `KeyError` or a SQLite
    binding error. This includes an explicit `"previous_receipt_hash": null`: spec
    §6.4 says a genesis receipt omits the field, so the log refuses it as
    `malformed`, although `verify_receipt` still accepts such a receipt.
  - refusals raise the new `AppendRefused(ValueError)`, with `.reason` set to
    `malformed`, `rewrite`, `fork` or `discontinuity`.
  **Behaviour change:** code that relied on `append` overwriting a stored receipt,
  or on storing a forked chain, now gets `AppendRefused`.
- **Conformance harness** gains the same `now` / `max_skew_seconds` / `originals`
  inputs and the `freshness` / `reversal` stages. Vectors 26–29 added (25 → 29). The
  CLI's `vectors run` honours `verifier_now`, and `arp verify` checks the reversal
  rule against originals in the same file.
- **Spec text corrected** (spec changelog "Unreleased"): §10.3 no longer claims a
  redacted receipt keeps a verifiable signature, and §16 describes the Attested
  Action Envelope as sm-aae implements it.

## 0.4.0 — detached witness evidence, authenticated authority chain, strict structure (audit 2026-11)

Fixes every finding of the 2026-11 audit of sm-arp and its consumers (sm-oversight,
sm-dat, sm-parc). The minor bump is for the canonicalization change below; existing
receipts without witnesses are unaffected byte-for-byte (none of the 22 pre-existing
vectors was re-signed), and the public API is additive.

- **`evidence.witness_signatures` is detached from the issuer signature and the hash
  chain** (spec §5.1 / §6.1 / §6.4, spec changelog v0.1.1). `canonical_bytes(...)` now
  excludes `evidence.witness_signatures` for both `include_signature` settings, dropping
  an `evidence` object the removal leaves empty; `chain_link` therefore no longer moves
  when a witness lands. `vrp._corroboration_payload` is now literally
  `canonical_bytes(r, include_signature=False)`, so the issuer signature, the chain link
  and the VRP corroboration payload share one rule — the one sm-oversight's
  `_quorum_bytes` already used. Before: sm-oversight's `add_witness` and VRP's
  `cosign_receipt` both invalidated the issuer's signature of the receipt they
  co-signed. New public helper `detach_witnesses(receipt)`.
- **`is_corroborated` accepts `signer_did` as an alias for `witness_did`** (the key
  sm-oversight writes); `witness_did` governs when both are present and
  `cosign_receipt` keeps writing `witness_did`.
- **`verify_authority_chain` authenticates the grant.** It now verifies the grant
  receipt's Ed25519 signature, requires the index key to equal the grant's `receipt_id`,
  requires a present, non-empty `granted_to_did` equal to the action's `issuer_did`,
  requires `grant_expires_at` to be a present, aware RFC 3339 timestamp compared as an
  instant against the action's `issued_at` (absent/empty/unparseable expiry fails; it
  used to mean "never expires" and was compared as a string), and requires a non-empty
  `granted_scope` list. Malformed grant objects fail at the `authority_chain` stage
  instead of raising. `verify_direct_grant` is unchanged.
- **Strict mode rejects unknown top-level members** (spec §3 MUST; the schema already
  enforced it with `additionalProperties: false`). `KNOWN_TOP_LEVEL_MEMBERS` exported.
  Note: `issue_receipt(..., composition=...)` emits a member the spec does not define;
  such receipts were never schema-valid and now also fail strict library verification.
- **`verify_receipt(mode=...)` and the conformance harness reject unknown modes with
  `ValueError`** instead of silently behaving as tolerant; `arp verify --mode` exits 2.
  `VERIFIER_MODES` exported.
- **README** no longer claims `verify_receipt(r).ok` checks authority and hash chain by
  default; it documents what the default does and how to enable the rest.
- **Vectors 23–25** (`23-witnessed-receipt`, `24-witness-tampered`,
  `25-unknown-top-level-member`); corpus 22 → 25, suite digest changes accordingly.


## 0.3.4

Direct grants require the named principal to sign the grant receipt.

## 0.3.3

Add opt-in authenticated direct-grant verification with explicit time and DAT evaluation. Existing receipt bytes and chain hashes are preserved.

## 0.3.1 — readable receipts

- **`render(receipt) -> str`.** A one-line, human-readable rendering of any receipt —
  its date, the issuer's `human_summary`, and the outcome when it is not a plain
  completion. Domain-agnostic: ARP renders the summary the issuer wrote, and a domain
  layer can supply richer phrasing on top. Gives every consumer a consistent baseline.

## 0.3.0 — DAT bridge

- **DAT bridge (§4.5 / DAT SPEC §9.1).** An `authority_granted` receipt can now
  reference a Delegated Authority Token instead of inlining a flat scope:
  - `dat_digest(dat)` — canonical SHA-256 over the signed DAT envelope, the value
    a receipt commits to so the cheap on-network grant and the rich off-ledger DAT
    cannot be separated or swapped.
  - `dat_grant_payload(dat)` — builds the `authority_granted` `machine_payload`
    carrying both the DAT reference (`dat_grant_id` + `dat_digest`) and the thin
    fields (`granted_scope` / `grant_expires_at` / `granted_to_did`), so DAT-unaware
    verifiers still work.
  - `verify_authority_chain(..., *, dats=None, dat_verifier=None)` — opt-in hooks
    that verify the digest commitment, check `granted_scope` agrees with the DAT's
    categories, and delegate rich constraint evaluation to an injected
    `dat_verifier` (sm-arp never imports sm-dat). Passing neither preserves exact
    pre-bridge behaviour. Backward compatible.

## 0.2.3 — typed package, leaner wheel, enforced lint/types

- **Ships `py.typed`** — `sm_arp` is now a PEP 561 typed package, so downstream
  consumers (mypy/pyright) pick up its inline type hints with no stub workarounds.
- **Leaner wheel** — the dev-only test subpackage (`sm_arp.tests`) is no longer
  shipped in the published wheel; tests still run from source/editable in CI.
- **Enforced lint + types** — CI now runs ruff (`E,F,I,UP,B,SIM,C4,RUF`),
  `ruff format --check`, and mypy `--strict` over `sm_arp/`.
- Added `examples/full_set_demo.py` — a runnable end-to-end demonstration of the
  full ARP/VRP set (pricing, Ed25519 signing, hash-chained receipts, corroboration,
  reputation scoring + collusion severance, behavioral Merkle root, the
  `verifiable_receipts` facet, and attestation).

## 0.2.2 — commitment_* category consistency

The `commitment_entered` / `commitment_fulfilled` / `commitment_breached` action
categories were present in the normative JSON schema (`schema/arp/0.1/action.schema.json`),
weighted in `DEFAULT_CATEGORY_WEIGHTS`, and listed in spec §4.3 — but were missing from
`KNOWN_CATEGORIES` in `sm_arp/receipts.py`, so the strict library verifier rejected a
commitment receipt that the scorer was built to reward. The four sources now agree.

- `receipts.py`: add the three `commitment_*` categories to `KNOWN_CATEGORIES` (19 → 22),
  so commitment receipts strict-verify.
- spec §4.3: clarify the categories are valid in v0.1; only the detailed per-category
  `machine_payload` schema (the companion commitment spec) is deferred to v0.2.
- tests: `test_category_enumerations_agree` (drift guard pinning schema enum ==
  `KNOWN_CATEGORIES` == `DEFAULT_CATEGORY_WEIGHTS`) and
  `test_commitment_receipt_verifies_and_scores`.

### Docs

- WHITEPAPER: add §8 "Verifiable Reputation: From Receipts to Standing", covering
  the `sm_arp.vrp` reputation profile (commitment, self-attested `nanda-rep/0.1`,
  counterparty-corroborated + collusion-resistant `nanda-rep/0.2`, attestation)
  that shipped in 0.2.0 but was undocumented in the whitepaper. Abstract and the
  composition table updated to reference it; "normative reputation profile" added
  to Future Work.

## 0.2.1 — wheel ships only the library (no namespace pollution)

The published wheel now contains **only** the `sm_arp` library. Previously it also
shipped top-level `conformance` and `arp_cli` packages — a top-level `conformance`
collided with downstream consumers' own `conformance` modules, and because the wheel
didn't include the JSON schema files, the shadowing copy broke schema loading.

- `[tool.setuptools.packages.find] include = ["sm_arp*"]` (was `sm_arp*` + `conformance*`
  + `arp_cli*`).
- Removed the `arp` console-script entry point: the CLI (`arp_cli`) depends on the
  conformance harness and is now a repo/dev tool — run it from a checkout via
  `python -m arp_cli.cli`. The conformance harness, vectors, and schemas likewise stay
  in the repo (for `pytest conformance/`), just not in the wheel. `pip install -e .` for
  development still exposes all of it.

No library API change — `import sm_arp` / `sm_arp.vrp` is unchanged and now installs with
no extra top-level packages.

## 0.2.0 — VRP 0.3 counterparty-corroborated, collusion-resistant reputation

Brings `sm_arp.vrp` from VRP 0.1 to VRP 0.3 (`nanda-rep/0.2`): counterparty
corroboration, collusion severance, corroboration-gated scoring, and facts
attestation.

**§A — corroboration**
- `cosign_receipt(receipt, *, signing_key_bytes, witness_did=None)` — produce a
  counterparty co-signature (the `{witness_did, signature}` entry for
  `evidence.witness_signatures`).
- `is_corroborated(receipt)` — True iff a **distinct** counterparty co-signed the
  receipt and the signature verifies over the corroboration payload. Fully
  offline-recomputable from the receipt + the counterparty's `did:key`.

**§B — collusion severance.** Corroborations from collusion structure are voided:
build the corroboration graph, take its strongly-connected components, and sever any
component isolated from the honest anchor that is a dense ring (size ≥ 3, density
≥ 0.8) or a mutual-only pair.

**§C — scoring + ledger**
- `reputation_score_v2(receipts, *, is_valid, weights=…)` — category weights over
  GATED receipts (valid AND corroborated AND not collusion-severed).
- `corroboration_rate(receipts, *, is_valid)` — share of valid receipts that are
  corroborated and not severed.
- `build_ledger(..., method="nanda-rep/0.2")` now scores with §C and publishes
  `corroboration_rate`; `facet_from_ledger` carries it through; `verify_ledger`
  recomputes method-aware (rejects a tampered `corroboration_rate`). `method`
  defaults to `nanda-rep/0.1` — fully backward compatible.
- `did_key_from_pubkey(pubkey)` / `pubkey_from_did_key(did)` — the pubkey-bytes form
  of did:key derivation (agrees with `identity.did_from_sk`).
- `SCORING_METHOD_V2 = "nanda-rep/0.2"`.

A receipt is corroborated only when its counterparty (≠ issuer) signs the
**corroboration payload** — `JCS(receipt sans top-level "signature" and
`evidence.witness_signatures`)` — so a co-signer attests *what happened*, not the
issuer's signature. This is independent evidence the `nanda-rep/0.2` scoring method
requires before a receipt builds reputation.

No change to existing APIs; reuses `sm_arp.identity` for did:key. Still depends only
on the same three runtime libraries. Byte-exact output is pinned by embedded golden
vectors in `test_cosign.py` (§A) and `test_scoring.py` (§B/§C) — a corroboration or
score that diverged by a single byte would give an agent a different reputation
across implementations.

**Facts attestation (VRP 0.2 §A/§B)**
- `facts_digest(facts_record)`, `build_attestation(...)`, `verify_attestation(...)`,
  `AttestationVerification`, `LIFECYCLE_STATES`. An authority signs a facts record so
  a resolver establishes — without trusting any host — that this exact standing was
  vouched for, for this exact identity, over this exact ledger.

With this, `sm_arp.vrp` covers the full VRP 0.3 profile: corroboration, severance,
scoring, ledger, and attestation. Every layer is golden-pinned (`test_cosign.py`,
`test_scoring.py`, `test_attestation.py`).

## 0.1.x

ARP receipt envelope, did:key identity, IssuerLog, VRP 0.1 (`nanda-rep/0.1`)
scoring + behavioral Merkle root, and the conformance harness.
