# Task acceptance 0.1

Status: working draft implemented by the `0.9.0` SDK candidates. This optional
profile uses `arp/0.2`; it does not change either base ARP wire version.

## Identifiers and records

| Identifier | Value |
|---|---|
| Extension key | `agencyreceipts.ai.task_acceptance` |
| Profile | `task-acceptance/0.1` |
| Bundle format | `arp.task-exchange/0.1` |
| Acceptance policy | `artifact-and-criteria/0.1` |

The [payload schema](../../../packages/sm-arp-task/sm_arp_task/schemas/task-acceptance-0.1.json) defines required
members, types and limits. Unknown profile members or policy versions are rejected.
Each record carries `profile`, `kind` and `task_id` inside the extension.

| Kind | ARP category | Required bindings |
|---|---|---|
| `agreement` | `commitment_entered` | Requester/provider and their principals; decision signer; task digest; criteria and criteria digest; policy |
| `delivery` | `commitment_fulfilled` | Agreement hash; task ID; criteria digest; revision; artifacts |
| `decision` | `attestation_issued` | Agreement and delivery hashes; task ID; decision; criterion results; accepted artifact IDs |
| `dispute` | `attestation_issued` | Agreement hash; task ID; target record hash; evidence digests |

All carrier outcomes MUST be `completed`, except a delivery may also be `partial`.
An outcome alone never establishes acceptance.

```mermaid
flowchart LR
  A[Agreement + provider co-signature] --> D[Delivery + artifact hashes]
  D --> R[Recipient or agreed assessor decision]
  A -. party dispute .-> X[Disputed]
  D -. party dispute .-> X
  R -. party dispute .-> X
```

## Digests and signatures

References to ARP records use `chain_link`: `sha256:` plus lowercase SHA-256 over
RFC 8785 canonical JSON, including the issuer signature and excluding detached
witness signatures. Adding a witness does not change this reference.

`task_digest`, criterion `description_digest` and artifact digests commit to the
exact bytes supplied by the application. `criteria_digest` hashes the canonical
criteria array, preserving array order. Artifact metadata includes `id`, `digest`,
`size` in bytes and `media_type`; an optional `ref` is a locator, never fetched by
the verifier. Applications define and retain the task/criterion source bytes.

## Verification rules

1. Verify every supplied task record as strict `arp/0.2`. Validate its profile,
   carrier category and outcome. Conflicting records with the same issuer and
   receipt ID fail.
2. Verify direct grants when referenced. Any signer acting for a different
   principal MUST name a valid grant. Agreement issuance requires a grant even
   when requester and principal are the same. A grant MUST cover the signer and
   category and satisfy `grant.issued_at <= record.issued_at < grant_expires_at`.
   Held grants take precedence over carried grants with the same ID. Duplicate
   carried grant IDs fail. Only principal-signed, completed grants authorize.
3. Check held revocations using the base ARP rule. A principal-signed withdrawal
   before the action revokes the grant; an unparseable revocation time is treated
   conservatively as earlier. The verifier does not discover revocations.
4. The agreement's outer issuer/principal/counterparty MUST match its parties.
   Requester and provider MUST differ. A valid detached co-signature from the
   provider is required. Criterion IDs MUST be unique and their digest MUST match.
5. Each delivery MUST be signed by the agreed provider for its agreed principal,
   name the requester as counterparty, and match the agreement/task/criteria.
   Delivery time MUST be at or after the agreement and at or before an optional
   deadline. Revisions start at 1, are consecutive, and link through
   `previous_delivery`. Artifact IDs are unique within each delivery.
6. A decision MUST be signed by `decision_did` for the requester's principal and
   name the provider as counterparty. It binds one supplied delivery and cannot
   precede it. A separate assessor needs the applicable principal-issued grant.
   Each criterion appears exactly once. Result status is `pass`, `fail` or
   `not_checked`; evidence digests MUST name delivered artifacts. A `pass` needs
   at least one evidence digest.
7. `accepted` requires all artifact IDs to be accepted and every required
   criterion to have status `pass`. `partially_accepted` requires a nonempty
   accepted subset. `rejected` requires an empty accepted set. Distinct decisions
   for the same delivery conflict; an exact duplicate is idempotent.
8. A dispute MUST be signed by either agreed party for its agreed principal,
   identify the other party, bind a supplied agreement/delivery/decision and not
   precede its target. Any supplied dispute makes the exchange `disputed`.
   The profile defines no dispute-resolution event; do not discard evidence to
   manufacture an undisputed result.
9. Verify any [foreign evidence](../../../docs/agent-receipts-interop.md) referenced
   by deliveries. Missing, duplicate or unreferenced foreign objects fail.
10. Select the agreement and delivery using caller-held hashes. For the selected
    delivery, check the caller's artifact bytes against every declared size and
    digest. Do not derive trusted pins from an untrusted incoming bundle.

## Results and time

| Result | Meaning |
|---|---|
| `ok=false`, `state=invalid` | A supplied record, binding or required check failed |
| `ok=true`, `state=untrusted` | Valid supplied records, but the required caller pin is missing or mismatched |
| `state=agreed` | Verified, pinned agreement with no delivery and no dispute |
| `state=delivered` | Selected delivery has no decision |
| `state=accepted`, `partially_accepted`, `rejected` | Decision on the selected delivery |
| `state=disputed` | A supplied party dispute overrides every other state of a pinned exchange, including an agreement with no delivery (`reason=no_delivery`) |
| `accepted=true` | Selected state is `accepted` and all selected artifact bytes match |

`ok` is not permission to treat a task as accepted. Even `state=accepted` can have
`accepted=false` when artifact bytes are missing or mismatched. Inspect `checks`.

Without `now`, timestamps are issuer assertions. With `now`, the verifier applies
an inclusive ±300-second window to the selected decision, otherwise the selected
delivery, otherwise the agreement. Historical inputs are not all required to fall
inside that live window. Signed time ordering is checked in either mode.

Every timestamp is an instant in years 0001–9999 in UTC. One whose offset carries
it past either end is unparseable: on a record or grant it fails verification, and
on a revocation it is treated as earlier, as rule 3 says. A carried grant that no
record names is checked as a receipt only; its expiry is read when a record relies
on it.

`reason` is a short code. It never carries text from a parser or decoder.

## Caller responsibilities and bounds

Verification is offline and covers supplied evidence only. Applications MUST
retain their trusted pins, supply known disputes/revocations, and decide whether
history is complete enough for their use. A pin to an older delivery is an audit
of that revision, not proof it is the latest. Grant checks concern the claimed
action time, not continuing authority at the time of a later audit.

Criteria results are **attestations**. The verifier does not run the named
criterion verifier or establish real-world completion, independent time, artifact
safety, legal identity or global nonrevocation. A provider co-signature identifies
that key; delegation to its principal is checked on its delivery.

| Bound | Limit |
|---|---|
| JSON input | 1,048,576 UTF-8 bytes; depth 24; 20,000 value/container nodes |
| Bundled deliveries, decisions, disputes, grants, foreign receipts | 64 each |
| Criteria / delivery revisions | 64 |
| Artifacts per delivery | 128 |
| Foreign references per delivery | 16 |
| Integral JSON values | Absolute value ≤ 9,007,199,254,740,991 |

Task-profile receipts use integral JSON numbers; `1` and `1.0` canonicalize equally.
Foreign receipts and grant evidence may contain finite fractional numbers. Duplicate
JSON members, invalid Unicode and non-finite numbers are rejected by the bounded
input parser. Use the SDK parser for raw JSON; duplicates cannot be detected after
another parser has discarded them.

See [API reference](../../../docs/task-api.md) and
[interoperability procedure](../../../interop/README.md). These checks do not award
a base-ARP badge or establish independent adoption.
