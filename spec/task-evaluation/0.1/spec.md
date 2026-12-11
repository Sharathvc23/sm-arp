# Task evaluation 0.1

Status: experimental Python and Node reference profile. This is a detached evaluator
attestation for one criterion of a [task-acceptance/0.1](../../task-acceptance/0.1/spec.md)
exchange. It does not alter the recipient's signed decision or the meaning of
`verify_exchange(...).accepted`.

## Trust and result

The relying party holds a policy object and its expected SHA-256 digest, the
agreement and delivery hashes, artifact bytes, and any separate evaluator
evidence bytes. The policy lists trusted evaluator keys and pinned implementation,
input and environment commitments for every criterion. The statement cannot
enroll its own evaluator key or policy. A `did:key` authenticates a signing key;
whether the evaluator is organizationally independent is the relying party's
decision.

`verify_evaluations` first verifies the exchange with the caller's pins and
artifact bytes. It then returns a separate `assurance`: `attested_pass`,
`attested_fail`, `unknown`, or `invalid`. `attested_pass` requires a valid `pass`
statement and available, digest-matching evidence bytes for every required
criterion. A missing, `not_checked`, stale or evidence-unavailable statement
gives `unknown` unless another required criterion has an authenticated `fail`.
Invalid bindings, signatures, policy pins, or contradictory statements give
`invalid`. Recipient acceptance remains in the nested `exchange` result.

An attested pass means the trusted key claimed the named evaluator returned
`pass` on the committed inputs. The SDK does not execute that evaluator or
establish objective correctness, safety or real-world completion. A human
review is an authenticated human claim, not a reproducible computation.

## Policy and statement

The policy is canonical JSON with exactly `format` and `rules`. Its format is
`arp.task-evaluator-policy/0.1`. `rules` has exactly one entry for every criterion
ID in the agreement. Each rule has exactly `evaluators` (sorted unique Ed25519
`did:key` values), `implementation_digest`, `input_digest`, and
`environment_digest` (lowercase `sha256:` digests). There are at most 64 rules
and 16 evaluator keys per rule. The caller pins SHA-256 of the complete RFC 8785
canonical policy. The policy itself is not signed by this profile.

A statement has exactly these members:

| Member | Binding |
|---|---|
| `format` | `arp.task-evaluation/0.1` |
| `policy_digest` | Caller-pinned canonical policy |
| `agreement`, `delivery`, `task_id` | Selected signed task exchange |
| `criterion_id`, `description_digest`, `verifier`, `verifier_version` | Selected agreement criterion |
| `artifact_digests` | Sorted unique digests of all selected delivery artifacts |
| `evaluator_did` | Key allowed by that criterion's caller-held policy rule |
| `implementation_digest`, `input_digest`, `environment_digest` | That policy rule's commitments |
| `result` | `pass`, `fail`, or `not_checked` |
| `evidence_digests` | Sorted unique evidence-byte digests; nonempty for `pass`, empty for `not_checked` |
| `observed_at` | Evaluator-asserted RFC 3339 time, no earlier than delivery issuance |
| `signature` | Base64 Ed25519 over the domain-separated canonical body; only the canonical padded spelling of the 64 bytes is accepted |

The signature input is the bytes
`"ARP task evaluation 0.1\0" || canonical(statement_without_signature)`.
The verifier uses the public key from `evaluator_did`, then checks that key
against the caller's pinned policy. It refuses unknown members. Exact repeated
statements are idempotent; different statements for one criterion conflict.
The bounded JSON parser limits each input to 1 MiB, depth 24 and 20,000 nodes.
There are at most 64 statements in one verification call.

Evidence digests may name delivered artifacts or separate bytes supplied by
the caller. For `pass`, unavailable evidence keeps assurance `unknown`. A signed
`fail` stands whether or not the caller holds its evidence. Supplied bytes that
do not match their claimed digest invalidate the result for any statement, even
when other evidence it names is unavailable. `reason` is a short code and never
carries text from a parser or decoder. The verifier
does not fetch evidence or infer its quality. `observed_at` is signer asserted;
the caller may supply a trusted local check time and maximum age. A statement
claimed more than five minutes in the future is refused when a check time is
supplied. Times are compared to the microsecond; further fractional digits are
ignored.

The [shared evaluator vectors](../../../vectors/task-evaluation/0.1/python-signed.json)
cover positive results, unavailable evidence, stale and future timestamps,
substitution under valid evaluator signatures, a tampered signature, policy
pinning, and conflicting claims. Python and Node verify the same cases; both
SDKs are maintained in this repository, so this is format interoperability
rather than independent external conformance.
