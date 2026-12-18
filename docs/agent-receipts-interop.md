# Agent Receipts adapter

The Python and Node candidates verify a bounded subset of Agent Receipts `0.7.0`.
The upstream schema is pinned to Obsigna commit
`ebe907259b19de0be688311a2e95cb77e1f23ae8`. Its source and MIT license are retained in
[provenance metadata](../packages/sm-arp-task/sm_arp_task/schemas/agent-receipts-provenance.json).

## Preserve and bind

Keep the original foreign receipt, including its proof. `reference` in Python
(`foreignReference` in Node) creates a `supporting_evidence` reference containing
its format, version, canonicalization, digest, issuer and receipt ID. It checks
shape/version but does not authenticate the signature.

The reference digest covers RFC 8785 canonical JSON of the **entire** foreign
receipt, including proof metadata. Put that reference in a delivery's
`external_receipts` and the original object in the bundle's `foreign_receipts`.
No signature is translated into an ARP signature.

The foreign issuer signature follows the upstream rule: canonical receipt bytes
excluding `proof`. Proof metadata is therefore bound by the ARP reference, not
by that foreign issuer signature. Changing it can preserve the foreign signature
while invalidating the delivery's reference.

## Verification inputs

| Input | Python | Node |
|---|---|---|
| Verifier | `sm_arp_task.interop.agent_receipts.verify_external` | `verifyExternal` |
| Trusted key binding | `{(issuer, verificationMethod): public_key_bytes}` | `Map([[keyBinding(issuer, method), publicKeyBytes]])` |
| Required reference | `expected=reference` | `expected: reference` |
| Trusted grant resolver | `grant_resolver(ref, principal)` | `grant_resolver(ref, principal)` |
| Require authority | `require_authority=True` | `require_authority: true` |
| Clock uncertainty | `clock_skew_ms`, integer 0–86,400,000 | Same |

Keys are raw 32-byte Ed25519 public keys supplied by the caller. A key or URL
carried by the receipt never becomes trusted automatically. There is no network
resolution or key enrollment. The accepted contexts are VC v2 and
`https://agentreceipts.ai/context/v4` in that order.

A resolver returns `subject`, `issuer`, nonempty `scopes`, `valid_from` and
`revocation` (`not_revoked`, `revoked`, `unknown`), plus optional `expires_at` and
`revoked_at`. The resolver is a caller-owned trust boundary: authenticate its
source before returning a grant. The adapter checks subject equality, the receipt's
claimed scopes against the grant, and validity at the claimed action time.
It does not infer authorization scope from an action name or verify a resolver's
upstream evidence itself.

With a resolver, authority checks apply to `high`/`critical` actions; setting
`require_authority` applies them at every risk level. Without a resolver, a normal
signature result reports authority `not_checked`; requiring authority rejects it.
The validity interval is start-inclusive/end-exclusive. An uncertainty window
crossing a boundary or unresolved revocation yields an unresolved, failing check.
Resolver exceptions never grant permission.

For `verify_exchange`, supply `foreign_keys`, `foreign_grant_resolver` and optionally
`require_foreign_authority`. The latter also rejects an exchange with no foreign
evidence. Foreign evidence never substitutes for a task acceptance decision.

## Reported limits

- `trusted_timestamp`, `keyRotation` and `delegation` evidence are rejected as
  unsupported. Unknown versions and contexts are rejected.
- Chain history and custody are `not_checked`; time remains `issuer_asserted`.
- Schema/signature success is not a claim of complete upstream protocol conformance.
- A successful foreign action outcome does not mean the recipient accepted its output.

The [foreign example](../examples/receipts/foreign.py) verifies a receipt against
an explicitly supplied issuer/method/key binding. The
[shared corpus](../interop/vectors.json) includes a receipt signed by the pinned
upstream Python SDK and negative authority/reference cases.
