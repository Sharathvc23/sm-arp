# Threat Model — sm-arp-task (task profiles over ARP receipts)

This document covers what the task-acceptance profile adds to an ARP receipt. The
receipt itself, its signatures, authority chain and the base threats are covered by
the [sm-arp threat model](../../THREATMODEL.md), which applies here too. The
`0.1.0` candidates implement the [task profile](../../spec/task-acceptance/0.1/spec.md)
over `arp/0.2`; the base wire contracts are unchanged.

## Task-profile boundary

| Threat | Task-profile check | Remaining responsibility |
|---|---|---|
| Delivery/decision substitution | Signed agreement, criteria and delivery hashes; exact roles and principals | Obtain trusted pins outside the incoming bundle |
| Replay of an older accepted delivery | Caller-selected delivery hash; revision-chain consistency | Retain the latest intended revision; a valid old pin remains a valid historical audit |
| Backdated acceptance or future grant | Grant/action, agreement/delivery and delivery/decision time ordering | Timestamps remain issuer assertions; use independent time evidence when required |
| Misreported completion | Recipient/assessor decision and matching artifact bytes | Criteria are attested, not executed; independently assess correctness and safety |
| Hidden dispute/revocation | Supplied disputes block acceptance; held principal-signed revocations withdraw authority | Supply known evidence; no discovery or completeness guarantee |
| Retry changes a recorded decision | Atomic Python task-claim keys and `TaskLog.decide` | Retain full bundles and artifacts separately; logs do not automatically merge evidence into new checks |
| Foreign proof substitution | Reference includes the complete foreign receipt and proof metadata | Authenticate issuer/method key bindings and resolver data |
| Parser/verifier disagreement | Bounded JSON, fixed schemas, shared vectors and signed-body mutations | No claim that a finite corpus proves complete equivalence |

`ok=true` is insufficient for acceptance. `state=accepted` is also insufficient
when artifacts are missing: inspect `accepted` and the individual checks.
A supplied dispute remains evidence; this profile defines no resolution event.
Foreign grant checks evaluate the receipt's claimed scopes, not inferred action
semantics. Python's optional PQ checks require issuer-bound trusted keys; Node
rejects hybrid receipts and PQ requirements. Neither SDK establishes legal
identity, complete history, independent time or global nonrevocation.
