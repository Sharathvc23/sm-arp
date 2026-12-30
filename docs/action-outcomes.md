# What `action.outcome` says, and what it cannot

`action.outcome` is one of five values, fixed by `schema/arp/0.1/action.schema.json` and
[spec 0.1 §4.1](../spec/arp/0.1/spec.md): `completed`, `failed`, `partial`, `reversed`,
`pending`. The specification lists them and gives them no definitions. The readings below
are this project's guidance, not a normative rule. Verifiers do not act on the value, with
one exception: in `arp/0.2` a grant authorizes nothing unless its own outcome is
`completed` ([spec 0.2 §4](../spec/arp/0.2/spec.md)). The Node SDK also refuses
`reversed`, because it does not implement reversals.

| Value | Read it as |
|---|---|
| `completed` | The action in `category` took place. |
| `failed` | It was attempted, and the issuer knows it did not take effect. |
| `partial` | Some of it took effect. Say which part in `human_summary` and `machine_payload`. |
| `reversed` | This receipt undoes an earlier one, named by `reversal_of_receipt_id`. |
| `pending` | It is not final when the receipt is issued. |

The outcome is about the category. `decision_made` with `completed` records a decision
that was made, which may have been to refuse.

## Two states without a value of their own

**Approval required (deferred).** The action has not been executed and waits for somebody.
`pending` fits: the action is not final. It does not say that nothing has happened yet, or
whom it waits for.

**Outcome unknown.** The request was sent and the answer was lost, or a check could not be
completed. No value fits:

- `failed` claims that nothing took effect. A payment may have gone through.
- `completed` claims the opposite.
- `partial` claims to know that part of it happened.
- `pending` is the nearest. It says "not final" and hides that the effect may already exist.

So a reader that sees only `pending` cannot tell "nothing has happened, waiting for
approval" from "money may have moved, nobody knows". These call for opposite reactions:
the first may be retried after approval, and the second must be reconciled before anything
is retried.

## Proposed representation: an extension

The enum does not change. Until it does, use `pending` for both, and say which one it is in
a namespaced extension. The issuer's signature covers `extensions`, and a verifier that
does not know the key ignores it (spec 0.1 §12.1).

```json
"action": { "category": "decision_made", "outcome": "pending", "human_summary": "…" },
"extensions": {
  "stellarminds.ai.authority_decision": {
    "v": 1,
    "decision": "deferred",
    "reason": "approval_required"
  }
}
```

| State | `action.outcome` | `decision` | `reason`, for example |
|---|---|---|---|
| Executed | `completed` | `committed` | |
| Attempted, known not to have taken effect | `failed` | `failed` | `upstream_rejected` |
| Waiting for approval | `pending` | `deferred` | `approval_required` |
| Refused before it was attempted | see below | `denied` | `budget_exceeded` |
| May have taken effect | `pending` | `outcome_unknown` | `timeout`, `crash_recovery` |

A later receipt settles a `pending` one. It carries the final outcome, and names the
earlier receipt by its chain link in the extension's `resolves_receipt_hash`. `arp/0.2` has
no other member for that link: `reversal_of_receipt_id` means undoing.

**Refusals.** In `arp/0.2` a `purchase`, `payment_sent`, `payment_received` or
`commitment_entered` receipt needs a valid grant whatever its outcome. A refusal *for lack
of* a valid grant therefore cannot be recorded in those categories: the receipt would not
verify. Record a refusal as `decision_made`, with outcome `completed`, because the decision
to refuse was made. Leave `amount` out, because nothing was paid, and put the amount that
was asked for in `machine_payload`. A deferral is `decision_made` with `pending`: the
decision has not been made yet.

The extension's other members are described in
[composing with capability tokens](composing-with-capability-tokens.md).

**Status.** This is a proposal. No code in this repository writes or reads the extension.
A reader that sums `completed` receipts without looking at `category` would count refusals,
so filter on the category. Whether a later version should add values to the enum is an open
question (spec 0.2 §9).
