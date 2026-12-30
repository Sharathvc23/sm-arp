# Local policy for a relying party

**Status:** informative. This document adds no rule to `arp/0.1` or `arp/0.2`, and conformance to either does not depend on it.
**Last edited:** 2026-12-30.

A receipt that `arp/0.2` accepts is a valid receipt. That is not always enough to act on it: [`spec.md`](spec.md) §6 lists what the rules do not establish, and a verifier skips every check whose context it was not given. This document describes opt-in checks for a relying party that wants more, as implemented by the reference libraries. "Spec 0.1" is [`../0.1/spec.md`](../0.1/spec.md).

---

## 1. What a policy refusal means

A refusal by policy says "not a receipt I act on". It does not say the receipt is invalid. Two relying parties with different policies can disagree about the same receipt and both be right, so a policy refusal **should not** be reported to others as an invalid receipt.

The reference libraries report it at stage `policy`, with one of these reasons:

| Reason | Meaning |
|---|---|
| `missing_context` | The caller did not supply something the check needs. |
| `unexpected_category` | `action.category` is not one the caller acts on. |
| `grant_after_action` | The grant is dated after the action. |
| `revocation_evidence_missing` | No revocation set was supplied, or it was not said up to when it is complete. |
| `revocation_evidence_stale` | The set is not complete up to the action. |
| `revocation_evidence_future` | The set is said to be complete at a time that has not come. |

Every check is off unless the caller turns it on. A verifier that turns none on behaves exactly as `spec.md` says.

## 2. The checks

### 2.1 Expected version and category

The issuer chooses `version` and `action.category` (`spec.md` §2 item 4). An agent with no grant can record a purchase as `arp/0.1`, or as an `arp/0.2` receipt in the category `other`, and both verify. A relying party that needs a grant behind a purchase says so:

- `accept_versions=("arp/0.2",)` refuses every other version;
- `expected_categories=("purchase",)` refuses every other category.

Use the two together. Either one alone leaves the other way round the rule open.

This does not detect a false category. It makes the caller name what it is about to act on, so that a purchase recorded as `other` is not handled as a purchase.

### 2.2 The grant precedes the action

`require_grant_precedes_action` refuses an action whose grant has a later `issued_at` than the action's. The same instant passes. `arp/0.2` does not compare the two (`spec.md` §6).

**Its limit.** It compares two claims, made by two issuers on two clocks. An agent that wants to pass dates its action accordingly. A principal whose clock is fast causes an honest action to be refused. It finds mistakes and careless forgeries; it is not evidence of when either receipt was made.

### 2.3 Evidence about revocation

A verifier that holds no revocations accepts a receipt and thereby says nothing about revocation (spec 0.1 §4.5). `require_revocation_evidence` makes that a refusal. It applies to an action in a high-stakes category (`spec.md` §4) and to any action that names a grant. The caller supplies two things:

1. **`revocations`**: the `authority_revoked` receipts it holds. An empty set is a statement ("I hold none"). Not supplying the set is not.
2. **`revocations_complete_as_of`**, an instant `T`.

**What "complete as of `T`" means.** The caller states that `revocations` contains every `authority_revoked` receipt that this grant's principal had issued with an `issued_at` earlier than `T`. Spec 0.1 §4.5 step 8 looks at revocations dated before the action, so for an action dated `A` the check is:

| Condition | Result |
|---|---|
| `T` or the set is absent | `revocation_evidence_missing` |
| `now` is given and `T > now + window` | `revocation_evidence_future` |
| `A − T > max_revocation_age_seconds` (default 0) | `revocation_evidence_stale` |

An allowance above 0 accepts a set that ends before the action. A revocation dated in the gap can then be missed; that is what the allowance costs.

**Where the statement comes from is outside ARP.** ARP does not define how a verifier obtains revocations, or how it learns that a set is complete. It can come from a feed the principal's operator signs with a time, from a query to the principal's own log, or from the caller being the system that records revocations. The libraries cannot check the statement. They only refuse to go on without one. A caller that fills in the current time without having asked anybody has turned the check off.

A principal can also date a revocation in the past, after `T`. No set that was complete at `T` contains it.

## 3. The strict preset

`verify_as_relying_party` (Python) and `verifyAsRelyingParty` (Node) turn on the checks of a live relying party together, and refuse the receipt with `missing_context` when the caller leaves one of these out:

| Input | What it is for |
|---|---|
| `now` | The freshness window of spec 0.1 §3.3. |
| `expected_categories` | §2.1. |
| `grants` | `spec.md` §4. |
| `revocations`, `revocations_complete_as_of` | §2.3. |
| `prior`, or `expect_genesis=True` | The hash chain of spec 0.1 §6.4. `expect_genesis` says the caller knows of no earlier receipt by this issuer. |

The preset verifies in strict mode and accepts `arp/0.2` only. It also closes three gaps that the separate checks leave open and document:

- a reversal whose original is not held is refused (`missing_context`);
- a grant that references a DAT is refused unless the DAT is evaluated. `arp/0.2` reads the grant's categories, expiry and grantee, and ignores the DAT and its limits;
- the predecessor must be a valid receipt of the same issuer with a valid signature (`hash_chain`). The chain check on its own compares a hash.

`require_grant_precedes_action` stays the caller's choice, because of the limit in §2.2.

**What an accepted result still does not say:**

- that the receipt is new. Keep a durable record of `(issuer_did, receipt_id)`; the in-memory window of spec 0.1 §11.2 forgets;
- that the amount, the count or the counterparty is one the principal allowed (`spec.md` §6);
- that the grant still stands now. The check is about the action's `issued_at`, and `verify_direct_grant` (Python) answers for a later instant;
- that a post-quantum signature was checked, unless the policy is `pq-required`.

## 4. Order of checks

Structure and version, signatures, category (§2.1), freshness, reversal, authority chain with grant precedence (§2.2), revocation evidence (§2.3), hash chain, and the last two gaps of §3. The first failure is reported. The preset's missing inputs are reported before the receipt is read.

## 5. What the Node SDK does not implement

The Node SDK implements `arp/0.2` only. It has no `arp/0.1`, no reversals, no post-quantum signatures and no DATs. When a receipt, its grant or (in the preset) its predecessor needs one of them, `verifyReceipt` and `verifyAsRelyingParty` refuse it at stage `unsupported` with a named reason: `unsupported_version`, `unsupported_grant_version`, `unsupported_prior_version`, `unsupported_reversal`, `unsupported_pq` or `unsupported_dat`. This is stricter than `spec.md`, which requires an `arp/0.2` verifier to verify `arp/0.1` receipts too (§2 item 2). `unsupported` means "I cannot say", never "invalid".

## 6. Test vectors

`vectors/arp/0.2-policy/` holds 22 vectors, generated by `conformance/arp/_policy_vector_gen.py`, run by `conformance/arp/test_arp_policy.py` through the harness in `conformance/arp/policy.py`, which does not import `sm_arp`.

Each has the members of an `arp/0.2` vector (`spec.md` §7) and `"profile": "local-policy"`, and more:

- `policy`: the options, under the names above. `"preset": "relying-party"` is §3;
- `expected_policy`: the verdict under that policy, `outcome` and, for `policy_fail`, `reason`;
- `expected_outcome`: the verdict without a policy, with the same grants and revocations held;
- `prior`, `verifier_now`: what else the verifier has. An absent member was not supplied, which here is different from an empty one.

| Vector | Without policy | With policy |
|---|---|---|
| `pl-01-grant-before-action` | pass | accepted |
| `pl-02-grant-at-the-actions-instant` | pass | accepted |
| `pl-03-grant-after-action` | pass | policy: `grant_after_action` |
| `pl-04-revocations-complete-to-the-action` | pass | accepted |
| `pl-05-revocations-not-supplied` | pass | policy: `revocation_evidence_missing` |
| `pl-06-revocations-without-an-as-of` | pass | policy: `revocation_evidence_missing` |
| `pl-07-revocations-one-second-old` | pass | policy: `revocation_evidence_stale` |
| `pl-08-revocations-within-the-allowed-age` | pass | accepted |
| `pl-09-revocations-complete-in-the-future` | pass | policy: `revocation_evidence_future` |
| `pl-10-no-grant-no-revocation-evidence` | pass | accepted |
| `pl-11-expected-category` | pass | accepted |
| `pl-12-spending-recorded-as-other` | pass | policy: `unexpected_category` |
| `pl-13-purchase-recorded-as-arp-0.1` | pass | schema (Node: `unsupported_version`) |
| `pl-14-preset-accepts` | pass | accepted |
| `pl-15-preset-accepts-a-first-receipt` | pass | accepted |
| `pl-16-preset-without-revocations` | pass | policy: `missing_context` |
| `pl-17-preset-predecessor-of-another-issuer` | pass | hash chain |
| `pl-18-preset-predecessor-altered` | pass | hash chain |
| `pl-19-preset-grant-references-a-dat` | pass | policy: `missing_context` (Node: `unsupported_dat`) |
| `pl-20-preset-reversal-of-a-receipt-not-held` | pass | policy: `missing_context` (Node: `unsupported_reversal`) |
| `pl-21-preset-receipt-outside-the-window` | pass | freshness |
| `pl-22-preset-grant-revoked` | authority | authority |
