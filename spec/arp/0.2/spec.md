# ARP — Agency Receipt Protocol — v0.2

**Status:** Working Draft.
**Version identifier (wire):** `arp/0.2`.
**Last edited:** 2026-12-30.

> **This document is a delta.** An `arp/0.2` receipt is an `arp/0.1` receipt with another `version` value, and a verifier applies two more rules to it. Everything this document does not change is as specified in [`../0.1/spec.md`](../0.1/spec.md), called "spec 0.1" below: the envelope, the action object, canonical signing, the hash chain, the freshness window, the reversal rule, and the optional companions ([`pq-signatures.md`](../0.1/pq-signatures.md), [`cosign.md`](../0.1/cosign.md)). Section numbers without a document name are sections of this document.

---

## 1. Why a second version

An `arp/0.1` receipt for a payment is valid whether or not anyone authorised the agent to pay. The authority check of spec 0.1 §4.5 is optional twice over: an action **MAY** name the grant it was taken under, and a verifier evaluates the reference only when it holds a grant index. A relying party cannot tell "this agent was authorised" from "nobody checked".

An `arp/0.1` receipt of category `authority_granted` is also valid whoever issued it. Spec 0.1 §4.5 step 3a refuses a grant that its principal did not sign, but only at the moment some action relies on it, and with an exception for issuers the verifier trusts to grant for others.

`arp/0.2` makes both checks part of verifying the receipt:

- §3: a receipt that grants or revokes authority is issued by its principal, with no exception.
- §4: a receipt for a purchase, a payment or a commitment carries the grant it was taken under, and a verifier that cannot check that grant rejects the receipt.

A verifier that applied these rules to `arp/0.1` receipts would reject receipts that are valid today. That is why they come with a new version identifier and not as a revision of spec 0.1 (see `../0.1/governance.md`, "Versioning").

## 2. The version selects the rules

1. An `arp/0.2` receipt has `version` equal to `arp/0.2`. Every other member is defined by spec 0.1. The schema is `schema/arp/0.2/receipt.schema.json`, which fixes the `version` value and refers to the `arp/0.1` schemas for everything else.
2. A verifier **MUST** read `version` first and apply the rules of that version. It **MUST** reject a receipt whose `version` it does not implement, and **MUST NOT** fall back to the rules of another version. A verifier that implements `arp/0.2` **MUST** also verify `arp/0.1` receipts, by the rules of spec 0.1 only.
3. `version` is inside the signed bytes (spec 0.1 §6.1). A receipt signed as `arp/0.2` cannot be relabelled `arp/0.1` to escape §3 or §4: its signature no longer verifies.
4. **The issuer chooses the version, and the category.** An agent with no grant can issue its purchase as an `arp/0.1` receipt, and that receipt is valid `arp/0.1`. It can also issue an `arp/0.2` receipt for the same spending under a category §4 does not list, such as `other` or `subscription_changed`, and that receipt is valid `arp/0.2`. Verification does not change what a receipt claims to be, and nothing here forbids issuing either. A relying party that needs the guarantees of §3 and §4 **MUST**, as its own policy, accept only `arp/0.2` receipts where it needs them, and **MUST** check that `action.category` is the category it is prepared to act on. The reference implementation takes the version policy as an argument (§8); the category is in the receipt, and can be passed as an argument as well ([`policy.md`](policy.md) §2.1).
5. The rules of §3 and §4 apply in every verifier mode, to the categories as they are spelled in §3 and §4. The tolerant mode of spec 0.1 §12 presents a category it does not know as `other`, and `other` needs no grant: a tolerant verifier accepts `Purchase` or `purchase ` where a strict one rejects the receipt. A relying party that relies on §3 or §4 verifies in strict mode.

## 3. A grant or a revocation is issued by its principal

An `arp/0.2` receipt whose `action.category` is `authority_granted` or `authority_revoked` **MUST** have `issuer_did` equal to `principal_did`. A verifier **MUST** reject one that does not, as `authority_chain_invalid`.

The signature of such a receipt already shows who issued it. This rule adds that the issuer is the principal the receipt names, so the receipt is the principal's own statement and not somebody's statement about the principal.

There is no exception. The delegate exception of spec 0.1 §4.5 step 3a ("unless the verifier has itself established ... that this issuer may grant on behalf of that principal") does not exist in `arp/0.2`: not for a receipt of these two categories, and not for the grant an `arp/0.2` action relies on (§4). A consequence is that the key behind `principal_did` signs every grant and every revocation. An operator that used to record grants for its users with its own key cannot do so in `arp/0.2`.

## 4. A high-stakes action carries its grant

The **high-stakes categories** are `purchase`, `payment_sent`, `payment_received` and `commitment_entered`.

For an `arp/0.2` receipt whose `action.category` is one of them:

1. `action.granted_by_receipt_id` **MUST** be present. A verifier **MUST** reject a receipt without it.
2. The verifier **MUST** hold the receipt that `granted_by_receipt_id` names, and that receipt **MUST** pass every step of spec 0.1 §4.5 (steps 1 to 8), with step 3a applied without its exception: the grant's `issuer_did` equals its `principal_did`. In short, the grant is the receipt the reference names, its signature verifies, the principal of this action issued it, it is an `authority_granted` receipt, it had not expired at this action's `issued_at` (compared as instants), its scope covers this action's category, and it names this action's issuer as the grantee. Two more things are required of it:
   - **The grant is a valid receipt of a version the verifier implements.** It is judged as a receipt, by its own version (§2 item 2), before anything in it is used. A principal-signed object with an unknown `version`, or without a required member, authorizes nothing. A later version may put rules or limits in a grant that this verifier would not see.
   - **The grant's `action.outcome` is `completed`.** A receipt that records a grant as failed, pending, partial or reversed grants nothing.
3. **A verifier that does not hold the grant MUST reject the receipt.** In `arp/0.1`, a verifier that cannot evaluate the reference accepts the receipt and says nothing about authority. Here the grant is required, and a verifier that cannot check it cannot say the receipt is valid.
4. Revocation is step 8 of spec 0.1 §4.5 and its revocation rule, unchanged. A verifier that holds `authority_revoked` receipts **MUST** reject an action whose grant the principal revoked before the action's `issued_at`. A verifier that holds none cannot evaluate this step, exactly as in spec 0.1: acceptance then says nothing about revocation. A relying party that wants a refusal instead applies a local policy ([`policy.md`](policy.md) §2.3).
5. The grant is judged by its own version. A principal-issued `arp/0.1` grant satisfies an `arp/0.2` action. An `arp/0.2` grant has also passed §3, and that holds wherever it is used: an `arp/0.2` grant not issued by its principal authorizes no action of either version, whatever delegates the verifier trusts for `arp/0.1` grants.
6. **The rule is uniform.** A principal that acts for itself (`issuer_did` equal to `principal_did`) is not exempt: it issues a grant to itself, which is one receipt, and names it. One rule with no special case is easier to implement correctly than a rule with an exemption that depends on comparing two identifiers.

An `arp/0.2` receipt in any other category **MAY** name a grant. A verifier that holds a grant index **MUST** evaluate the reference as in item 2. A verifier that holds none does not evaluate it and accepts the receipt, as in spec 0.1.

A receipt that fails this section is `authority_chain_invalid` and **MUST** be rejected.

### 4.1 Order of checks

The authority rules are checked after the receipt's own schema and signature (spec 0.1 §6.3), the freshness window when one applies, and the reversal rule, and before the hash chain. A receipt with a bad signature is reported as that, whatever it says about grants.

## 5. Sending a grant along with a receipt

§4 item 3 means a counterparty asked to co-sign an `arp/0.2` purchase needs the buyer's grant. The co-sign exchange of `../0.1/cosign.md` §3 therefore gains one optional member, in the request and in the response. The `type` values do not change, and an implementation that does not know the member ignores it.

| Message | Member | Type | Notes |
|---|---|---|---|
| request | `grants` | array of receipts | **OPTIONAL.** The `authority_granted` receipts the request's `receipt` relies on. |
| response | `grants` | array of receipts | **OPTIONAL**, only with `counterpart`. The `authority_granted` receipts the counterpart relies on. |

Rules:

1. `grants` is an array of at most 8 receipt objects, each with a non-empty string `receipt_id`, no two alike. A request whose `grants` is anything else **MUST** be refused with `malformed_request`. A response whose `grants` is anything else **MUST** be treated as carrying no acceptable counterpart; the co-signature is judged on its own (`cosign.md` §3.3).
2. A carried grant is unauthenticated input. The receiver **MUST NOT** treat it as valid because it arrived. It is used only as the held grant of §4 item 2, where every step is checked, the first being its signature. This is safe for the same reason the request needs no sender identity: a grant counts only if its principal signed it.
3. A receiver that already holds a receipt under the same `receipt_id` **MUST** use its own copy.
4. Revocation status is **never** taken from the sender. That a message carries no revocation means nothing. The receiver applies the revocations it holds itself (§4 item 4).
5. An empty `grants` array is the same as no member.
6. A receiver **MAY** ignore the member and use only grants it holds. It then refuses an `arp/0.2` high-stakes receipt whose grant it does not hold (§4 item 3). A receiver that uses carried grants accepts grants it has never seen, and holds no revocation for a grant it never heard of (§6).
7. A receiver that keeps carried grants **MUST** verify each one before storing it. An index is keyed by `receipt_id`, which anyone can choose, and by rule 3 a held entry wins: an unverified entry stored under another grant's `receipt_id` would make the real grant be refused later.

The member may accompany an `arp/0.1` receipt as well. The receiver then evaluates spec 0.1 §4.5 with the carried grant.

## 6. What these rules do not establish

- **Who the principal is.** The rules tie an action to a grant signed by the key behind `principal_did`. Whether that key belongs to a person, and to which one, is outside ARP.
- **That the grant was not revoked**, unless the verifier holds the principal's revocations (§4 item 4). ARP does not define how a verifier obtains them or learns its set is complete. [`policy.md`](policy.md) §2.3 describes a policy that refuses without a statement of completeness, and what that statement means.
- **That a receipt is in the category of what was done.** The issuer writes `action.category` (§2 item 4). §4 applies to the four categories it lists and to no other.
- **That the grant existed when the action was taken.** The grant's `issued_at` is not compared with the action's. Both are their issuers' own claims, made on two different clocks, and an agent that wanted to pass such a check would date its action accordingly. A purchase dated before its grant is not rejected for that. A relying party can compare them as its own policy ([`policy.md`](policy.md) §2.2), with the limit just named.
- **Anything after a co-signature is given.** A counterparty that co-signed a receipt returns the same co-signature when asked again (`cosign.md` §2). A grant revoked since does not take a co-signature back.
- **When the action happened.** `issued_at` is the issuer's own claim. An agent whose grant was revoked or has expired can date an action earlier. A verifier that accepts a receipt as a live event closes this with the freshness window (spec 0.1 §3.3). A verifier working after the fact needs independent evidence of when the receipt existed.
- **Limits within a category.** `granted_scope` lists categories. A grant receipt carries no limit on amount, counterparty or number of actions, and none is checked. [Composing ARP with capability tokens](../../../docs/composing-with-capability-tokens.md) describes where such limits can be enforced.
- **Anything about `arp/0.1` receipts** (§2 item 4).
- **Sub-delegation.** A grantee cannot pass its authority on: every grant is issued by the principal (§3).

## 7. Test vectors and conformance

`vectors/arp/0.2/` holds 36 vectors, generated by `conformance/arp/_v02_vector_gen.py` and run by `conformance/arp/test_arp_v02.py`.

A vector has the members of an `arp/0.1` vector, and two more that say what the verifier holds when it checks the receipt: `grants` (an array of `authority_granted` receipts) and `revocations` (an array of `authority_revoked` receipts). An absent member means the verifier holds none.

`expected_outcome` is `verify_pass`, `schema_fail`, or `authority_fail`: the receipt's schema and signature are in order and it fails §3 or §4.

| Vector | Outcome | What it shows |
|---|---|---|
| `01-message-sent` | pass | A category that needs no grant. |
| `02-authority-granted` | pass | A grant issued by its principal (§3). |
| `03-authority-revoked` | pass | A revocation issued by its principal (§3). |
| `04-purchase-with-grant` | pass | A purchase that names a held, valid grant (§4). |
| `05-commitment-under-wildcard-grant` | pass | Scope `["*"]` covers every category. |
| `06-purchase-under-arp-0.1-grant` | pass | A principal-issued `arp/0.1` grant satisfies an `arp/0.2` action (§4 item 5). |
| `07-message-naming-a-grant` | pass | An optional reference, evaluated because the verifier holds the grant. |
| `08-purchase-before-revocation` | pass | A later revocation does not reach back. |
| `09-revocation-by-agent-is-ignored` | pass | Only the principal revokes. |
| `10-grant-issued-by-agent` | authority | §3: a grant not issued by its principal. |
| `11-revocation-issued-by-agent` | authority | §3: a revocation not issued by its principal. |
| `12-purchase-without-grant` | authority | §4 item 1. |
| `13-purchase-grant-not-held` | authority | §4 item 3: the verifier does not hold the grant. |
| `14-grant-scope-excludes-category` | authority | Spec 0.1 §4.5 step 6. |
| `15-grant-expired` | authority | Spec 0.1 §4.5 step 5. |
| `16-grant-expiry-compared-as-instants` | authority | An expiry with a UTC offset that sorts after the action as text and is before it as an instant. |
| `17-grantee-is-another-agent` | authority | Spec 0.1 §4.5 step 7. |
| `18-grant-names-another-principal` | authority | Spec 0.1 §4.5 step 3. |
| `19-grant-signed-by-agent-in-principals-name` | authority | Step 3a with no exception. |
| `20-grant-tampered` | authority | Spec 0.1 §4.5 step 2: the grant's signature does not verify. |
| `21-grant-revoked-before-action` | authority | Spec 0.1 §4.5 step 8. |
| `22-reference-is-not-a-grant` | authority | Spec 0.1 §4.5 step 4. |
| `23-unknown-version` | schema | §2 item 2: `arp/0.3` is rejected. |
| `24-grant-expires-at-the-actions-instant` | authority | A grant is valid until its expiry, not at it. |
| `25-revocation-at-the-actions-instant` | pass | A revocation at the same instant does not reach back. |
| `26-revocation-with-unreadable-date` | authority | A revocation whose `issued_at` names no instant is treated as earlier. |
| `27-revocation-with-altered-content` | pass | A held revocation whose signature does not verify withdraws nothing. |
| `28-revocation-by-another-principal` | pass | Only the grant's principal revokes it. |
| `29-purchase-under-agent-signed-arp-0.1-grant` | authority | No delegate exception for the grant, whatever the grant's version (§4 item 2). |
| `30-named-grant-not-among-held` | authority | §4 item 3: the verifier holds a grant, not the one named. |
| `31-grant-of-unknown-version` | authority | §4 item 2: a grant of version `arp/0.3` authorizes nothing. |
| `32-grant-did-not-complete` | authority | §4 item 2: the grant's outcome is `failed`. |
| `33-grant-expiry-outside-utc-year` | authority | Spec 0.1 §4.5 step 5: an expiry that falls in year 10000 in UTC names no supported instant. |
| `34-revocation-outside-utc-year` | authority | Such a date on a revocation is unreadable, and is treated as earlier. |
| `35-last-valid-utc-second` | pass | An expiry with an offset, on the last second of year 9999 in UTC. |
| `36-issued-at-hour-24` | schema | Spec 0.1 §3.3: `T24:00:00Z` is not RFC 3339, although some date parsers read it. |

`vectors/arp/0.2-cosign/` holds 8 co-sign requests for §5, marked `"profile": "cosign-grants"`. Each has the `request`, what its receiver holds (`held_grants`, `held_revocations`, absent meaning none), and `expected`: what the receiver's check of the request concludes before it asks whether the interaction happened. That is `accepted`, or the refusal reason `malformed_request` or `invalid_receipt`. The reference check is `conformance.arp.cosign.check_cosign_request`.

| Vector | Expected | What it shows |
|---|---|---|
| `cg-01-request-carries-its-grant` | accepted | The receiver holds nothing and checks the purchase with the carried grant. |
| `cg-02-carried-grant-signed-by-the-agent` | invalid_receipt | Rule 2: a carried grant is checked like any grant. |
| `cg-03-held-grant-wins` | invalid_receipt | Rule 3: the receiver's own copy is used. |
| `cg-04-two-grants-one-receipt-id` | malformed_request | Rule 1. |
| `cg-05-nine-grants` | malformed_request | Rule 1: at most 8. |
| `cg-06-revocation-is-the-receivers` | invalid_receipt | Rule 4: the receiver's held revocation applies to a carried grant. |
| `cg-07-empty-grants-member` | accepted | Rule 5. |
| `cg-08-grants-is-not-an-array` | malformed_request | Rule 1. |

An implementation conforms to `arp/0.2` if it conforms to `arp/0.1` (spec 0.1 §2), gives every vector in `vectors/arp/0.2/` its documented outcome, and still gives every vector in `vectors/arp/0.1/` its documented outcome. The vectors of the informative local policy (`vectors/arp/0.2-policy/`, [`policy.md`](policy.md) §6) are not part of this. One that implements §5 also gives every vector in `vectors/arp/0.2-cosign/` its expected result.

## 8. Reference implementation

`sm_arp` in this repository:

- `issue_receipt(..., version="arp/0.2")` issues an `arp/0.2` receipt and refuses to issue one that breaks §3 or §4 item 1. The default is still `arp/0.1`.
- `verify_receipt(receipt, grants={...}, revocations=[...])` applies §3 and §4 to an `arp/0.2` receipt, whether or not `grants` is given. Failures are reported at stage `authority_chain`.
- `verify_receipt(receipt, accept_versions=("arp/0.2",))` is the policy of §2 item 4. `expected_categories=(...)` is its other half.
- `require_grant_precedes_action`, `require_revocation_evidence` and the preset `verify_as_relying_party` are local policy, off by default ([`policy.md`](policy.md)).
- `cosign_request(receipt, grants=[...])`, `answer_cosign_request(..., counterpart_grants=[...])`, `apply_cosign_response(receipt, response, grants={...})` and `carried_grants(message)` implement §5. `accept_carried_grants=False` is rule 6.

`conformance/arp/` is the reference harness, which does not import `sm_arp`: `verify_receipt(receipt, grants=..., revocations=...)` and `verify_authority`, with failures at stage `authority`, and `cosign.check_cosign_request` for §5.

## 9. Open questions

- **Limits in a grant.** Amount, counterparty and count limits (§6) need a defined place in the grant and a defined check. §9.1 suggests one for amounts.
- **Delegates.** §3 removes the delegate exception. A principal who wants someone else to grant on their behalf has no way to say so in a receipt.
- **Which categories are high-stakes.** The list in §4 is fixed by this version. `commitment_fulfilled`, `commitment_breached`, `data_shared` and `record_filed` are candidates for a later one.
- **Obtaining revocations.** As in spec 0.1.
- **Deferred and unknown outcomes.** `action.outcome` has no value for "waiting for approval" that differs from "may have taken effect". [`docs/action-outcomes.md`](../../../docs/action-outcomes.md) proposes an extension.

### 9.1 A suggested amount limit (not normative)

This section is a proposal for discussion. It is not part of `arp/0.2`: no schema defines the member, no verifier checks it, and an issuer that writes it today limits nothing, because an `arp/0.2` verifier ignores members of `machine_payload` it does not know. It could only take effect under a new version identifier, which verifiers that do not know it reject (§2 item 2).

A grant's `action.machine_payload` would have one optional member, `granted_limits`:

```json
"granted_limits": {
  "currency": "USD",
  "max_cents_per_action": 5000,
  "max_cents_total": 50000
}
```

| Member | Type | Suggested check |
|---|---|---|
| `currency` | string, an ISO 4217 code as in `amount.currency` | Required. The action's `amount.currency` equals it. No conversion. |
| `max_cents_per_action` | integer from 0 to 2^53 − 1 | The magnitude of the action's `amount.cents` is at most this. |
| `max_cents_total` | integer from 0 to 2^53 − 1 | The magnitudes of all actions under the grant add up to at most this. |

Questions it would have to settle:

- **An action with no `amount`** under a grant with limits would have to be rejected. Otherwise leaving the amount out avoids the limit.
- **An unknown member** of `granted_limits` would have to be a rejection, so that a later limit is never ignored.
- **The total is not a property of one receipt.** A verifier can check it only if it holds every receipt issued under the grant, and it cannot know that it does. `max_cents_per_action` can be checked from the action and its grant. The total would be a statement to a party that keeps the balance and reserves from it before acting. That argues for defining the first and leaving the second to that party.
- **Refunds.** Whether a `reversed` or incoming amount gives budget back.
- **What the check would prove.** The issuer writes `amount`, as it writes `category`. A limit bounds what a receipt can claim to have been authorised, and not what was charged.
