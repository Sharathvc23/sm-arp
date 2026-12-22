# ARP v0.1 — Co-signing between two agents (optional companion)

**Status:** Working Draft.
**Applies to:** receipts with wire version `arp/0.1`. The wire version does not change.
**Extension member:** `extensions["stellarminds.ai.counterpart"]`.
**Last edited:** 2026-12-09.

> This document adds requirements only for implementations that choose to support it.
> It changes no requirement of [`spec.md`](./spec.md). It uses two things `spec.md`
> already defines: detached witness co-signatures (§5.1) and the `extensions` carrier
> (§12.1).

---

## 1. Purpose

A receipt is one agent's signed account of something it did. When the action involved
another agent, `spec.md` lets that agent, the **counterparty**, add a co-signature in
`evidence.witness_signatures`. A co-signed receipt is **corroborated**: two independent
keys say the interaction happened.

`spec.md` defines what a co-signature is. It does not say what a counterparty checks
before giving one, how one agent asks another for one, or what record the counterparty
keeps. This document covers those three things:

- §2 — what a counterparty **MUST** do before it co-signs;
- §3 — the request and response two agents exchange;
- §4 — the counterparty's own receipt, linked to the original by hash;
- §5 — how a reputation profile counts a linked pair.

Throughout, **A** is the issuer of a receipt and **B** is the agent named in its
`action.counterparty_did`.

## 2. What a co-signature means, and what B checks

B's co-signature says: *I am the other party to this action, and it happened as this
receipt describes.* It is B's own statement, made with B's own key. It is not an
acknowledgement that a message arrived.

Before co-signing a receipt, B **MUST**, in this order:

1. **Verify the receipt** per `spec.md` §6.3: structure, version, the issuer's key and
   the issuer's signature. B **SHOULD** also apply the freshness window (§3.3) when it
   is asked about a live interaction. B **MUST NOT** co-sign a receipt that fails.
2. **Check that it is the counterparty.** `action.counterparty_did` **MUST** equal B's
   own `did:key`, and B **MUST NOT** be the receipt's `issuer_did`. B **MUST NOT**
   co-sign a receipt that names someone else, or no one.
3. **Decide from its own knowledge.** B **MUST** compare the receipt with what B itself
   knows about the interaction: that the payment arrived, that the message was
   received, that the amount is the amount. A signature that verifies proves who wrote
   the receipt. It does not prove that what it says is true. An implementation
   **MUST NOT** co-sign solely because steps 1 and 2 passed.
4. **Record what it co-signs.** B **MUST** store the receipt, with its co-signature,
   before the co-signature leaves B. B then has a record of every statement it made
   with its key.
5. **Refuse a second version.** If B's record already holds a receipt from the same
   issuer with the same `receipt_id` and different signed content (a different receipt
   hash, §6.4), or a different receipt by that issuer that claims the same
   `previous_receipt_hash`, B **MUST NOT** co-sign. The issuer has shown B two versions
   of its record.

B **MUST NOT** co-sign a receipt whose `evidence` member is present and is not an
object, is an empty object, or has a `witness_signatures` that is not an array. The
empty object is the case to know: an issuer that signed `"evidence": {}` signed those
bytes, and once a co-signature is the only thing inside `evidence`, the canonical form
drops the member (`spec.md` §6.1) and the issuer's signature no longer verifies. An
issuer with no evidence **MUST** omit the member rather than write an empty object.

An agent's key signs only what the agent built or checked. An agent **MUST NOT**
co-sign an object for which steps 1 to 3 have not been done, and a library that
exposes the bare signing step **MUST** say that it performs none of them.

The co-signature itself is exactly as `spec.md` §5.1 defines it: an Ed25519 signature
by B over the §6.1 canonical string `C` of the receipt, with `witness_did` set to B's
`did:key`. It is deterministic. Asking B twice for the same receipt yields the same
bytes, so B **MAY** answer a repeated request from its record without deciding again,
and without applying the freshness window again: the window guarded the decision B
already made. When B answers from its record it **MUST NOT** issue anything new, in
particular not a second counterpart receipt (§4): a request can be replayed by anyone
who saw it, and a replay must not make B sign.

B reports `conflict` (step 5) only for a receipt that passed steps 1 and 2. A receipt
that does not verify, or does not name B, gets the answer for that, whatever B's record
holds, so that a forged receipt cannot be used to ask B what it has seen.

A co-signature is detached evidence. It is outside the issuer's signature and outside
the receipt hash, so it can be added at any time after the receipt is issued, by the
issuer or by anyone who holds both pieces. This is what makes the exchange in §3 work
when the two agents are not online at the same moment.

### 2.1 Declining

A counterparty that will not or cannot co-sign yields a receipt that is **valid and not
corroborated**. That is not an error. The issuer **MUST NOT** fail, block or retry the
action solely because no co-signature was given, and a verifier **MUST NOT** reject a
receipt solely because it has none (`spec.md` §5).

## 3. The exchange

One request and one response. Both are JSON objects. This document defines the objects
and not how they travel: any channel that delivers a JSON object from A to B and one
back will do, including a store-and-forward mailbox and a relay.

A transport that addresses requests by name uses the method name **`arp/cosign`**, with
the request object as its parameters and the response object as its result. An agent
that answers the exchange, and that describes its capabilities somewhere, lists the
identifier `https://stellarminds.ai/schemas/sm-arp/0.1/cosign.schema.json`.

### 3.1 Request

```json
{
  "type": "arp.cosign.request/0.1",
  "receipt": { "...": "the signed receipt" }
}
```

| Member | Type | Notes |
|---|---|---|
| `type` | string | **REQUIRED.** `arp.cosign.request/0.1`. |
| `receipt` | object | **REQUIRED.** The receipt, **with** the issuer's `signature`. B cannot perform §2 step 1 on an unsigned draft. |
| `grants` | array | **OPTIONAL.** The `authority_granted` receipts the receipt relies on, at most 8. Defined in [`../0.2/spec.md`](../0.2/spec.md) §5: B checks each one it uses and never takes revocation status from A. An `arp/0.2` receipt for a purchase, a payment or a commitment does not verify without its grant. |

The request carries no sender identity and needs none. The receipt is signed by its
issuer, so it does not matter who delivers it.

### 3.2 Response

```json
{
  "type": "arp.cosign.response/0.1",
  "receipt_hash": "<64 lowercase hex, or sha256:<64 lowercase hex> (§3.4)>",
  "status": "cosigned",
  "witness": { "witness_did": "did:key:z6Mk...", "signature": "<base64>" }
}
```

| Member | Type | Notes |
|---|---|---|
| `type` | string | **REQUIRED.** `arp.cosign.response/0.1`. |
| `receipt_hash` | string | The receipt hash (§3.4) of the receipt the response is about. **REQUIRED** when `status` is `cosigned`. Present in every response to a request whose receipt could be hashed. |
| `status` | string | **REQUIRED.** `cosigned`, `pending` or `refused`. |
| `witness` | object | With `cosigned`: the `{witness_did, signature}` entry of `spec.md` §5.1. |
| `counterpart` | object | With `cosigned`, **OPTIONAL**: B's own receipt for the interaction (§4). |
| `grants` | array | With `counterpart`, **OPTIONAL**: the `authority_granted` receipts the counterpart relies on, as in the request ([`../0.2/spec.md`](../0.2/spec.md) §5). A malformed value costs the counterpart, never the co-signature. |
| `retry_after_seconds` | integer ≥ 0 | With `pending`, **OPTIONAL**: when to ask again. |
| `reason` | string | With `refused`: one of the codes below. |

| `reason` | Meaning |
|---|---|
| `malformed_request` | The request is not a request object, carries no receipt, or carries a `grants` member that is not what [`../0.2/spec.md`](../0.2/spec.md) §5 allows. |
| `invalid_receipt` | The receipt failed §2 step 1. |
| `not_counterparty` | The receipt failed §2 step 2. |
| `declined` | B decided not to confirm (§2 step 3). |
| `conflict` | B holds a different version (§2 step 5). |

A response **MUST NOT** say why B declined beyond the code. B's reasons are B's.

### 3.3 What A does with a response

A response is unauthenticated: a relay could have altered it. A **MUST** treat it this
way:

- With `cosigned`, A **MUST** check that `receipt_hash` is the hash of the receipt it
  asked about, that `witness.witness_did` is the receipt's `action.counterparty_did`,
  and that `witness.signature` verifies over the receipt (`spec.md` §5.1). Only then
  does A add the entry to `evidence.witness_signatures`. A co-signature by any other
  key **MUST NOT** be attached as the counterparty's. A receipt that cannot take a
  co-signature (§2: an `evidence` that is not an object, or is an empty object, or a
  `witness_signatures` that is not an array) is left unchanged.
- A `reason` that is not one of the codes of §3.2 is treated as an unspecified refusal.
  A **MUST NOT** show or log it as if B had written it: the response is unauthenticated.
- `pending` and `refused` are advice. They change nothing in the receipt. A forged one
  can only leave the receipt without a co-signature, which is the safe direction.
- A response that fails these checks, or that A cannot parse, **MUST** leave the
  receipt unchanged.

### 3.4 Receipt hash

The **receipt hash** is the SHA-256 of the receipt's JCS bytes **including** its
`signature` and **excluding** `evidence.witness_signatures`: the digest of the
hash-chain link (`spec.md` §6.4). A co-signature added later does not change it.

`spec.md` §6.4 cites a receipt as `sha256:<64 lowercase hex>`. The two `receipt_hash`
members of this companion were first defined as the 64 lowercase hex digits alone.
In `arp/0.1` and `arp/0.2`, a reader **MUST** accept both spellings in either
member and compare the digits. A writer **SHOULD** keep writing the digits alone
until the verifiers it exchanges with read both, since a reader of the first
definition rejects the prefix. A later version of this companion takes the
prefixed spelling only. Vectors `cs-12` and `cs-13`.

### 3.5 Not at the same time

`pending` is the whole asynchronous protocol. B answers `pending` when its decision is
not ready, for example because a human has to look. A sends the same request again
later. Because B records what it co-signs (§2 step 4) and the co-signature is
deterministic, B answers a repeated request for a receipt it has already co-signed
from its record.

B **MAY** also deliver a `cosigned` response later, unasked, over any channel. A
applies it exactly as in §3.3. Nothing about the checks depends on when or how the
response arrived.

### 3.6 Relays

A third party **MAY** carry the request and the response between A and B. It
**MUST NOT** sign as the witness. The entry A receives through a relay is byte-identical
to the one B would have returned directly, and A's checks in §3.3 are the same.

## 4. The counterparty's own receipt

A co-signature corroborates A's receipt. It leaves B, and the human B acts for, without
a receipt of their own: B's principal has nothing signed by B's agent that says what
B's agent did.

B **MAY** issue its own receipt for the same interaction. It is an ordinary `arp/0.1`
receipt, issued by B for B's principal, describing B's side. It points at A's receipt
with one extension member.

### 4.1 The link

```json
"extensions": {
  "stellarminds.ai.counterpart": {
    "v": 1,
    "receipt_hash": "<64 lowercase hex, or sha256:<64 lowercase hex> (§3.4)>",
    "receipt_id": "<the original's receipt_id>",
    "issuer_did": "<the original's issuer_did>"
  }
}
```

| Member | Type | Notes |
|---|---|---|
| `v` | integer | **REQUIRED.** `1`. |
| `receipt_hash` | string | **REQUIRED.** The receipt hash (§3.4) of the original. |
| `receipt_id` | string | **REQUIRED.** The original's `receipt_id`, so a holder can find it. |
| `issuer_did` | string | **REQUIRED.** The original's `issuer_did`. |

No other member is allowed. The link is inside `extensions`, so it is inside the bytes
B signs (`spec.md` §12.1). The receipt that carries the link is the **counterpart**; the
receipt it points at is the **original**.

A verifier that does not implement this document treats the member as any other
extension key and accepts the receipt as before. The schema of the value is
`schema/arp/0.1/cosign.schema.json`; it is not referenced from the receipt schema, for
that reason.

### 4.2 Verifying a pair

A verifier that holds both receipts and implements this document **MUST** accept them
as a pair only if all of these hold:

1. Both receipts verify per `spec.md` §6.3.
2. The link has exactly the four members of §4.1, `v` is `1`, and `receipt_hash` is 64
   lowercase hex characters, with or without the `sha256:` prefix (§3.4).
3. The link names the original: `receipt_id` and `issuer_did` equal the original's, and
   `receipt_hash` equals the original's receipt hash.
4. The original does not itself carry the link. A pair is a pair, not a chain.
5. The parties mirror. The counterpart's `issuer_did` is the original's
   `action.counterparty_did`; the counterpart's `action.counterparty_did` is the
   original's `issuer_did`; the two issuers differ.
6. The categories mirror, where the table below defines a mirror for the original's
   category. A category that is not in the table puts no constraint on the counterpart.
7. If both receipts carry `action.amount`, the `currency` is the same and the two
   `cents` add up to zero. `spec.md` §4.2 signs an amount from each principal's own
   point of view, so what one side paid the other side received. An `amount` on either
   receipt that is not an object with a string `currency` and an integer `cents` fails
   this item. An integer is a JSON number with no fractional part: `1250.0` is the
   same number as `1250` and has the same canonical form. `true` is not a number.

Item 1 is the signature check. A receipt that is part of its issuer's hash chain
(`previous_receipt_hash`) can be half of a pair, and a verifier of the pair does not
need its predecessor.

| Original's category | Counterpart's category |
|---|---|
| `purchase` | `payment_received` |
| `payment_sent` | `payment_received` |
| `payment_received` | `payment_sent` or `purchase` |
| `message_sent` | `message_received` |
| `message_received` | `message_sent` |
| `attestation_issued` | `attestation_received` |
| `attestation_received` | `attestation_issued` |

A verifier that holds only the counterpart cannot evaluate the rule. The counterpart is
then an ordinary receipt whose link it has not checked.

B **MUST** verify the original (§2 step 1) before issuing a counterpart that points at
it. A counterpart that points at a receipt B has not verified records someone else's
claim as B's own.

### 4.3 What a pair is and is not

- Each receipt stands on its own. The original is valid without a counterpart, and the
  counterpart is a valid receipt without the original in hand.
- The pair is ordered. The original exists first: the counterpart commits to its hash,
  and the hash covers the original's signature. A receipt cannot point at a receipt
  that points back at it.
- A **MAY** co-sign B's counterpart, as it may co-sign any receipt that names it.
- B's co-signature on the original and B's counterpart are separate statements. B
  **MAY** give either without the other.

## 5. Reputation: one interaction counts once

A reputation profile that scores an agent by its corroborated receipts counts one
interaction once. The original and its counterpart record the same interaction, so:

- A scoring profile that admits receipts carrying the counterpart link **MUST NOT**
  give weight to both receipts of a pair. The original is the unit that earns weight.
  A counterpart is a record for the counterparty's principal and earns none.
- A counterpart **MUST NOT** add an edge to a graph used to detect collusion between
  issuers and counterparties. Otherwise every honest interaction that is recorded on
  both sides would look like two agents vouching for each other.

The scoring method `sm-rep/0.3` applies both rules. A receipt whose `extensions`
has the key `stellarminds.ai.counterpart` at all, whatever its value, is a counterpart
for scoring: the key is inside the issuer's signature, so nobody else can add it, and a
receipt must not be able to earn weight by damaging its own link. `sm-rep/0.3` also
gives weight to a receipt only in the ledger of its own issuer or principal, so the
copy of the original that the counterparty keeps earns the counterparty nothing.

`sm-rep/0.1` and `sm-rep/0.2`, and their earlier names, were defined before this
extension and are unchanged. A ledger scored with them **SHOULD NOT** include receipts
that carry the link.

## 6. Security considerations

- **A co-signature is a claim, not a proof.** It shows that the key named as the
  counterparty signed the receipt. Whether the counterparty checked anything is not
  visible on the wire. §2 says what a conforming counterparty does.
- **Two colluding agents can co-sign anything for each other.** This document does not
  change that. It is what the collusion rules of a reputation profile exist for.
- **The request reveals the receipt to the counterparty.** The counterparty is a party
  to the action, so the receipt describes something it already took part in. A relay
  (§3.6) sees the receipt too. An issuer that does not want a relay to read a receipt
  does not send it through one.
- **Replay.** A request can be replayed to B by anyone. B returns the same
  co-signature it already gave, issues nothing new (§2), and learns nothing new. A
  response can be replayed to A, who attaches a co-signature it already has. Neither
  creates a new statement.
- **A re-signed copy keeps the co-signature.** The co-signature covers the receipt's
  content, not the issuer's signature. Ed25519 signing is deterministic, so an honest
  issuer has one signature per content; an issuer that produces a second valid
  signature over the same content has a receipt with a different receipt hash (§3.4)
  that B's co-signature still verifies over. The content B vouched for is the same.
  A party that needs to pin one exact signed copy uses the receipt hash.
- **Size.** A co-signer handles receipts from agents it does not trust. It bounds what
  it will parse: the reference implementation refuses a receipt nested more than 64
  levels deep and a `signature` longer than a base64 Ed25519 signature (88
  characters) before doing any other work.
- **B's record is what makes step 5 possible.** A counterparty that keeps no record
  cannot notice a second version, and cannot answer a retry after its freshness window
  has passed. Keeping the record is a **MUST** (§2 step 4).
- **Unknown link versions.** A verifier **MUST** reject a link whose `v` it does not
  know as a pair (§4.2 item 2). The receipt that carries it is still valid.

## 7. Test vectors

Vectors for this document are in `vectors/arp/0.1-cosign/`, apart from the `arp/0.1`
corpus, and each is marked `"profile": "cosign"`. Every receipt in them is a valid
`arp/0.1` receipt for a verifier that does not implement this document.
`conformance/arp/test_arp_v01_cosign.py` runs them.

| Vector | Shows |
|---|---|
| `cs-01-cosign-exchange` | A request, a `cosigned` response, and the receipt once the co-signature is attached. |
| `cs-02-declined` | A `refused` response. The receipt stays valid and is not corroborated. |
| `cs-03-witness-not-counterparty` | A `cosigned` response whose signature is real but by a third party. It **MUST NOT** be attached. |
| `cs-04-response-for-another-receipt` | A `cosigned` response whose `receipt_hash` is another receipt's. |
| `cs-05-counterpart-pair` | A payment recorded by both sides. The pair verifies. |
| `cs-06-counterpart-hash-mismatch` | The link carries the hash of a different version of the original. |
| `cs-07-counterpart-parties-not-mirrored` | The counterpart is issued by an agent the original does not name. |
| `cs-08-counterpart-category-mismatch` | A payment answered by a message. |
| `cs-09-counterpart-amount-mismatch` | The two amounts do not add up to zero. |
| `cs-10-counterpart-of-counterpart` | The link points at a receipt that is itself a counterpart. |
| `cs-11-empty-evidence-object` | A verifying co-signature for a receipt signed with `"evidence": {}`. It **MUST NOT** be attached; the receipt is unchanged. |
| `cs-12-counterpart-link-with-chain-link-spelling` | A counterpart link that cites the original as `sha256:<hex>`. The pair verifies (§3.4). |
| `cs-13-response-with-chain-link-spelling` | A `cosigned` response that names the receipt as `sha256:<hex>`. The co-signature is attached (§3.4). |

## 8. Reference implementation

`sm_arp.cosign` in this repository: `witness_receipt` (§2), `cosign_request`,
`answer_cosign_request` and `apply_cosign_response` (§3), `issue_counterpart` and
`verify_counterpart` (§4), and `is_counterpart` for a scoring profile (§5). The `grants`
member of §3 is `cosign_request(receipt, grants=[...])`,
`answer_cosign_request(..., counterpart_grants=[...])` and `carried_grants(message)`.
