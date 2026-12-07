# ARP v0.1 — Post-quantum signatures (optional extension)

**Status:** Working Draft.
**Applies to:** receipts with wire version `arp/0.1`. The wire version does not change.
**Extension member:** `extensions["stellarminds.ai.hybrid_signatures"]`.
**Last edited:** 2026-12-04.

> This document specifies one extension that uses the `extensions` carrier of
> [`spec.md`](./spec.md) §12.1. It adds requirements only for implementations that
> choose to support it. It changes no requirement of `spec.md`.

---

## 1. Purpose

A receipt is signed with Ed25519 (`spec.md` §6). Receipts are kept for a long time, and a
signature made today has to be checked years from now. An attacker with a large enough
quantum computer could forge Ed25519 signatures. This extension lets an issuer add a
post-quantum signature, ML-DSA (FIPS 204), next to the Ed25519 signature, and lets a
verifier say what it requires of that signature.

- The Ed25519 signature is not removed, replaced or changed.
- The issuer's identity stays the Ed25519 `did:key` in `issuer_did`.
- A receipt that verifies today keeps verifying.

Hashing is out of scope. SHA-256 is used exactly as in `spec.md`.

## 2. Compatibility

A receipt that carries this extension (a **hybrid receipt**) is a valid `arp/0.1` receipt:

- `version` is `"arp/0.1"`.
- The container is a member of `extensions`, whose key has the `<namespace>.<field>`
  form `spec.md` §12.1 requires. No top-level member is added, so strict verifiers and
  `schema/arp/0.1/receipt.schema.json` accept the receipt unchanged.
- `signature` is computed exactly as in `spec.md` §6.1–§6.2. `extensions` is part of the
  canonical string `C`, so the Ed25519 signature covers the whole container.
- The hash-chain link (`spec.md` §6.4) and the witness rule (`spec.md` §5.1) are
  unchanged (§7).

A verifier that does not implement this extension sees one more unrecognised extension
key. By `spec.md` §12.1 it **MUST NOT** fail on it, and it verifies the receipt on its
Ed25519 signature as before. Such a verifier is conformant to `arp/0.1`; this extension
is not part of `arp/0.1` conformance (§10).

## 3. The extension member

A hybrid receipt has, in its `extensions` object, the member
`stellarminds.ai.hybrid_signatures`. Its value is the **container**:

```json
"extensions": {
  "stellarminds.ai.hybrid_signatures": {
    "v": 1,
    "signatures": [
      {
        "alg": "ml-dsa-65",
        "kid": "sha256:<64 lowercase hex>",
        "sig": "<base64>",
        "pub": "<multibase>"
      }
    ]
  }
}
```

| Member | Type | Requirement |
|---|---|---|
| `v` | integer | **MUST** be `1`. |
| `signatures` | array | **MUST** be a non-empty array of entries. Two entries **MUST NOT** name the same key. |
| `alg` | string | **REQUIRED.** One of `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` (the ML-DSA parameter sets of FIPS 204). `ml-dsa-65` is the default and **RECOMMENDED**. Any other value, `ed25519` included, is an unknown `alg`. |
| `kid` | string | **REQUIRED.** `sha256:` followed by the lowercase hex SHA-256 of the raw public key bytes. |
| `sig` | string | **REQUIRED.** Standard base64 with padding (RFC 4648 §4) of the raw ML-DSA signature. |
| `pub` | string | **OPTIONAL.** The public key: multibase (base58btc, leading `z`) of `varint(multicodec) ‖ raw public key`, with multicodec `0x1210` for `ml-dsa-44`, `0x1211` for `ml-dsa-65` and `0x1212` for `ml-dsa-87`. When it is absent the verifier needs the key from elsewhere (§5.1). When it is present it is a convenience, not a credential: a key that only `pub` vouches for does not satisfy `pq-required` (§5.2). |

A verifier **MUST** ignore container and entry members it does not know. They are still
covered by both signatures. A container is bounded: §5.6 gives the limits, and a
container outside them is malformed. The JSON Schema for the container is
`schema/arp/0.1/pq-signatures.schema.json`. It is deliberately not referenced from the
receipt schema, so that a verifier without this extension keeps accepting any value
under the key (§2).

The other members of `extensions` are unaffected. A receipt **MAY** carry this member
next to any other extension.

## 4. Signing

Signing is nested. The post-quantum signature is made first, and the Ed25519 signature
is made over the result.

1. Build the receipt with the container in place. Each entry holds `alg`, `kid` and,
   if used, `pub`, and has no `sig`. The receipt has no `signature`.
2. Compute `C`, the canonical string of `spec.md` §6.1, for that receipt. This is the
   same procedure the Ed25519 signature uses: no `signature`, witness evidence detached,
   RFC 8785 (JCS).
3. The **post-quantum signing input** is the 20 ASCII bytes `sm-signing/hybrid/v1`
   (the identifier of the hybrid profile this extension follows), then one `0x00` byte,
   then `C`.
4. Each entry's key signs that input with ML-DSA (FIPS 204, pure ML-DSA, empty context
   string). The base64 of the signature becomes the entry's `sig`.
5. Compute `signature` exactly as `spec.md` §6.2 says. Its input is the canonical string
   of the receipt as it now stands, `sig` values included.

Consequences:

- The ML-DSA signature covers every signed member of the receipt, `issuer_did` and the
  entry's own `alg`, `kid` and `pub` included. It does not cover `sig` values or
  `signature`.
- The Ed25519 signature covers the container, so removing or altering a post-quantum
  signature breaks the Ed25519 signature.
- ML-DSA signing is randomized by default. Signing the same receipt twice gives two
  different `sig` values, hence two different `signature` values and chain links. A
  receipt is issued once; a second signing is a different receipt body under the same
  `receipt_id`, which an Issuer Log refuses as a rewrite (`spec.md` §10.2).

## 5. Verification

### 5.1 Checking the container

A verifier that implements this extension verifies the Ed25519 signature first, as
`spec.md` §6.3 requires. That signature **MUST** verify under every policy below. Then,
for each entry:

1. Find the public key, in this order:
   1. **The verifier's key resolver**: a lookup by `(issuer_did, alg, kid)` into keys
      the verifier already trusts **for that issuer**, for example keys from key
      bindings it verified and recorded (§6.2) or from its own configuration.
      `issuer_did` is the issuer of the receipt being checked. A resolver answers the
      question "is this the key of *this* issuer"; a key the verifier holds for another
      issuer is not a trusted key for this one, and a resolver **MUST NOT** return it.
      Otherwise every participant whose key the verifier holds could sign in the name
      of every other. A verifier that has a resolver **MUST** consult it for every
      entry, whether or not the entry carries `pub`. A key the resolver returns is the
      key that is used. If the entry also carries `pub` and `pub` is a different key,
      the entry fails (reason `key-conflict`): `pub` **MUST NOT** override the
      resolver. A resolver that holds a key for the issuer **MAY** return it for any
      `kid`; an entry under another key then fails (`kid-mismatch`). A resolver that
      holds keys for the issuer and answers "no key" for a `kid` that is none of them
      **MUST** say that the issuer is enrolled (in the reference implementation it
      raises `PQKeyNotEnrolledError`), so that the opt-in of §5.2 is not applied to
      that issuer. Otherwise it cannot be told apart from a resolver that has never
      heard of the issuer.
   2. Otherwise, if the verifier has no resolver, or uses `pq_trust_inline_pub` (§5.2)
      for an issuer it has no record of, **the entry's own `pub`**. A verifier whose resolver returned nothing for this
      issuer **MUST NOT** fall back to `pub` as if it had no resolver: an unknown key
      is not an in-object key. A signature that verifies only under `pub` is then *not
      checked*, with reason `key-untrusted`, under `auto` as well as `pq-required`.
   3. Otherwise, if the entry names the key pinned for the issuer (§6.3) and the pin
      recorded the key itself, **the pinned key**.

   If none of these gives a key, the entry cannot be checked.
2. The SHA-256 of the key **MUST** equal `kid`, whichever source the key came from.
3. Rebuild the signing input of §4 from the received receipt: remove `signature`, remove
   `sig` from every entry, compute `C`, and prefix it as in §4 step 3.
4. Verify the entry's `sig` over that input with the key.

The verifier records the **key source** of each entry:

- `resolver` — the verifier's resolver returned the key;
- `pinned` — the key is the one pinned for the issuer (§6.3) and did not come from the
  resolver;
- `inline` — only the receipt's own `pub` vouches for the key.

A key whose source is `resolver` or `pinned` is a **trusted key**. A key whose source is
`inline` is not. Everything in a receipt, `pub` included, was written by whoever made the
Ed25519 signature, so an in-object key says nothing that the Ed25519 signature does not
already say.

The outcome for the receipt is one of three states:

- **verified** — no entry failed, and at least one entry verified under a key the policy
  counts (§5.2);
- **failed** — the container is malformed (§3) or outside the limits of §5.6, an entry
  names an unknown `alg`, a key does not match its `kid`, `pub` contradicts the
  resolver, the resolver itself failed (§5.6), a signature does not verify, the
  verified key is not the one pinned for the issuer, or a binding store is used and
  `issuer_did` is not in canonical form (§6.3);
- **not checked** — none of the above failed, and no entry counts as verified: the key
  or the ML-DSA implementation was not available, or the signature verified only under
  an in-object key and the policy requires a trusted key (reason `key-untrusted`).

A verifier that implements this extension **MUST** make the checks that need no
cryptography (the shape and the limits of the container, `alg`, `kid` against the key,
the length of the signature) even when it has no usable ML-DSA implementation. Only
step 4 is then *not checked*.

### 5.2 Policies

What the verifier requires is its **policy**. The policy is chosen by the verifier,
never by the receipt. An unknown policy name is an error, not a default.

| Policy | Rule |
|---|---|
| `classical` | The container is ignored. This is verification without the extension. The key resolver and the binding store are not consulted. |
| `auto` (default) | If a container is present and can be checked, it **MUST** verify: a *failed* outcome rejects the receipt. If the outcome is *not checked*, or there is no container, the receipt is accepted on its Ed25519 signature, and the verifier **MUST** report that the post-quantum signature was not verified. For a verifier without a resolver, a signature that verifies under the receipt's own `pub` counts as *verified* here, and its key source is reported as `inline`; for a verifier whose resolver has no key for the issuer it is *not checked* (`key-untrusted`, §5.1). For an issuer that has a pin, `auto` applies the rule of `pq-required` (§6.3). |
| `pq-required` | The outcome **MUST** be *verified*, and under a **trusted key**: one the verifier's resolver returned for the receipt's issuer, or the one pinned for that issuer. A missing container, a missing key and a missing ML-DSA implementation all reject the receipt. Fail closed. |

**The trusted-key rule of `pq-required`.** A signature that verifies only under the
receipt's own `pub` does **not** satisfy `pq-required`. Its entry is *not checked*, with
reason `key-untrusted`, and unless another entry verifies under a trusted key the
receipt is rejected. `pq-required` exists to resist an attacker who can forge the
Ed25519 signature. That attacker can replace the container with one made by an ML-DSA
key of their own and put that key in `pub`; the result is consistent in every respect a
verifier can check from the receipt alone. Only a key the verifier got from somewhere
else tells the two apart.

Consequences:

- A wrong signature under an in-object key still fails the receipt, so `pq-required` is
  never more lenient than `auto`.
- Without a resolver and without a pin, `pq-required` rejects every receipt.
- A verifier **MAY** offer an opt-in that makes an in-object key count under
  `pq-required`. That is trust on first use: it establishes that the holder of *some*
  ML-DSA key signed the receipt, not that the key is the issuer's, and it adds nothing
  against an attacker who can forge the Ed25519 signature. The opt-in **MUST** be off by
  default, and the key source **MUST** still be reported as `inline`.
- **An in-object key never overrides an enrolled issuer.** The opt-in applies only to an
  issuer the verifier has no record of: one for which the resolver holds no key and
  the binding store holds no pin. For an issuer whose keys the resolver holds (§5.1),
  an entry that verifies only under a different in-object key is *not checked*
  (`key-untrusted`), with or without the opt-in. For a pinned issuer it is *failed*
  (`binding-mismatch`, §6.3). Either way it never satisfies `pq-required` and is never
  pinned. Otherwise the opt-in would let anyone who can forge the Ed25519 signature
  replace a key the verifier already holds.
- **The opt-in together with a resolver needs a resolver that can say "enrolled".** A
  resolver that answers "no key" for a `kid` of an issuer whose keys it holds cannot be
  told apart from one that has never heard of the issuer, and the opt-in would then let
  an in-object key stand in for the enrolled one. A verifier **MUST** therefore refuse
  the opt-in together with a resolver that is not declared to keep the rule of §5.1
  (an *issuer-aware* resolver), as a caller error, before it examines the receipt. In
  the reference implementation such a resolver carries the attribute
  `__sm_pq_issuer_aware__ = True`, which `pq_issuer_key_resolver(...)` sets; any other
  resolver combined with `pq_trust_inline_pub=True` raises `ValueError`. The opt-in
  without a resolver is unchanged: every issuer is then one the verifier has no record
  of, and a pin still guards every later receipt.

`auto` is the migration policy. For an issuer without a pin it never rejects a receipt
that is valid without the extension, and it rejects every receipt whose post-quantum
signature is present, checkable and wrong. §9.1 states what it does not give.

### 5.3 A verifier that knows the policies but not the checks

A verifier may accept a policy argument without implementing §5.1. The reference
library without its optional `pq` dependency is one. Such a verifier does not examine
the container at all. It:

- **MUST** accept, under `auto`, what it accepts without the extension, and report the
  outcome *not checked* with reason `backend-unavailable`;
- **MUST** reject under `pq-required`;
- **MUST NOT** report *verified*;
- if it is given a binding store, **MUST** still honour a pin as a commitment (§6.3):
  it cannot establish that the pinned key signed, so it rejects a receipt from a pinned
  issuer under `auto` as well. A missing implementation must not undo a pin.

### 5.4 Reporting

The result of verification **MUST** state, separately from the accept/reject decision:

- whether the Ed25519 signature verified;
- whether the receipt carries a container;
- the post-quantum outcome: `verified`, `failed` or `not-checked`;
- the key source behind that outcome (§5.1): `resolver`, `pinned` or `inline`, or none
  when no key was used. A relying party that needs to know whether anyone but the
  receipt itself vouched for the key reads this: `inline` means nobody did;
- whether a pin for the issuer made a verified signature from the pinned key a
  requirement (§6.3);
- the reason, one of:

| Reason | Outcome | Meaning |
|---|---|---|
| `verified` | verified | A post-quantum signature verified. |
| `policy-classical` | not-checked | Policy `classical`: the container was ignored. |
| `no-container` | not-checked | The receipt carries no container. |
| `key-unavailable` | not-checked | No key: the resolver had none, the entry has no `pub`, and no pin recorded one. |
| `key-untrusted` | not-checked | The signature verifies, but only under the receipt's own `pub`, and the policy requires a trusted key (§5.2), or the verifier's resolver has no key for the issuer under that `kid` (§5.1), or the resolver holds other keys for the issuer, so the opt-in of §5.2 does not apply. |
| `backend-unavailable` | not-checked | No ML-DSA implementation is available. |
| `malformed-container` | failed | The container is not a well-formed version 1 container, or is outside the limits of §5.6. |
| `unknown-alg` | failed | An entry names an algorithm outside §3. |
| `kid-mismatch` | failed | `kid` is not the SHA-256 of the key supplied for it. |
| `key-conflict` | failed | The entry's `pub` is not the key the resolver returned for its `kid`. |
| `bad-signature` | failed | The signature does not verify over the signing input. |
| `binding-mismatch` | failed | The verified key is not the one pinned for the issuer. |
| `invalid-subject` | failed | A binding store is used and `issuer_did` is not a canonical Ed25519 `did:key` (§6.3). |
| `resolver-error` | failed | The key resolver failed, or returned something that is neither a key nor "no key" (§5.6). |
| `canonicalizer-error` | failed | The canonical bytes of the receipt could not be produced for the post-quantum check (§5.6). |

`not-checked` **MUST NOT** be reported, stored or displayed as `verified`. A receipt
accepted with `not-checked` rests on its Ed25519 signature only. A receipt accepted as
`verified` with key source `inline` rests on its Ed25519 signature too, as far as the
identity of the signer goes. A summary flag meaning "a post-quantum signature verified"
(the reference library's `pq_verified`) **MUST NOT** be set for key source `inline`, and
a tool that displays a result **MUST NOT** present it as a verified post-quantum
signature: it says that the key is not trusted.

A rejection caused by the container is reported at its own stage, `pq_signature`,
distinct from the `signature` stage of the Ed25519 check.

### 5.5 Receipts the verdict depends on

Some checks authenticate a second receipt: the original of a reversal (`spec.md` §4.2)
and the grant of an authority chain (`spec.md` §4.5). A verifier applying a policy to a
receipt **MUST** apply the same policy, with the same resolver and binding store, when
it authenticates those receipts. Under `pq-required`, an original or a grant without a
post-quantum signature verified under a trusted key authenticates nothing: a forged
Ed25519 grant would otherwise authorize a correctly signed hybrid action. A grant is
issued by another identity than the action, so the verifier needs a trusted key for
each issuer in the chain, and the resolver is asked about each receipt's own issuer:
the key the verifier holds for the agent that issued the action does not vouch for a
grant in the principal's name.

The post-quantum outcome a verifier reports for a receipt is that receipt's own. The
outcome for each receipt it depends on **SHOULD** be reported next to it (the reference
library: `pq_dependencies`), so that "the action's post-quantum signature verified" is
not read as "so did the grant's" under `auto`.

Other receipts a check may touch are **not** authenticated by this extension: witness
co-signatures (`spec.md` §5) are Ed25519 only, VRP attestations and ledgers are Ed25519
only, and a hash-chain check (`spec.md` §6.4) compares a hash and does not authenticate
the predecessor at all. A verifier that relies on a predecessor under `pq-required`
verifies it as a receipt in its own right.

### 5.6 Limits and hostile input

Everything in a container is controlled by whoever sends the receipt. A verifier
**MUST** bound it before decoding anything. Each limit is checked on the value as
received; a value over its limit is rejected without being decoded, as a *failed*
outcome with reason `malformed-container`. The limits are sized from the largest
legitimate value, that of `ml-dsa-87` (public key 2,592 bytes, signature 4,627 bytes).

| What | Limit | Largest legitimate value |
|---|---|---|
| entries in `signatures` | 8 | — |
| `pub`, characters | 4,096 | 3,544 (`ml-dsa-87`) |
| `sig`, characters | 8,192 | 6,172 (`ml-dsa-87`) |
| `kid`, characters | exactly 71 | 71 |
| nesting of objects and arrays inside the container, the container being level 1 | 32 | 3 |
| objects and arrays in the container, in total | 1,024 | 3 to 10 |

The nesting limits apply to the members a verifier does not know (§3), which it must
still carry into `C`. An issuer **MUST NOT** produce a container outside these limits.
An `issuer_did` longer than 64 characters (the canonical form has 56) is rejected
without being decoded, whatever the policy and with or without a binding store: base58
decoding costs the square of the length, and `issuer_did` is decoded for the Ed25519
check before anything else. The reference verifier rejects it at the Ed25519 stage
(`signature`). Any spelling of the issuer's key other than the canonical one (trailing
whitespace, for one) is rejected there too, so one key has one name.

Verification **MUST** return a verdict, and **MUST NOT** fail with an error, for
anything the sender of a receipt controls: any shape, type, size or depth of container
or entry, and of every other member of the receipt and of the receipts it depends on. The same holds for the verifier's own key resolver, because it runs on the
sender's data: if the resolver fails, or returns something that is neither a key nor
"no key", the entry fails with reason `resolver-error`. That rejects under `auto` as
well as `pq-required`. A lookup that failed is not a lookup that found nothing, and
reading it as "no key" would turn a fault into an accepted, unchecked receipt. Likewise,
if the canonical bytes for the post-quantum check cannot be produced, the outcome is
*failed* with reason `canonicalizer-error`.

What may still be an error is a mistake in how the verifier was called (an unknown
policy name), and a binding store that cannot be read: that says the store is
unavailable, which is not a property of the receipt, and the verification has no
verdict to give.

## 6. Key binding

The Ed25519 `did:key` in `issuer_did` stays the issuer's name. The ML-DSA key is a
second key of that issuer. Three things tie it to the name.

### 6.1 The receipt itself

In every hybrid receipt the Ed25519 signature covers `kid` (and `pub`), and the ML-DSA
signature covers `issuer_did`. Each key signs a statement that names the other.

### 6.2 A key-binding object

The hybrid profile defines a standalone object that states the binding once, instead
of leaving it implied by each receipt:

```json
{"type": "sm-signing/key-binding/v1",
 "subject": "did:key:z6Mk…",
 "alg": "ml-dsa-65",
 "kid": "sha256:<64 hex>",
 "pub": "<multibase>",
 "issued_at": "2026-12-04T10:00:00Z"}
```

`subject` is the Ed25519 `did:key`. The object is signed by both keys in the nested
order of §4 (ML-DSA first, then Ed25519 over the result), and both signatures **MUST**
verify. Its exact serialization is defined by the hybrid profile, not by ARP.
`issued_at` is the signers' claim, not evidence of when the binding was made. ARP does not define a receipt category for this
object; an issuer publishes it next to its receipts, and a verifier checks it before
trusting the key it names.

### 6.3 A binding store

A verifier **MAY** keep a binding store: for each `issuer_did`, one pinned ML-DSA key
(`alg`, `kid`, and the key itself when it was known) and when the store first recorded
it.

**The subject of a pin** is the receipt's `issuer_did`: the Ed25519 identity whose key
verified the receipt's signature, in the one canonical spelling of that `did:key`. When
a store is used, a verifier **MUST** reject a receipt whose `issuer_did` is any other
spelling of the key (reason `invalid-subject`). Treating another spelling as another
issuer would give it a lookup that finds no pin.

**A pin is a commitment.** When the store holds a pin for the receipt's issuer, then
under `auto` as well as under `pq-required`:

- a signature from the pinned key **MUST** verify. A receipt with no container, a
  receipt whose container was removed, and a receipt whose entry cannot be checked (no
  key, no ML-DSA implementation) are all rejected, with the reason that applies
  (`no-container`, `key-unavailable`, `backend-unavailable`), and the verifier reports
  that a pin required the signature;
- a receipt whose only verified signatures are from other keys is rejected with reason
  `binding-mismatch`, whatever vouches for those keys;
- the pinned key is a trusted key (§5.1), and a pin that recorded the key itself is a
  source of the key for an entry without `pub`.

A store that holds no pin for the issuer changes nothing. The store is not consulted
under `classical`.

**Verification does not pin.** Checking a receipt reads the store and **MUST NOT** write
to it. A pin is created only by an explicit act:

- recording the key of a key-binding object after both of its signatures verified
  (§6.2), or an entry made by the verifier's administrator; or
- an explicit request to pin from a receipt, which is trust on first use. If the issuer
  has no pin, the receipt is accepted and **every** entry verified, the key of the
  strongest parameter set present is pinned (the first such entry on a tie). The choice
  is the verifier's: the order of the entries, which is the signer's, **MUST NOT**
  decide it. Under every policy such a request pins only a key the resolver returned
  for this issuer. A key that only the receipt's own `pub` vouches for **MUST NOT** be
  pinned unless the opt-in of §5.2 is also set, which makes the request trust on first
  use in the plain sense. Without that rule, anyone who can produce the issuer's
  Ed25519 signature could get a key of their own pinned first and lock the real issuer
  out.

A key that was not verified is never pinned, and nothing is pinned from a receipt that
is not accepted. "Accepted" means by the whole verification: the pin is written only
after every check the verifier makes has passed (structure, both signatures,
freshness, the reversal and authority-chain checks with the receipts they
authenticate, the hash chain). A receipt rejected at any stage, including a replayed
old receipt rejected as stale, leaves the store as it was; the same holds for a grant
or an original whose dependent receipt is rejected.

One key per issuer. Replacing a pinned key (rotation) is an administrative act outside
this specification. Pinning **MUST** be atomic: of several concurrent attempts to pin
different keys for one issuer that has no pin, exactly one succeeds.

**Several issuers in one verification.** A verification that pins for more than one
issuer (a receipt and its grant, or a reversal and its original) reads the store for
every one of them before it writes, and writes nothing if any is already pinned to
another key. The writes themselves are one atomic pin per issuer, not one transaction:
a binding store has no way to take a pin back. If another writer pins a different key
for one of the issuers after that read and before its write, the verification is
rejected (`binding-mismatch`), that issuer keeps the other writer's key, and the pins
already written for the other issuers stay. Each of those is a pin the verification was
entitled to write: that issuer's receipt was accepted, and every entry of it verified
under a key the verifier trusts for that issuer. An issuer is never left with two keys.
A verifier that needs all or nothing serializes verifications that pin.

### 6.4 Limitation

Once Ed25519 is breakable, a binding is only as good as the record of it made **before**
that point.

An attacker who can forge Ed25519 signatures can produce a hybrid receipt, or a
key-binding object, that ties an ML-DSA key of its own to any Ed25519 identity. Nothing
inside the object distinguishes it from a genuine one. What distinguishes them is a
record that predates the break: a pin in the verifier's store, or an entry in a log the
verifier trusts. Bindings **SHOULD** therefore be pinned or logged early, while Ed25519
still holds. `issued_at`, or any other timestamp inside a signed object, **MUST NOT** be
used as that record.

This is why `pq-required` counts only a trusted key (§5.2): it resists a forged Ed25519
signature exactly as far as the verifier's resolver and pins are older than the forgery.
A verifier that turns on the opt-in for in-object keys gets a policy that requires *a*
post-quantum signature and proves only that some ML-DSA key signed the receipt.

The same holds for the first pin. Pinning a key for an issuer the verifier has no record
of is trust on first use: the verifier takes the first key it is shown. That is sound
while Ed25519 signatures cannot be forged, and it is why pinning is an explicit act and
not a side effect of verification.

## 7. What does not change

- **Hash chain** (`spec.md` §6.4). The link is the SHA-256 of the predecessor's canonical
  bytes including `signature`. Those bytes include `extensions`, so the link covers the
  container. No rule changes.
- **Witness evidence** (`spec.md` §5.1). `evidence.witness_signatures` is detached from
  the Ed25519 signature, from the chain link, and, because the post-quantum signing
  input is built from the same `C`, from the post-quantum signature. A witness appended
  after issuance invalidates nothing. A witness signs `C`, which includes the container.
- **Structure and schema.** No top-level member, no new category, no change to any
  existing schema file.
- **Freshness, reversal, authority chain.** Unchanged, apart from §5.5.
- **Where the container lives.** The only carrier of the container in ARP is
  `extensions` inside the signed body (§3, `spec.md` §12.1), so the Ed25519 signature
  always covers it: no one can replace or remove it without producing a new Ed25519
  signature. ARP defines no carrier outside the signed bytes. A container found anywhere
  else in a receipt (at the top level, in evidence, in a witness co-signature) is not
  read as a container.

## 8. Size and transport

ML-DSA keys and signatures are large. The figures below are the bytes one container
with one entry adds to the compact JSON of a receipt.

| `alg` | Public key | Signature | Added with `pub` | Added without `pub` |
|---|---|---|---|---|
| `ml-dsa-44` | 1,312 bytes | 2,420 bytes | about 5.2 KB | about 3.4 KB |
| `ml-dsa-65` | 1,952 bytes | 3,309 bytes | about 7.3 KB | about 4.6 KB |
| `ml-dsa-87` | 2,592 bytes | 4,627 bytes | about 9.9 KB | about 6.4 KB |

A small `ml-dsa-65` hybrid receipt is about 7.8 KB of JSON with `pub` and about 5.2 KB
without it. The same receipt without the extension is about 0.6 KB.

ARP does not define an HTTP binding, but receipts are sometimes carried in HTTP header
fields. Servers and intermediaries commonly limit the whole header section to 8 KiB or
less.

- A hybrid receipt **SHOULD** be carried in a message body, not in a header field.
- A hybrid receipt that includes `pub` **SHOULD NOT** be carried in a header field. It
  exceeds common limits on its own (about 10.5 KB once base64url-encoded).
- If a hybrid receipt has to be carried in a header field, the issuer **SHOULD** omit
  `pub`. The verifier then needs the key from its resolver or from a pin that recorded
  it (§5.1). Even so, an `ml-dsa-65` receipt is about 6.9 KB once base64url-encoded, so
  the deployment has to confirm its limits end to end. Carrying a reference in the
  header (`receipt_id` and the chain link) and the receipt in the body avoids the
  problem.
- An ML-DSA public key **SHOULD NOT** be used as an identity in a header field. The
  identity stays the Ed25519 `did:key`.

A verifier **MUST** refuse a container outside the limits of §5.6 before decoding it.
The refusal is a *failed* outcome with reason `malformed-container`.

## 9. Security considerations

### 9.1 What `auto` does and does not give

Under `auto`, an attacker who can forge the Ed25519 signature has two moves. They can
remove the container and re-sign: the result is an ordinary receipt, accepted with "no
container". Or they can replace the container with one made by an ML-DSA key of their
own: the result is accepted as *verified*, with key source `inline`. `auto` therefore
does not protect against an Ed25519 forger. It detects a post-quantum signature that is
present and wrong, and it lets hybrid and non-hybrid receipts coexist during migration.

Two things do protect against that attacker:

- `pq-required`, because it accepts only a trusted key (§5.2). It needs a resolver or a
  pin to accept anything at all.
- A pin (§6.3), which closes both moves for the pinned issuer under `auto` as well.

Both rest on a record the verifier made before the forgery became possible (§6.4).

### 9.2 Fail closed

An entry the verifier cannot evaluate is not a verified signature. An unknown `alg`, a
malformed or oversized container, a `pub` that contradicts the resolver and a resolver
that fails are failures under `auto` and `pq-required`; they are never skipped. Under
`pq-required`, anything short of a signature verified under a trusted key rejects. For
an issuer with a pin the same holds under `auto`, including when the verifier has no
ML-DSA implementation at all (§5.3).

### 9.3 Downgrade by the verifier

A verifier that silently falls back from `pq-required` to `auto`, or from `auto` to
`classical`, defeats the extension. Implementations **MUST** treat an unknown policy
name as an error and **MUST NOT** change policy based on anything in the receipt. The
same goes for the two switches that widen what a verifier accepts or records, the
opt-in for in-object keys (§5.2) and the request to pin (§6.3): each is off unless the
verifier's own configuration turns it on.

### 9.4 What the extension does not change

The threats of `spec.md` §11 and of the threat model apply unchanged. A post-quantum
signature says who signed the receipt. It does not make the issuer's claims about the
principal, the authority or the action any more true.

## 10. Conformance

The extension is optional and is not part of `arp/0.1` conformance. Its vectors are in
`vectors/arp/0.1-pq-signatures/`, apart from the `arp/0.1` corpus in
`vectors/arp/0.1/`, which is unchanged. Each vector is marked
`"profile": "pq-signatures"` and states two expectations: what a verifier without the
extension reports, and what a verifier with it reports under `auto` and `pq-required`.
The second depends on which keys the verifier trusts, so it is stated for the vector's
base configuration and, where it differs, for a verifier whose resolver holds the key,
whose binding store has a pin for the issuer, or that opted in to in-object keys.
[`conformance.md`](./conformance.md) §2.1 defines how they are run.

Every `arp/0.1` verifier **MUST** reach the first expectation on every vector of the
profile. This is the compatibility requirement of §2 in testable form.

## 11. Reference implementation

In the reference library the extension needs the optional `pq` dependency
(`pip install 'sm-arp[pq]'`, which installs the `sm-signing` package).

- `issue_receipt(..., pq_signer=signer, include_pq_pub=True)` issues a hybrid receipt.
- `verify_receipt(r, pq_policy="auto", pq_key_resolver=None, pq_binding_store=None,
  pq_trust_inline_pub=False, pq_pin_new=False)` applies §5 and §6.3.
  `verify_signature`, `verify_reversal`, `verify_authority_chain` and
  `verify_direct_grant` take the same five arguments.
  - `pq_key_resolver(issuer_did, alg, kid)` returns the raw public key bytes of the key
    the verifier trusts for that issuer, or `None` (§5.1). A resolver that holds keys
    for the issuer raises `sm_arp.PQKeyNotEnrolledError` for a `kid` that is none of
    them (§5.1, §5.2), or returns the issuer's key.
  - `pq_issuer_key_resolver({issuer_did: [multibase public key, ...]})` builds such a
    resolver from the keys the verifier trusts for each issuer, and marks it
    issuer-aware (`sm_arp.PQ_ISSUER_AWARE_MARKER`, `"__sm_pq_issuer_aware__"`). A
    caller-written resolver that keeps the rule of §5.1 may set that attribute to
    `True` itself.
    The marker is a promise about behaviour, kept as a plain attribute.
    `functools.partial`, a lambda and a bound method that wrap a marked resolver do not
    carry it, so the opt-in together with one of them raises `ValueError`.
    `functools.wraps` (`update_wrapper`) and `functools.lru_cache` copy it, so such a
    wrapper must keep the rule of §5.1: it must never swallow `PQKeyNotEnrolledError`
    and never return `None` for an issuer whose keys it holds. For a `kid` that is none
    of an enrolled issuer's keys, `pq_issuer_key_resolver(...)` raises
    `PQKeyNotEnrolledError`: the signature is `not-checked` / `key-untrusted` under
    `auto`, the receipt is rejected under `pq-required`, and nothing is pinned.
  - `pq_binding_store` is the store of §6.3. It is looked up under the receipt's
    `issuer_did`.
  - `pq_trust_inline_pub=True` is the opt-in of §5.2. Together with a
    `pq_key_resolver` that is not marked issuer-aware it raises `ValueError` (§5.2).
  - `pq_pin_new=True` is the explicit request to pin of §6.3. It needs a store. The pin
    is written after every stage of the call has accepted the receipt. Either switch
    under `classical`, where it could do nothing, is an error.
- The result carries `classical_ok`, `pq_present`, `pq_status`, `pq_reason`,
  `pq_detail`, `pq_key_source` (`"resolver"`, `"pinned"`, `"inline"` or `None`),
  `pq_pin_required` and `pq_verified` next to `ok` / `stage` / `detail`, and
  `pq_dependencies`, one report per grant or original the verdict depended on (§5.5). A
  post-quantum rejection has `stage == "pq_signature"`. `pq_verified` is `True` only
  for key source `resolver` or `pinned` (§5.4).
- The conformance harness (`conformance.arp.verify_receipt`) and the command line
  (`arp verify` and `arp render`, each with `--pq-policy … --pq-key ISSUER_DID=MULTIBASE`)
  take the same policy and report the post-quantum outcome; none reports a
  `not-checked` signature, or one under an `inline` key, as verified, and `arp render`
  never shows a receipt rejected at `pq_signature` with its outcome glyph. The
  harness's `verify_pq_signatures` checks the Ed25519 signature first, and the library's
  low-level `sm_arp.pq.check` never pins.
- `pq_signing_input(r)` returns the signing input of §4 step 3.

Without the `pq` dependency the library behaves as §5.3 describes, and issuing a hybrid
receipt raises an error that names the dependency. An exception raised by the binding
store itself is not turned into a verdict (§5.6).

## 12. References

- [`spec.md`](./spec.md) — ARP v0.1: §3.2 and §12.1 (`extensions`), §5.1 (witness
  evidence), §6 (canonical signing, hash chain).
- FIPS 204 — Module-Lattice-Based Digital Signature Standard (ML-DSA).
- NIST IR 8547 — Transition to Post-Quantum Cryptography Standards.
- RFC 8785 — JSON Canonicalization Scheme (JCS).
- RFC 4648 — The Base16, Base32, and Base64 Data Encodings.
- RFC 2119 / RFC 8174 — Key words for use in RFCs.
