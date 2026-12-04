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
| `pub` | string | **OPTIONAL.** The public key: multibase (base58btc, leading `z`) of `varint(multicodec) ‖ raw public key`, with multicodec `0x1210` for `ml-dsa-44`, `0x1211` for `ml-dsa-65` and `0x1212` for `ml-dsa-87`. When it is absent the verifier needs the key from elsewhere (§5.1). |

A verifier **MUST** ignore container and entry members it does not know. They are still
covered by both signatures. The JSON Schema for the container is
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

1. Take the public key from the entry's `pub`. If `pub` is absent, look the key up by
   `(alg, kid)` in a **key resolver**, a source of keys the verifier already has: for
   example the key pinned for the issuer (§6.3) or a verified key binding (§6.2). If
   there is no key, the entry cannot be checked.
2. The SHA-256 of the key **MUST** equal `kid`. This applies to a key from `pub` and to a
   key from the resolver.
3. Rebuild the signing input of §4 from the received receipt: remove `signature`, remove
   `sig` from every entry, compute `C`, and prefix it as in §4 step 3.
4. Verify the entry's `sig` over that input with the key.

The outcome for the receipt is one of three states:

- **verified** — no entry failed and at least one entry verified;
- **failed** — the container is malformed (§3), an entry names an unknown `alg`, a key
  does not match its `kid`, a signature does not verify, or the verified key is not the
  one pinned for the issuer (§6.3);
- **not checked** — none of the above failed, and no entry could be verified because
  the key or the ML-DSA implementation was not available.

A verifier that implements this extension **MUST** make the checks that need no
cryptography (the shape of the container, `alg`, `kid` against the key, the length of
the signature) even when it has no usable ML-DSA implementation. Only step 4 is then
*not checked*.

### 5.2 Policies

What the verifier requires is its **policy**. The policy is chosen by the verifier,
never by the receipt. An unknown policy name is an error, not a default.

| Policy | Rule |
|---|---|
| `classical` | The container is ignored. This is verification without the extension. |
| `auto` (default) | If a container is present and can be checked, it **MUST** verify: a *failed* outcome rejects the receipt. If the outcome is *not checked*, or there is no container, the receipt is accepted on its Ed25519 signature, and the verifier **MUST** report that the post-quantum signature was not verified. |
| `pq-required` | The outcome **MUST** be *verified*. A missing container, a missing key and a missing ML-DSA implementation all reject the receipt. Fail closed. |

`auto` is the migration policy. It never rejects a receipt that is valid without the
extension, and it rejects every receipt whose post-quantum signature is present,
checkable and wrong. §9.1 states what it does not give.

### 5.3 A verifier that knows the policies but not the checks

A verifier may accept a policy argument without implementing §5.1. The reference
library without its optional `pq` dependency is one. Such a verifier does not examine
the container at all. It:

- **MUST** accept, under `auto`, what it accepts without the extension, and report the
  outcome *not checked* with reason `backend-unavailable`;
- **MUST** reject under `pq-required`;
- **MUST NOT** report *verified*.

### 5.4 Reporting

The result of verification **MUST** state, separately from the accept/reject decision:

- whether the Ed25519 signature verified;
- whether the receipt carries a container;
- the post-quantum outcome: `verified`, `failed` or `not-checked`;
- the reason, one of:

| Reason | Outcome | Meaning |
|---|---|---|
| `verified` | verified | A post-quantum signature verified. |
| `policy-classical` | not-checked | Policy `classical`: the container was ignored. |
| `no-container` | not-checked | The receipt carries no container. |
| `key-unavailable` | not-checked | No `pub`, and the resolver had no key. |
| `backend-unavailable` | not-checked | No ML-DSA implementation is available. |
| `malformed-container` | failed | The container is not a well-formed version 1 container. |
| `unknown-alg` | failed | An entry names an algorithm outside §3. |
| `kid-mismatch` | failed | `kid` is not the SHA-256 of the key supplied for it. |
| `bad-signature` | failed | The signature does not verify over the signing input. |
| `binding-mismatch` | failed | The verified key is not the one pinned for the issuer. |

`not-checked` **MUST NOT** be reported, stored or displayed as `verified`. A receipt
accepted with `not-checked` rests on its Ed25519 signature only.

A rejection caused by the container is reported at its own stage, `pq_signature`,
distinct from the `signature` stage of the Ed25519 check.

### 5.5 Receipts the verdict depends on

Some checks authenticate a second receipt: the original of a reversal (`spec.md` §4.2)
and the grant of an authority chain (`spec.md` §4.5). A verifier applying a policy to a
receipt **MUST** apply the same policy when it authenticates those receipts. Under
`pq-required`, an original or a grant without a verified post-quantum signature
authenticates nothing: a forged Ed25519 grant would otherwise authorize a correctly
signed hybrid action.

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

A verifier **MAY** keep a binding store: for each `issuer_did`, the first ML-DSA key it
verified for that issuer and when it first saw it (pin on first use).

- When a store is used, a verified key **MUST** be the key pinned for the receipt's
  `issuer_did`. Otherwise the receipt is rejected with reason `binding-mismatch`.
- If the issuer has no pin yet, the first key that verifies, in a receipt whose Ed25519
  signature also verifies, is pinned.
- A key that was not verified is never pinned. The store is not consulted under
  `classical`.
- One key per issuer. Replacing a pinned key (rotation) is an administrative act
  outside this specification.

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

It follows that `pq-required` resists a forged Ed25519 signature only together with a
key the verifier already trusts. Without a pin or another prior record, `pq-required`
proves that *some* ML-DSA key signed the receipt, not that the issuer's did.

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
  `pub`. The verifier then needs a key resolver (§5.1). Even so, an `ml-dsa-65` receipt
  is about 6.9 KB once base64url-encoded, so the deployment has to confirm its limits
  end to end. Carrying a reference in the header (`receipt_id` and the chain link) and
  the receipt in the body avoids the problem.
- An ML-DSA public key **SHOULD NOT** be used as an identity in a header field. The
  identity stays the Ed25519 `did:key`.

Verifiers **MAY** refuse a container larger than they are prepared to process. Such a
refusal is a *failed* outcome with reason `malformed-container`.

## 9. Security considerations

### 9.1 What `auto` does and does not give

Under `auto`, an attacker who can forge the Ed25519 signature can remove the container
and re-sign. The result is an ordinary receipt, accepted with "no container". `auto`
therefore does not protect against an Ed25519 forger. It detects a post-quantum
signature that is present and wrong, and it lets hybrid and non-hybrid receipts coexist
during migration. A relying party that needs protection against a forged Ed25519
signature uses `pq-required` together with a pinned key (§6.4).

### 9.2 Fail closed

An entry the verifier cannot evaluate is not a verified signature. An unknown `alg` and
a malformed container are failures under `auto` and `pq-required`; they are never
skipped. Under `pq-required`, anything short of a verified signature rejects.

### 9.3 Downgrade by the verifier

A verifier that silently falls back from `pq-required` to `auto`, or from `auto` to
`classical`, defeats the extension. Implementations **MUST** treat an unknown policy
name as an error and **MUST NOT** change policy based on anything in the receipt.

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
[`conformance.md`](./conformance.md) §2.1 defines how they are run.

Every `arp/0.1` verifier **MUST** reach the first expectation on every vector of the
profile. This is the compatibility requirement of §2 in testable form.

## 11. Reference implementation

In the reference library the extension needs the optional `pq` dependency
(`pip install 'sm-arp[pq]'`, which installs the `sm-signing` package).

- `issue_receipt(..., pq_signer=signer, include_pq_pub=True)` issues a hybrid receipt.
- `verify_receipt(r, pq_policy="auto", pq_key_resolver=None, pq_binding_store=None)`
  applies §5 and §6.3. `verify_signature`, `verify_reversal`, `verify_authority_chain`
  and `verify_direct_grant` take the same three arguments.
- The result carries `classical_ok`, `pq_present`, `pq_status`, `pq_reason`,
  `pq_detail` and `pq_verified` next to `ok` / `stage` / `detail`. A post-quantum
  rejection has `stage == "pq_signature"`.
- `pq_signing_input(r)` returns the signing input of §4 step 3.

Without the `pq` dependency the library behaves as §5.3 describes, and issuing a hybrid
receipt raises an error that names the dependency.

## 12. References

- [`spec.md`](./spec.md) — ARP v0.1: §3.2 and §12.1 (`extensions`), §5.1 (witness
  evidence), §6 (canonical signing, hash chain).
- FIPS 204 — Module-Lattice-Based Digital Signature Standard (ML-DSA).
- NIST IR 8547 — Transition to Post-Quantum Cryptography Standards.
- RFC 8785 — JSON Canonicalization Scheme (JCS).
- RFC 4648 — The Base16, Base32, and Base64 Data Encodings.
- RFC 2119 / RFC 8174 — Key words for use in RFCs.
