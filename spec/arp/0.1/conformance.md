# ARP Conformance — v0.1

**Status:** Working Draft.
**Last edited:** 2026-05-31.

> **Source of truth.** ARP owns *what an ARP runtime must do to be conformant*
> (this document) and the receipt vectors it is tested against
> (`vectors/arp/0.1/`). It does **not** own the conformance-badge mechanism —
> that is specified by **[`sm-conformance`](https://github.com/Sharathvc23/sm-conformance)**,
> the substrate every Stellarminds primitive shares. ARP is its first consumer.

---

## 1. What conformance means for ARP

A runtime that claims to implement ARP must prove two things:

1. **It speaks the protocol.** Its receipts conform to the ARP receipt spec.
2. **That proof is portable.** It ships a signed, offline-verifiable badge that
   any party can re-check without trusting a service.

ARP defines (1). The badge in (2) is defined by `sm-conformance`. This split is
deliberate: the badge envelope — signing, canonical encoding, `suite_digest`
pinning, the verification algorithm, and the self → lab → CI trust ladder — is a
generic mechanism with no ARP-specific content, so it lives in its own primitive
rather than inside this spec. Re-specifying it here would fork a shared standard.

## 2. ARP conformance criteria

A **conformant ARP runtime** is one that:

1. Emits receipts whose serialized form passes the JSON Schemas in
   `schema/arp/0.1/`.
2. Computes signatures per `spec.md` §6 such that every positive vector in
   `vectors/arp/0.1/` verifies.
3. Rejects every negative vector in `vectors/arp/0.1/` at the documented stage
   (schema, signature, freshness, reversal, hash chain, etc.).

Two inputs come from the run, not the receipt. A vector that carries a
`verifier_now` member is verified as a live event at that instant, with the
default ±300 s `issued_at` window (`spec.md` §3.3); a vector without one is
verified after the fact, with no window. The positive vectors are the originals
the verifier holds for the reversal-issuer rule (`spec.md` §4.2).

The ARP conformance suite is `conformance/arp/` — it loads the vectors and
checks a runtime against (1)–(3). It is framework-agnostic: no framework-specific
code paths are exercised.

### 2.0 `arp/0.2`

`arp/0.2` ([`../0.2/spec.md`](../0.2/spec.md)) has its own corpus,
`vectors/arp/0.2/`, run by `conformance/arp/test_arp_v02.py`. Its vectors carry
what the verifier holds, in `grants` and `revocations`, and add the outcome
`authority_fail`. A runtime that claims `arp/0.2` meets criteria (1)–(3) above and
gives every vector of that corpus its documented outcome (`../0.2/spec.md` §7).

Claiming `arp/0.1` does not require `arp/0.2`. An `arp/0.1` verifier rejects an
`arp/0.2` receipt as a version it does not implement (`spec.md` §12.3).

A conformance badge (§3) attests the `arp/0.1` suite: its `suite_digest` pins
`vectors/arp/0.1/` only, and adding the `arp/0.2` corpus did not change it.

`vectors/arp/0.2-policy/` is not part of either claim. It holds the vectors of the
informative local policy ([`../0.2/policy.md`](../0.2/policy.md)), for implementations that
offer those opt-in checks. Each vector states the verdict without a policy as well.

### 2.1 Optional profile: post-quantum signatures

`pq-signatures.md` specifies an optional extension: a post-quantum signature
carried in a receipt's `extensions` object, next to the Ed25519 signature. A
runtime does not have to implement it to be conformant, and criteria (1)–(3)
above are unchanged by it. `vectors/arp/0.1/` contains no vector of the profile,
so the default conformance run, its vector count and the `suite_digest` a badge
pins are the same as without it.

The profile's vectors are in a separate directory,
`vectors/arp/0.1-pq-signatures/`, and each carries a marker:

```json
"profile": "pq-signatures"
```

A vector without a `profile` member belongs to plain `arp/0.1`.

The same receipt is judged differently by a verifier that implements the profile
and one that does not, so a profile vector states both verdicts:

| Member | Meaning |
|---|---|
| `expected_outcome` | The verdict of a verifier that does **not** implement the profile (equivalently, of the policy `classical`). Same values as in the plain corpus. |
| `expected_pq` | The verdict of a verifier that implements the profile and has a working ML-DSA implementation, in the vector's **base configuration** (below). An object with one entry per policy, `auto` and `pq-required`, each holding `outcome`, `pq_status` (`verified`, `failed` or `not-checked`), `pq_reason` and, where a key was used, `pq_key_source` (`resolver`, `pinned` or `inline`) (`pq-signatures.md` §5.4). `pq_status`, `pq_reason` and `pq_key_source` are omitted where the Ed25519 signature already fails. |
| `pq_trusted_keys` | Optional. `{ "<issuer_did>": { "<kid>": "<multibase public key>" } }`: the keys the verifier **trusts**, as its key resolver holds them, each **for the issuer it is listed under and for nobody else** (`pq-signatures.md` §5.1). |
| `pq_variants` | Optional. `{ "<name>": { … } }`: the same receipt judged by a verifier that is configured differently. Each variant states its whole configuration and its own `expected_pq` (below). |
| `pq_signing_input_sha256` | Optional. Hex SHA-256 of the ML-DSA signing input (`pq-signatures.md` §4), for implementations debugging canonicalization separately from ML-DSA. |
| `private_keys.pq_issuer` | The issuer's ML-DSA-65 seed (32 bytes, base64), so a verifier can rebuild or vary the vectors. |

`expected_pq` adds one outcome to those of the plain corpus: `pq_signature_fail`,
a rejection at the `pq_signature` stage, after the Ed25519 signature verified.

**Configurations.** What a verifier that implements the profile reports depends on
which ML-DSA keys it trusts (`pq-signatures.md` §5.1, §5.2, §6.3). A configuration
is made of three things, each absent unless stated:

| Member | The verifier is run with |
|---|---|
| `pq_trusted_keys` | a key resolver over exactly these keys. Asked `(issuer_did, alg, kid)`, it answers `None` for an issuer that is not listed; for a listed issuer it answers the key listed under `kid`, or, for a `kid` it does not list, that issuer's first listed key (so the entry fails with `kid-mismatch`). Without it: no resolver. |
| `pq_pinned_keys` | a binding store that holds exactly these pins, `{ "<issuer_did>": { "alg", "kid", "pub" } }`, before the receipt is verified. Without it: no binding store. |
| `pq_trust_inline_pub` | `true`: the opt-in that lets a key from the receipt's own `pub` satisfy `pq-required`. Without it: off. |

The **base configuration** of a vector is its top-level `pq_trusted_keys` if it has
that member, and nothing else: no binding store, and the receipt's own `pub` not
trusted. A vector that carries its key in `pub` and has no `pq_trusted_keys` is
therefore verified by a verifier with no key of its own. Under `pq-required` such a
verifier **MUST** reject it, with `pq_status` `not-checked`, `pq_reason`
`key-untrusted` and `pq_key_source` `inline`. Under `auto` it accepts, and reports
`pq_key_source` `inline`.

A **variant** restates the verdict for another configuration of the same receipt.
It holds a `description`, whichever of the three members above it sets, and an
`expected_pq` of the same shape as the top-level one. It does not inherit the base
configuration. The variants in the corpus are:

| Variant | Configuration | What it shows |
|---|---|---|
| `trusted-key` | resolver holds the issuer's key, for that issuer | the same receipt is accepted under `pq-required` with `pq_key_source` `resolver`; a wrong signature fails whatever the source of the key |
| `key-trusted-for-another-issuer` | resolver holds the very key that signed, registered for a different issuer only | no trusted key for this receipt: `pq-required` rejects; `auto` accepts on Ed25519 and reports `not-checked` (`key-untrusted`, or `key-unavailable` without `pub`), never `verified` |
| `issuer-registered-with-another-key` | resolver holds a key for the receipt's issuer, and the key that signed is registered for another issuer | one registered participant signing in another's name: `kid-mismatch` under both policies |
| `resolver-has-named-key` | resolver holds the key that `kid` names, while `pub` carries another | `key-conflict`: `pub` does not override the resolver |
| `pinned-key` | binding store has a pin for the receipt's `issuer_did` | the pinned key is a trusted key and a source of the key; a receipt from that issuer without a container is rejected under `auto` as well |
| `pinned-other-key` | binding store has a pin for the issuer, to a different key | `binding-mismatch` under both policies |
| `trust-inline-pub` | the opt-in is on | `pq-required` accepts, and the key is still reported as `inline` |

In every configuration the store is only read: a harness **MUST** find it holding
the same pins after a run as before.

Three rules follow:

1. **Every** `arp/0.1` verifier, whether or not it implements the profile,
   **MUST** reach `expected_outcome` on every profile vector. Most of these
   vectors are `verify_pass`: a hybrid receipt is a valid `arp/0.1` receipt, and
   a forgery that only a post-quantum check can detect is, to a verifier without
   that check, a valid receipt. This is what makes the extension backward
   compatible, and it is why these vectors cannot live in the plain corpus with a
   single expected outcome.
2. A verifier that **claims the profile** **MUST** also reach `expected_pq` for
   both policies on every profile vector, in the base configuration and in every
   variant, and **MUST** report `pq_status`, `pq_reason` and `pq_key_source` as
   given (no key source where none is given). A status of `not-checked` reported
   as `verified`, and a key source of `inline` reported as anything else, are
   conformance failures.
3. A verifier that claims the profile and cannot be given a key resolver, a
   binding store or the opt-in cannot run the variants that need them. It
   **MUST** say which it did not run; it **MUST NOT** count them as passed.

The conformance harness has no authority-chain stage (`spec.md` §4.5), so the grant
half of `pq-signatures.md` §5.5 is exercised only through the reference library's
own tests. The reversal half is exercised through the harness: the original of a
reversal is authenticated under the same policy, resolver and store as the reversal.

ML-DSA signing is randomized, so the receipts in these vectors are stored, not
regenerated: signing them again produces different, equally valid signatures.
`conformance/arp/_pq_vector_gen.py` therefore keeps the receipt of an existing
vector byte for byte and rewrites only what is stated about it; it re-signs only
when told to. `conformance/arp/test_arp_v01_pq.py` runs the profile vectors. Its
checks of rule 1 need no post-quantum code; its checks of rule 2 need the `pq`
extra.

A conformance badge (§3) attests the plain `arp/0.1` suite. It says nothing about
the profile.

## 3. The conformance badge

A conformant ARP runtime ships a **conformance badge** — the signed
`.sm/conformance.json` envelope specified by
[`sm-conformance`](https://github.com/Sharathvc23/sm-conformance) (see its
`SPEC.md`). The badge records the run of the ARP conformance suite: which
runtime, which protocol versions (including the ARP version), the
`suite_digest` over the vector corpus, and the pass/fail counts.

The badge path was `.nanda/conformance.json` before sm-conformance 0.6.0. The old
path is deprecated, and how a reader finds a badge is defined by sm-conformance
(`SPEC.md` §3.2): it looks for `.sm/conformance.json` first and then for the old
path. A runtime that ships the old file ships the new one next to it, with
identical bytes, as the deprecation policy in [`README.md`](README.md#renamed-wire-values-sm-arp-060)
says. The badge bytes are the same at either path.

- **Envelope, signing, canonical encoding, suite digest, verification
  algorithm, verifier exit codes** — all per `sm-conformance/SPEC.md`. This
  document adds nothing to them.
- **Badge vectors** (`valid-signed-badge`, `tampered-payload`, … the negative
  cases) are owned by `sm-conformance`, not ARP.
- **What a badge does and does not prove** is per `sm-conformance/SPEC.md` §3 and
  the trust ladder in §11 — summarized in §4 below for the ARP Mark.
- **Producing the badge** is a thin call into the primitive: `conformance.arp.badge`
  (install the `conformance` extra) pins the ARP vector corpus and signs the envelope
  via `sm-conformance`. ARP imports the primitive rather than re-implementing it —
  it is sm-conformance's first consumer in code, not only in prose.

## 4. The ARP Conformance Mark

A self-signed badge proves authorship and asserts a claim; it does **not**
establish that the run happened or that the counts are accurate (per
`sm-conformance/SPEC.md` §3). A system that admits, certifies, or registers an
ARP runtime under the **ARP Conformance Mark** **MUST** establish at least one
of the trust-ladder rungs defined in `sm-conformance/SPEC.md` §11 — independent
re-run, counter-signature, or attested CI.

Publishing an admission under the ARP Conformance Mark on the basis of a bare
self-signed badge is **prohibited**. A registry for the Mark is planned at
`labs.stellarminds.ai/conformance`; this draft does not establish an operating
registry.

## 5. References

- `spec.md` (this directory) — the ARP receipt the runtime emits.
- [`sm-conformance`](https://github.com/Sharathvc23/sm-conformance) — the badge
  envelope, signer, verifier, trust ladder, and badge vectors.
- `spec/0.2/did-key.md` — `did:key` derivation used by the badge's `signed_by`.
