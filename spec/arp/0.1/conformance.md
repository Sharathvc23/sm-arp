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
checks a runtime against (1)–(3). It is framework-agnostic: no NANDA-specific
code paths are exercised.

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
| `expected_pq` | The verdict of a verifier that implements the profile and has a working ML-DSA implementation. An object with one entry per policy, `auto` and `pq-required`, each holding `outcome`, `pq_status` (`verified`, `failed` or `not-checked`) and `pq_reason` (`pq-signatures.md` §5.4). `pq_status` and `pq_reason` are omitted where the Ed25519 signature already fails. |
| `pq_public_keys` | Optional. `{ "<kid>": "<multibase public key>" }`: the keys the verifier is given out of band. A vector that carries it is verified with a key resolver over exactly these keys; a vector without it is verified with no resolver. |
| `pq_signing_input_sha256` | Optional. Hex SHA-256 of the ML-DSA signing input (`pq-signatures.md` §4), for implementations debugging canonicalization separately from ML-DSA. |
| `private_keys.pq_issuer` | The issuer's ML-DSA-65 seed (32 bytes, base64), so a verifier can rebuild or vary the vectors. |

`expected_pq` adds one outcome to those of the plain corpus: `pq_signature_fail`,
a rejection at the `pq_signature` stage, after the Ed25519 signature verified.

Two rules follow:

1. **Every** `arp/0.1` verifier, whether or not it implements the profile,
   **MUST** reach `expected_outcome` on every profile vector. Most of these
   vectors are `verify_pass`: a hybrid receipt is a valid `arp/0.1` receipt, and
   a forgery that only a post-quantum check can detect is, to a verifier without
   that check, a valid receipt. This is what makes the extension backward
   compatible, and it is why these vectors cannot live in the plain corpus with a
   single expected outcome.
2. A verifier that **claims the profile** **MUST** also reach `expected_pq` for
   both policies on every profile vector, and **MUST** report `pq_status` and
   `pq_reason` as given. A status of `not-checked` reported as `verified` is a
   conformance failure.

ML-DSA signing is randomized, so these vectors are stored, not regenerated:
re-running `conformance/arp/_pq_vector_gen.py` produces different, equally valid
signatures. `conformance/arp/test_arp_v01_pq.py` runs the profile vectors. Its
checks of rule 1 need no post-quantum code; its checks of rule 2 need the `pq`
extra.

A conformance badge (§3) attests the plain `arp/0.1` suite. It says nothing about
the profile.

## 3. The conformance badge

A conformant ARP runtime ships a **conformance badge** — the signed
`.nanda/conformance.json` envelope specified by
[`sm-conformance`](https://github.com/Sharathvc23/sm-conformance) (see its
`SPEC.md`). The badge records the run of the ARP conformance suite: which
runtime, which protocol versions (including the ARP version), the
`suite_digest` over the vector corpus, and the pass/fail counts.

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
self-signed badge is **prohibited**. The Mark is operated at
`labs.stellarminds.ai/conformance`.

## 5. References

- `spec.md` (this directory) — the ARP receipt the runtime emits.
- [`sm-conformance`](https://github.com/Sharathvc23/sm-conformance) — the badge
  envelope, signer, verifier, trust ladder, and badge vectors.
- `spec/0.2/did-key.md` — `did:key` derivation used by the badge's `signed_by`.
