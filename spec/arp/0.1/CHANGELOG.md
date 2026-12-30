# ARP Changelog

The wire identifier is `arp/0.1` and, per `governance.md` §1 ("Versioning"), remains a
fluid working draft until v0.1 RC: changes accumulate here against the latest `main`.

## Unreleased — key rule for verifiers; neutral badge path

- §4.1 points to an informative page on what the values of `action.outcome` say. The
  enumeration and every rule are unchanged.
- **§6.4: one spelling of a receipt hash** (issue #60). The chain-link digest is the
  receipt hash, and every record cites a receipt as `sha256:<64 lowercase hex>`. The two
  co-signing members defined with the digits alone (`cosign.md` §3.4) are read in both
  spellings in `arp/0.1` and `arp/0.2`; writers keep the digits until their peers read
  both. Vectors `cs-12` and `cs-13`.
- **§6.3: one Ed25519 rule** (issue #58). Step 2 now also refuses a `did:key` that
  does not decode to a point of the curve. Step 5 states the check exactly: `R` decodes
  to a point that is not of small order, `S` is below L, and the equation is the
  cofactorless one of RFC 8032 §5.1.7. Before, a signature written with a zero nonce
  (`R` the identity point) verified in the Python library, which delegates to OpenSSL,
  and is refused by libsodium. Vectors `47-signature-r-is-identity`,
  `48-signature-r-of-order-8`, `49-signature-s-not-reduced` and
  `50-issuer-key-not-on-curve`; the corpus is 50 vectors.
- **§4.2: an amount is money in an ISO 4217 currency** (issue #57). `amount.currency`
  was any three capital letters, so `BTC` passed. It is now a code from
  [`iso4217.json`](iso4217.json), the currencies of ISO 4217 List One (published
  2026-09-17), without funds codes, metals, `XDR`, `XTS` and `XXX`; the schema's
  `iso4217Currency` is an `enum` generated from it. `cents` is defined as the
  currency's ISO 4217 minor unit (0 for JPY, 3 for KWD), which is what it always
  meant; a finer price belongs in `machine_payload`. No `arp/0.3`, no new amount
  shape. Vectors `44-currency-not-iso-4217`, `45-currency-is-a-metal` and
  `46-amount-in-yen`.
- **§6.1, §6.3: a signature commits to every number, and to one reading of the text**
  (issues #56, #59). JCS writes numbers as doubles, so an `amount.cents` beyond
  ±(2^53 − 1) shared its canonical bytes, and its signature, with a neighbouring
  amount. Every whole number in a receipt now lies within that range, and a verifier
  rejects one that does not, before the signature. A verifier also rejects JSON text
  with two members of the same name, and an issuer keeps to stated size limits
  (1 MiB, depth 24, 20,000 values), which a verifier may enforce. `amount.cents` in
  `common.schema.json` carries the range. Vectors `42-amount-cents-beyond-safe-integer`
  and `43-amount-cents-at-safe-integer-limit`, and the
  JSON-text vectors in `vectors/arp/0.1-json/`.
- **§3: a verifier MUST reject a receipt the schemas reject.** The schemas were stated
  as a requirement on emitters (§2), and the reference library checked the required
  members and the identifiers only. A validly signed receipt with a fractional
  `amount.cents`, an unknown member inside `action` or a malformed `jurisdiction` was
  accepted by the library and rejected by the conformance harness. The rule is now
  stated for verifiers, in strict and tolerant mode: tolerance covers an unknown
  top-level member and an unknown category, nothing inside a known object. Vectors
  `36-unknown-action-member`, `37-amount-cents-not-a-whole-number`,
  `38-other-without-action-type-label`, `39-region-code-in-lower-case`,
  `40-extension-key-without-namespace` and `41-evidence-hash-not-a-sha256`.
- **`evidence.schema.json` accepts a co-signature under `signer_did`.** §5.1 has said
  since the detached-witness change that readers **MUST** accept `signer_did` as an
  alias for `witness_did`. The schema required `witness_did` and refused any other
  member, so a harness that validated against it rejected a receipt the text told it to
  accept. An entry now needs `signature` and at least one of the two names. Writers
  still emit `witness_did`. Vector `35-witness-under-signer-did`. The corpus is 41
  vectors.
- **`arp/0.2` is specified in [`../0.2/spec.md`](../0.2/spec.md).** It keeps this
  envelope and adds two authority rules for receipts of that version, which do not apply
  to an `arp/0.1` receipt. §12.3 now says what coexisting with another version means:
  a receipt of a version the verifier does not implement is rejected, never verified
  by the `arp/0.1` rules. §7 and §18 no longer say what v0.2 "will" do.
- §4.5 step 2: the grant **MUST** itself be a valid receipt of a version the verifier
  implements. Before, only its signature and the members the later steps read were
  checked, so a principal-signed object with an unknown `version` or a missing
  `issued_at` could authorize an action.
- `cosign.md` §3.1, §3.2: the request and the response may carry an optional `grants`
  member, the grants a receipt relies on (`../0.2/spec.md` §5). The `type` values are
  unchanged and an implementation that does not know the member ignores it. Schema:
  `carriedGrants` in `schema/arp/0.1/cosign.schema.json`.
- **New optional companion, `cosign.md`: co-signing between two agents.** `spec.md` §5.1
  defines a counterparty's co-signature and nothing around it. The companion adds, for
  implementations that choose it: what a counterparty **MUST** check before co-signing
  (the receipt verifies, it is the named counterparty, it confirms the interaction from
  its own knowledge, it records what it co-signs, it refuses a second version); a
  request and a response for asking another agent for a co-signature, with `pending`
  for a counterparty that answers later; and a counterparty's own receipt for the same
  interaction, linked to the issuer's by receipt hash in
  `extensions["stellarminds.ai.counterpart"]` (listed in §12.4). The wire version stays
  `arp/0.1`, and every receipt involved is a valid `arp/0.1` receipt for a verifier
  that does not implement the companion. Schema: `schema/arp/0.1/cosign.schema.json`.
  Vectors: `vectors/arp/0.1-cosign/` (11), marked `"profile": "cosign"`, run by
  `conformance/arp/test_arp_v01_cosign.py`.
- **§4.5 step 3a (new): who may grant.** A grant's `issuer_did` **MUST** equal its
  `principal_did`, unless the verifier has itself established that the issuer may grant
  for that principal. Before this step the chain check authenticated the grant's
  signature and compared the two `principal_did` values, and nothing tied the grant's
  signer to the principal it named: an agent could sign a grant to itself in anyone's
  name. A verifier that accepts grants issued by delegates now has to say which.
- `cosign.md` §2, §3.3: a receipt whose `evidence` is an empty object (or not an
  object, or has a `witness_signatures` that is not an array) **MUST NOT** be co-signed
  and takes no co-signature; an issuer with no evidence omits the member. New vector
  `cs-11-empty-evidence-object`; the companion corpus is 11 vectors.
- `cosign.md` §2: an answer from the counterparty's record applies no freshness window
  and issues nothing new (no second counterpart receipt on a replayed request);
  `conflict` is reported only for a receipt that verified and names the counterparty.
- `cosign.md` §3.3: an unregistered `reason` is an unspecified refusal.
- `cosign.md` §4.2: item 1 is the signature check (a chained receipt can be half of a
  pair); item 7 states what an integer `cents` is.
- `cosign.md` §5: the scoring method `sm-rep/0.3` applies the pair rule. A receipt that
  carries the counterpart key earns no weight and adds no edge to the collusion graph.
- §4.5: a **revocation rule** states which `authority_revoked` receipts satisfy step 8.
- §3.3 (three new rules). A `did:key` has **one spelling**, the one that encoding its
  bytes produces. A value constrained by a pattern **MUST** match it **as a whole**: a
  verifier built on an engine where `$` matches before a final line feed uses the
  end-of-input anchor. A receipt's **identifiers** (`receipt_id`, the DIDs,
  `issued_at`, the chain link and the two receipt references) **MUST** be checked
  against their formats on every verification, and `issued_at` **MUST** name a real
  instant. New vectors `31-small-order-issuer-key`, `32-issuer-did-trailing-newline`,
  `33-receipt-id-trailing-newline` and `34-issued-at-names-no-instant`; the corpus is
  34 vectors.
- §6.3 step 4: a `signature` **MUST** be the canonical base64 encoding of its bytes.
  New vector `30-noncanonical-signature-encoding`; the corpus is 30 vectors.
- §6.3 step 2: a verifier **MUST** reject an Ed25519 key that is a small-order point or
  not canonically encoded (y >= p). Before this rule a receipt whose `issuer_did` was the
  neutral-point key verified with one constant signature over any content.
- `conformance.md` §3: the badge path is `.sm/conformance.json`; the earlier
  `.nanda/conformance.json` is deprecated, and a runtime ships both files during the
  deprecation period (see the deprecation policy in `README.md`). The receipt wire
  format and `arp/0.1` are unchanged.

## v0.1.2 — optional post-quantum signatures extension; verifier MUSTs that can be checked; claims corrected

- **New document `pq-signatures.md`: an optional extension for post-quantum
  signatures.** A receipt may carry ML-DSA (FIPS 204) signatures in
  `extensions["stellarminds.ai.hybrid_signatures"]`, next to its Ed25519 signature.
  The document specifies the container, the nested signing order, the verifier
  policies (`classical`, `auto`, `pq-required`), where a verifier's ML-DSA key may
  come from, key binding and its limitation, input limits, and size guidance.
  `pq-required` counts only a key the verifier trusts (from its key resolver, or
  pinned for the issuer); a key that only the receipt's own `pub` vouches for does
  not satisfy it. Verification never pins a key unless asked to, and a pin makes
  `auto` as strict as `pq-required` for that issuer. It adds requirements only for implementations that support the
  extension. The wire version stays `arp/0.1`; no requirement of `spec.md` changes,
  and a receipt with the extension stays valid for every `arp/0.1` verifier.
  `spec.md` gains pointers only: a non-normative note in §11.8, the new §12.4
  ("Published extensions"), a line in §14 and a reference.
- **Schema:** new `schema/arp/0.1/pq-signatures.schema.json` for the extension value.
  It is not referenced from the receipt schema, which is unchanged.
- **Conformance (`conformance.md` §2.1):** the extension is an optional profile. Its ten
  vectors are in `vectors/arp/0.1-pq-signatures/`, marked `"profile": "pq-signatures"`,
  and state both the verdict of a verifier without the profile and of one with it.
  The second is stated per verifier configuration: with no key of its own, with a
  key resolver that holds the key, with a pin for the issuer, and with the opt-in
  to trust a receipt's own `pub`.
  The `arp/0.1` corpus is unchanged: 29 vectors, the same suite digest.

The remaining entries of this version:

No receipt bytes, signatures, canonicalization or chain links change, and no
existing vector changed. Verifier-side rules are made checkable, and two
descriptions are corrected to what holds.

- **§3.3, §6.3 step 6, §11.2: `issued_at` freshness has an explicit reference
  instant.** The old text required every verifier to reject a receipt more than
  ±300 s from *its current time*. That cannot hold for after-the-fact verification:
  every archived receipt, and every vector in this corpus, eventually falls outside
  that window. Now a verifier accepting a receipt as a live event MUST apply the
  window around its current time (default ±300 s, inclusive; stale and
  forward-dated). A verifier checking after the fact MUST NOT reject a receipt for
  being old, and MAY check against an independently evidenced instant. Vectors
  may carry `verifier_now`.
- **§4.2, §6.3: reversal issuer rule spelled out.** A verifier that holds the
  original MUST confirm its `receipt_id`, authenticate its signature, and require
  its `issuer_did` to equal the reversal's. It MUST also reject a self-reversal or a
  non-string reference. Without the original, the rule cannot be evaluated.
- **§10.3: redacted publish no longer claims a verifiable signature.** The signature
  covers the whole receipt (§6.1), so a redacted excerpt, or the counterparty
  tier's subset, does not verify. Publishing tools MUST NOT present one as
  verifiable. Selective disclosure is listed as open (§18).
- **§16: AAE described as sm-aae implements it.** AAE is an 8-member pre-action
  verdict (`agent_id`, `action{verb,resource,params}`, `policy_id`, `outcome`,
  `prev_hash`, `issued_at`, `sig`, `pubkey`). The previous text described envelope
  kinds (`action`/`decision`/`belief`/`checkpoint`), Merkle checkpoints and an
  ARP↔AAE seam. None of these exist. The section is now non-normative. Its
  former `MUST NOT` (that ARP not define its own checkpoint mechanism, relying on
  AAE's) is removed, because the mechanism it relied on does not exist. A binding
  is listed as future work.
- **§10.2:** notes the reference `IssuerLog` / `AgencyLog` append rules.
- **Vectors:** `26-stale-issued-at`, `27-forward-dated-issued-at` (freshness_fail),
  `28-fresh-at-window-edge` (verify_pass at exactly 300 s),
  `29-reversal-issuer-mismatch` (reversal_fail). 25 → 29 vectors; the suite digest
  changes accordingly.

## v0.1.1 — detached witness evidence (audit 2026-11)

Driven by the 2026-11 audit of the reference implementation and its consumers
(sm-oversight quorum, VRP corroboration). No existing vector's signature or chain link
changed: every receipt an issuer emits has no witnesses yet, and for those the new rule
is byte-for-byte the old one.

- **§5.1 (new), §6.1, §6.3, §6.4 — `evidence.witness_signatures` is detached evidence.**
  It is excluded from the canonical string the issuer signs, from the hash-chain link,
  and from the bytes a witness signs — one rule for all three. Previously §6.1 excluded
  only `signature`, so a witness co-signature appended after issuance (which is the
  only time one can be appended) invalidated the issuer's signature and moved the chain
  link; the VRP corroboration payload and sm-oversight's quorum bytes already used the
  detached rule, so three commitments over the "same" receipt disagreed.
- **§5.1 — `signer_did` is an accepted read alias for `witness_did`.** Writers emit
  `witness_did`; readers accept both, `witness_did` governing when both are present.
- **§4.5 — the authority chain authenticates the grant.** Verifiers MUST verify the
  grant receipt's own signature, require the resolved receipt's `receipt_id` to equal
  `granted_by_receipt_id`, require a present, non-empty `granted_to_did` equal to the
  action's `issuer_did`, require a present RFC 3339 `grant_expires_at` compared as an
  instant (not a string), and require `granted_scope` to be a non-empty array. Formerly
  the checks were relationship-only.
- **§3 — unknown top-level members.** Clarified that the known set is exactly §3.1 +
  §3.2, that the schema enforces it, and that the reference strict verifier does too.
- **Vectors:** `23-witnessed-receipt` (witnesses appended after issuance; issuer
  signature verifies; counterparty corroborates), `24-witness-tampered` (tampered
  co-signature: issuer signature still verifies, corroboration fails),
  `25-unknown-top-level-member` (strict verifiers reject). 22 → 25 vectors.

## v0.1.0 — Initial public release

First public release of the Agency Receipt Protocol.

- **Receipt envelope** — required and optional members, signed over RFC 8785 JCS
  with Ed25519; verifiable by anyone holding the issuer's `did:key`.
- **Action object** with normative categories plus `other`.
- **Evidence, jurisdiction, accessibility, authority chain** sub-objects.
- **Hash-chain semantics** for ordering and linking receipts.
- **22 language-agnostic receipt vectors** plus a framework-agnostic Python
  conformance harness (`conformance/arp/`).
- The signed conformance badge is produced by
  [`sm-conformance`](https://github.com/Sharathvc23/sm-conformance); ARP points
  at it rather than defining its own.
