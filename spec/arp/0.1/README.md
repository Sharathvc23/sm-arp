# ARP — Agency Receipt Protocol, v0.1

**Status:** Working Draft, v0.1, May 2026.
**Authors:** [Stellarminds.ai](https://stellarminds.ai); intended for open standardization.

## What ARP is

ARP defines a **portable, cryptographically signed Receipt** that an AI agent emits when it takes an action on behalf of a human (or organisation). Every receipt is verifiable by anyone who has the issuer's public key, human-readable in one sentence, and links to a chain of evidence that can substantiate the action under audit or dispute.

The protocol is **runtime-agnostic**. An agent built on any model, framework, or custom stack can emit ARP receipts. The receipts are interpretable by any client — a portal, a regulator, an insurer, a downstream agent, the human's own diary application.

ARP sits above the tool-integration and agent-to-agent transport protocols. It does not replace either; it is the human-facing accountability layer those protocols deliberately do not address.

## Why ARP exists

When an agent acts on behalf of a human today, the human has no standardized, verifiable, human-readable record of what was done. Conversation transcripts are too low-level. Vendor receipts (a card charge, a ride, an online order) are scoped to one merchant and tell the human nothing about *why* the agent chose that action. There is no cryptographic link binding an action to the agent that took it or the human it represents, and no way for a third party to audit or dispute the action with evidence.

As agents move from chat-only assistants to systems that purchase, file, decide, transfer, and negotiate on behalf of humans, this gap becomes a public-safety, regulatory, and consumer-trust problem. ARP is the substrate that makes such delegation legible.

## What this directory contains

| Path | Purpose |
|---|---|
| `spec.md` | The full normative specification — RFC-style. **Source of truth.** |
| `pq-signatures.md` | Optional extension: a post-quantum (ML-DSA, FIPS 204) signature next to the Ed25519 one, carried in `extensions`. The wire version stays `arp/0.1`. |
| `cosign.md` | Optional companion: what a counterparty checks before it co-signs, the request and response two agents exchange for a co-signature, and the counterparty's own linked receipt. The wire version stays `arp/0.1`. |
| [`../0.2/spec.md`](../0.2/spec.md) | **`arp/0.2`**, a delta over `spec.md`: the same receipt, plus two rules. A grant or revocation is issued by its principal, and a purchase, payment or commitment carries a grant the verifier can check. `arp/0.1` receipts stay valid. |
| [`../0.2/policy.md`](../0.2/policy.md) | Informative: opt-in checks a relying party can add, and what they do not show. |
| `conformance.md` | ARP conformance criteria; points at [`sm-conformance`](https://github.com/Sharathvc23/sm-conformance) for the signed badge. |
| `dat-companion.md` | One-page sketch of the companion Delegated Authority Token spec referenced by ARP's `authority_chain`. **DRAFT, not normative.** |
| `governance.md` | Stewardship, change process, and the path to public publication. |
| `CHANGELOG.md` | Per-version history. |
| `../../schema/arp/0.1/` | JSON Schemas (Draft 2020-12) for the receipt envelope. |
| `../../vectors/arp/0.1/` | 50 language-agnostic golden receipt vectors. |
| `../../vectors/arp/0.1-pq-signatures/` | 10 vectors for the optional post-quantum signatures extension, kept apart from the corpus above. |
| `../../vectors/arp/0.1-cosign/` | 13 vectors for the optional co-signing companion, kept apart from the corpus above. |
| `../../vectors/arp/0.2/` | 36 vectors for `arp/0.2`, each with the grants and revocations its verifier holds. |
| `../../vectors/arp/0.2-cosign/` | 8 co-sign requests that carry grants (`../0.2/spec.md` §5). |
| `../../vectors/arp/0.2-policy/` | 22 vectors for the informative local policy (`../0.2/policy.md`). |
| `../../vectors/arp/0.1-json/` | 3 receipts as JSON text, for the parser rules of `spec.md` §6.1. |
| `../../conformance/arp/` | Reference Python conformance harness that executes the vectors. |

## Status of v0.1

- **Spec:** Complete draft. Reviewable.
- **Schemas:** Complete draft.
- **Vectors:** 50 vectors covering core action categories, hash-chain semantics, `issued_at` freshness, the reversal issuer rule, canonical signature encoding, keys nobody holds, identifiers that must match as a whole, members of the wrong shape, negative cases, and edge cases.
- **Conformance harness:** `conformance/arp/test_arp_v01.py` — framework-agnostic; any runtime in any language passes the same vectors.
- **Post-quantum signatures:** optional extension, specified in `pq-signatures.md`, with its own schema (`schema/arp/0.1/pq-signatures.schema.json`), vectors and harness tests (`conformance/arp/test_arp_v01_pq.py`). It is not required for conformance.

This repository is the canonical working draft; the public overview is at [agencyreceipts.ai](https://agencyreceipts.ai). No external standards-body submission has been made. The signed conformance badge is produced by [`sm-conformance`](https://github.com/Sharathvc23/sm-conformance); see `governance.md` for the planned conformance program.

## Renamed wire values (sm-arp 0.6.0)

The reputation profile (`sm_arp.vrp`) and the conformance badge path have new,
neutral names. The rename happens in two phases. The ARP wire identifier `arp/0.1`
and the receipt format are not affected.

| Old name (deprecated) | New name | Where |
|---|---|---|
| `nanda-rep/0.1` | `sm-rep/0.1` | `scoring_method` of a Receipts Ledger and its facet |
| `nanda-rep/0.2` | `sm-rep/0.2` | `scoring_method` of a Receipts Ledger and its facet |
| `application/vnd.nanda.receipts-ledger+json` | `application/vnd.sm.receipts-ledger+json` | `ledger_media_type` of the facet |
| `.nanda/conformance.json` | `.sm/conformance.json` | the badge path (`conformance.md` §3) |

`sm-rep/0.3` (sm-arp 0.6.1) was defined after the rename and has one name. It is opt-in.
It is the 0.2 method with two more rules: a receipt earns weight only in the ledger of its
own issuer or principal, and a receipt that carries the counterpart link earns none
([`cosign.md`](cosign.md) §5). The compatibility note below applies to it as to every
`sm-rep/*` name.

- **Phase 1 (0.6.x): old names written by default.** `SCORING_METHOD`,
  `SCORING_METHOD_V2` and `LEDGER_MEDIA_TYPE` keep their 0.5.2 values, so
  `build_ledger` and `facet_from_ledger` write what 0.5.2 wrote. The new names are
  opt-in: `build_ledger(..., method=NEUTRAL_SCORING_METHOD_V2)` (or
  `NEUTRAL_SCORING_METHOD`) and `facet_from_ledger(..., ledger_media_type=NEUTRAL_LEDGER_MEDIA_TYPE)`.
- **Phase 2 (0.7.0): new names written by default.** The three default constants
  take the new values.
- **Readers** accept both names and treat each old name exactly as its new name
  (`canonical_scoring_method`, `is_corroborated_method`, `is_known_scoring_method`,
  `is_ledger_media_type`). A value already in a ledger or a signed record is never
  rewritten, so stored data keeps verifying byte for byte.
- **Unknown methods are refused.** `verify_ledger` returns `unsupported_method` for a
  `scoring_method` that is not one of the four names above, and `build_ledger` raises
  `ValueError`. A ledger without `scoring_method` is the 0.1 method, as before.
- **A 0.1 ledger carries no `corroboration_rate`.** A ledger scored with the 0.1
  method (its `scoring_method` is a 0.1 name, or missing) that carries a
  `corroboration_rate` member MUST be rejected (`score_mismatch`): the 0.1 method never
  checks that field, so it would otherwise survive an accepted verdict unchecked.
- **A facet's method is its ledger's method.** The `scoring_method` of a facet (and of
  anything built on it, such as an attestation or a credential) MUST name the same
  method as the ledger it points to, the old and new names of a method counting as
  one. A verifier that relies on a facet MUST check this when it recomputes the
  ledger: `verify_ledger(ledger, ..., expected_method=facet["scoring_method"])` returns
  `method_mismatch` otherwise. Every result reports the method actually applied
  (`LedgerVerification.method`, by its new name). Without this check, a host could
  serve a ledger with its `scoring_method` removed for a facet that claims the 0.2
  method, and the ledger would recompute under the 0.1 method.

**Deprecation policy** (worded the same in sm-arp, sm-parc, sm-conformance and
sm-dissociation-receipt):

- **Verifying.** The old names are always accepted when verifying signed or stored
  data. Signed ledgers, credentials and badges live a long time, so verification of
  the old names is not removed.
- **Writing.** The old names stay the default for writing throughout the 0.6.x
  release line, and the new names are opt-in. The new names become the default in
  0.7.0.
- **Badge files.** This package ships no badge file. For a runtime that does, the
  sm-conformance rule applies: a runtime that ships `.nanda/conformance.json` keeps shipping it next to
  `.sm/conformance.json`, with identical bytes, through sm-conformance 0.6.x. From
  sm-conformance 0.7.0, shipping only `.sm/conformance.json` is the default.

### Compatibility with older verifiers

sm-arp 0.5.2 and earlier know only `nanda-rep/0.2` as the corroborated method. They
score every other name, `sm-rep/0.2` included, with the 0.1 formula and never check
`corroboration_rate`. A ledger labelled `sm-rep/0.2` can therefore pass an old
verifier without the corroboration gate, including a forged one that publishes an
inflated 0.1 score and a false `corroboration_rate`. sm-arp 0.6.0 refuses it.

Safe order:

1. Upgrade every party that verifies ledgers (anything that calls `verify_ledger`, and
   every sm-parc gate) to sm-arp 0.6.x and sm-parc 0.5.x.
2. Only then let issuers opt in to the new names, or move to 0.7.0, where they are
   the default.
3. Never use sm-arp 0.5.2 or earlier to verify a ledger that carries `sm-rep/*`.

## License

MIT — see [LICENSE](../../../LICENSE).

---
