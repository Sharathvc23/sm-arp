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
| `conformance.md` | ARP conformance criteria; points at [`sm-conformance`](https://github.com/Sharathvc23/sm-conformance) for the signed badge. |
| `dat-companion.md` | One-page sketch of the companion Delegated Authority Token spec referenced by ARP's `authority_chain`. **DRAFT, not normative.** |
| `governance.md` | Stewardship, change process, and the path to public publication. |
| `CHANGELOG.md` | Per-version history. |
| `../../schema/arp/0.1/` | JSON Schemas (Draft 2020-12) for the receipt envelope. |
| `../../vectors/arp/0.1/` | 29 language-agnostic golden receipt vectors. |
| `../../vectors/arp/0.1-pq-signatures/` | 10 vectors for the optional post-quantum signatures extension, kept apart from the corpus above. |
| `../../conformance/arp/` | Reference Python conformance harness that executes the vectors. |

## Status of v0.1

- **Spec:** Complete draft. Reviewable.
- **Schemas:** Complete draft.
- **Vectors:** 29 vectors covering core action categories, hash-chain semantics, `issued_at` freshness, the reversal issuer rule, negative cases, and edge cases.
- **Conformance harness:** `conformance/arp/test_arp_v01.py` — framework-agnostic; any runtime in any language passes the same vectors.
- **Post-quantum signatures:** optional extension, specified in `pq-signatures.md`, with its own schema (`schema/arp/0.1/pq-signatures.schema.json`), vectors and harness tests (`conformance/arp/test_arp_v01_pq.py`). It is not required for conformance.

This protocol is **published-spec-first** via [labs.stellarminds.ai/arp](https://labs.stellarminds.ai/arp), not submitted to an external standards body. The signed conformance badge is produced by [`sm-conformance`](https://github.com/Sharathvc23/sm-conformance); see `governance.md` for the path to publication.

## Renamed wire values (sm-arp 0.6.0)

The reputation profile (`sm_arp.vrp`) and the conformance badge path were given
neutral names. The ARP wire identifier `arp/0.1` and the receipt format are not
affected.

| Old name (deprecated alias) | New name | Where |
|---|---|---|
| `nanda-rep/0.1` | `sm-rep/0.1` | `scoring_method` of a Receipts Ledger and its facet |
| `nanda-rep/0.2` | `sm-rep/0.2` | `scoring_method` of a Receipts Ledger and its facet |
| `application/vnd.nanda.receipts-ledger+json` | `application/vnd.sm.receipts-ledger+json` | `ledger_media_type` of the facet |
| `.nanda/conformance.json` | `.sm/conformance.json` | the badge path (`conformance.md` §3) |

- **Writers** use the new names. `build_ledger` defaults to `sm-rep/0.1`, and
  `facet_from_ledger` writes the new media type.
- **Readers** accept both names and treat each old name exactly as its new name
  (`canonical_scoring_method`, `is_corroborated_method`, `is_ledger_media_type`). A
  value already in a ledger or a signed record is never rewritten, so data issued
  under an old name keeps verifying byte for byte.
- **Removal plan.** The old names are accepted at least until the next minor version
  after 0.6 (0.7.0) and may be removed after that.

## License

MIT — see [LICENSE](../../LICENSE).

---
