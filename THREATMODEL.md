# Threat Model — sm-arp (Agency Receipt Protocol)

This document states what an ARP **receipt** does and does not prove, the adversaries it
defends against, and the residual risks a verifier / relying party (RP) must handle
itself. It complements `spec/arp/0.1/spec.md` (normative) and shares its cryptographic
substrate with [`sm-conformance`](https://github.com/Sharathvc23/sm-conformance) — see
that repo's `THREATMODEL.md` for the substrate-level threats (canonicalization, key
custody) that apply here too.

## Candidate task-profile boundary

This document's historical v0.1 discussion below does not describe every newer
API. Base ARP 0.2 requires principal-issued authority and held grants for four
categories. The `0.9.0` candidates additionally implement the
[task profile](spec/task-acceptance/0.1/spec.md); the base wire contracts are unchanged.

| Threat | Task-profile check | Remaining responsibility |
|---|---|---|
| Delivery/decision substitution | Signed agreement, criteria and delivery hashes; exact roles and principals | Obtain trusted pins outside the incoming bundle |
| Replay of an older accepted delivery | Caller-selected delivery hash; revision-chain consistency | Retain the latest intended revision; a valid old pin remains a valid historical audit |
| Backdated acceptance or future grant | Grant/action, agreement/delivery and delivery/decision time ordering | Timestamps remain issuer assertions; use independent time evidence when required |
| Misreported completion | Recipient/assessor decision and matching artifact bytes | Criteria are attested, not executed; independently assess correctness and safety |
| Hidden dispute/revocation | Supplied disputes block acceptance; held principal-signed revocations withdraw authority | Supply known evidence; no discovery or completeness guarantee |
| Retry changes a recorded decision | Atomic Python task-claim keys and `TaskLog.decide` | Retain full bundles and artifacts separately; logs do not automatically merge evidence into new checks |
| Foreign proof substitution | Reference includes the complete foreign receipt and proof metadata | Authenticate issuer/method key bindings and resolver data |
| Parser/verifier disagreement | Bounded JSON, fixed schemas, shared vectors and signed-body mutations | No claim that a finite corpus proves complete equivalence |

`ok=true` is insufficient for acceptance. `state=accepted` is also insufficient
when artifacts are missing: inspect `accepted` and the individual checks.
A supplied dispute remains evidence; this profile defines no resolution event.
Foreign grant checks evaluate the receipt's claimed scopes, not inferred action
semantics. Python's optional PQ checks require issuer-bound trusted keys; Node
rejects hybrid receipts and PQ requirements. Neither SDK establishes legal
identity, complete history, independent time or global nonrevocation.

## 1. The organizing idea

A receipt binds an **action-claim to the issuing agent's key** — not to the principal's
consent and not to reality. A valid signature proves only:

> "the agent holding key `issuer_did` asserts that, at `issued_at`, it took `action` on
> behalf of `principal_did`, under the authority in `authority_chain`."

It is the **agent's** signed statement about its own behaviour. In v0.1 it proves the
agent *said so*; it does **not** prove the principal authorized it, that the authority
covered this action, or that the action actually happened at the counterparty. **Every
threat below is the gap between "agent `A` signed 'I acted for `P` under authority `X`'"
and "`P` actually authorized `A` to do `X`."**

## 2. Assets, trusted base, trust boundaries

**Assets**
- Integrity of the action-claim (who did what, for whom, when, under what authority).
- The **agent ↔ principal delegation binding** (the accountability link).
- Tamper-evidence and ordering of an issuer's history (the hash chain / Agency Log).
- The relying party's decision to *act on*, *audit*, or *dispute* a receipt.

**Trusted computing base (TCB)** — security reduces to:
- Ed25519, **JCS canonicalization** (RFC 8785), the JSON Schema validators, and `did:key`
  resolution — *identical substrate to `sm-conformance`* ("byte-for-byte equal to the
  conformance harness's verdict"). Its substrate threats apply unchanged.
- The integrity and completeness of the **issuer log** that the hash chain is checked
  against, and of the verifier's **replay seen-set**.
- Only when the optional post-quantum signatures extension is used
  (`spec/arp/0.1/pq-signatures.md`): **ML-DSA** (FIPS 204), the hybrid-profile
  implementation installed by the `pq` extra, and the verifier's own record of which
  ML-DSA key belongs to which issuer: the keys behind its **key resolver** and the pins
  in its **binding store**. The resolver is asked `(issuer_did, alg, kid)` and must
  answer only with a key it holds **for that issuer**; a resolver that returns any key
  it knows, whoever it belongs to, lets every party whose key it holds sign as every
  other. Under `pq-required` that record is the whole basis for accepting a receipt,
  so whoever can write to it can make a forged receipt verify. A
  verifier that does not use the extension adds nothing to its TCB.

**Trust boundary:** the signature covers the canonical receipt minus `signature` and minus
the detached `evidence.witness_signatures` (spec §5.1 — witnesses are third-party evidence
appended after issuance; each is verified under its *own* key, never under the issuer's). Fields
the verifier reads but does **not** cryptographically tie to a third party — notably
`principal_did`, `authority_chain` (descriptive in v0.1), and `jurisdiction`
(self-asserted, never validated) — are only as trustworthy as the issuing agent. The
agent is *inside* the trust boundary for everything it asserts about *others*.

## 3. Adversaries

- **Dishonest / compromised issuing agent** — the primary adversary: it holds the signing
  key and authors the receipt, so it can assert anything about the principal, authority,
  and jurisdiction. Most threats below are this actor.
- **Replayer / relay** — re-presents a valid receipt to trigger or claim an action twice.
- **Repudiating principal** — later denies having authorized an action.
- **Under-checking consumer** — an RP that verifies the signature and stops there.
- **Ed25519 forger** — a future adversary able to forge Ed25519 signatures, for example
  with a cryptographically relevant quantum computer. It can produce receipts, grants
  and reversals under *any* `did:key`, with any `issued_at`. No such adversary is known
  today; receipts are meant to be checked for years, which is why it is listed (A11).

## 4. Threats

| # | Attack | Defended by | Residual risk |
|---|---|---|---|
| **A1** | **Unverified delegation / principal impersonation.** The agent signs; `principal_did` is just a string it asserts. In v0.1 `authority_chain` is **descriptive only** and principal-binding is `SHOULD` (§6.3.8–9, §7). | `SHOULD` resolve principal↔issuer binding via a DAT grant or platform ledger; `consent_evidence_hash` | **the v0.1 headline gap:** a base verifier accepts a receipt naming *any* principal. Authority is *noted, not evaluated*. Closed at **rung-2 / v0.2** (DAT). |
| **A2** | **Scope escalation.** Authority exists but doesn't cover *this* action category/amount (a "read calendar" grant used to "send email"). | §6.3.9 "covers the action category" — but only "when the DAT spec is in scope" (v0.2) | v0.1 cannot enforce scope; until DAT, scope is unchecked |
| **A3** | **Replay / double-execution.** A valid receipt re-presented to make an action (esp. `payment_*`) count twice. | the spec **mandates** a stateful guard — a bounded `(issuer_did, receipt_id)` seen-set with **TTL ≥ 600 s** (§ "Replay") — plus the ±300 s `issued_at` window at live acceptance (§3.3) and the per-issuer hash chain | the seen-set is **TTL-bounded**: a receipt replayed *after* the TTL expires escapes it. Durable single-use for high-value actions needs a **persistent** ledger, not just the in-memory TTL set. |
| **A4** | **Stale / forward-dated receipt.** Present an old (or future-stamped) receipt as current. | a verifier accepting a receipt as a live event **MUST** require `issued_at` within ±300 s of its current time (rejects stale *and* future; clock skew built in, §3.3); the reference implementation applies it via `verify_receipt(r, now=...)` | the window applies only at live acceptance: **archival** verification has no current-time window (§3.3), so long-term trust rests on the hash chain + log (or an independently evidenced ingest time), not the timestamp. A verifier that never passes a reference instant gets no freshness check at all |
| **A5** | **Issuer-log fork / equivocation / omission.** The issuer controls its own log: maintain divergent chains for different audiences, drop an inconvenient receipt, or rewrite history. | per-issuer SHA-256 hash chain over JCS bytes **incl. signature** (§6.4); "presence-without-validity is a stronger failure than absence" | the chain is tamper-**evident**, not tamper-**proof**. The reference `IssuerLog` refuses to append a rewrite, a fork or a gap, so a single log stays linear, but the issuer controls its log and can keep divergent copies: fork/gap detection across copies needs an external monitor; **no cross-issuer ordering**. Closed at **rung-3** (witnessed log). |
| **A6** | **Principal repudiation.** Principal claims "I never authorized this." | `consent_evidence_hash`; principal-signed DAT grants (v0.2) | v0.1 accountability is **one-sided** (agent-attested) — the principal never signs, so neither side is provable |
| **A7** | **Jurisdiction misstatement.** Issuer understates to dodge a regime (or overstates). | spec's conservative-omit posture (§8.3); `consent_evidence_hash` | "Verifiers do **not** validate" `jurisdiction`/`applicable_regimes` (§8.1) — it is issuer-asserted **evidence**, not a verified fact |
| **A8** | **Principal privacy / linkability.** A stable `did:key` principal + portable receipts + per-issuer chains let a third party correlate and deanonymize a *human's* behaviour; receipts also carry residence + action summaries (PII). | data minimization; pseudonymous identity-of-record; selective disclosure | inherent to a portable signed record *about a human*. Consider rotating principal identifiers and redaction on presentation. A redacted excerpt no longer verifies, because the signature covers the whole receipt (§10.3) |
| **A9** | **Key compromise / rotation of the issuing agent.** Leaked issuer seed → forge receipts as `A`; post-rotation, old-key receipts stay valid in their window. | custody discipline; rotate; RP tracks issuer **key history** | **no in-protocol revocation** — RPs must choose a grandfathering policy; revocation lives at the platform / DAT layer (cf. `sm-conformance` T6) |
| **A10** | **Canonicalization / substrate divergence.** Two implementations canonicalize differently → a receipt (and its chain hash) verifies-and-means differently. | shared cross-language JCS vectors; strict schema; chain hash over JCS bytes incl. signature | every new language port is new TCB surface (cf. `sm-conformance` T8) |
| **A11** | **Forged Ed25519 signature.** An adversary that can break Ed25519 signs a receipt as any issuer, including a back-dated one, and can forge the grant or the original another receipt depends on. It can also attach a post-quantum signature made with an ML-DSA key **of its own** and carry that key in the receipt. | the optional **post-quantum signature** (ML-DSA, FIPS 204) carried next to the Ed25519 one (`pq-signatures.md`), checked under the verifier's policy; `pq-required`, which counts only an ML-DSA key the verifier **already trusts** (from its key resolver, or pinned for the issuer) and never the key a receipt brings with it; a **pin**, which makes a signature from the pinned key mandatory for that issuer under `auto` as well; the same policy applied to grants and originals; logs and chain checkpoints recorded before the break | optional, so **receipts without it are not protected**: their long-term integrity rests on logs and checkpoints recorded while Ed25519 held. The default policy `auto` is a migration policy and does **not** stop this adversary for an issuer without a pin: it can strip the container, or replace it with one under its own key (reported as key source `inline`), and re-sign. `pq-required` protects only as far as the verifier's keys and pins are older than the forgery: a binding of an ML-DSA key to an identity is only as good as the record of it made **before** Ed25519 broke, and pinning on first use after that point pins whatever the adversary shows first. Turning on `pq_trust_inline_pub` gives this protection up. SHA-256 (chain links, `kid`) is outside the extension |

## 5. Explicit non-goals (v0.1)

- **Evaluating the authority grant** — `authority_chain` is descriptive until the DAT spec
  lands (v0.2). Stated, not hidden.
- **Proving the action occurred** at the counterparty — a receipt is the *agent's* claim;
  pair it with `evidence` (§5) and out-of-band vendor receipts for ground truth.
- **Mandating which actions must be recorded** — that is runtime/regulatory policy, not ARP.
- **Confidentiality** — receipts are portable, presentable, and not encrypted by the format.
- **Cross-issuer global ordering / non-equivocation** — absent an external witnessed log.

## 6. Trust rungs (and the roadmap)

ARP is an explicit ladder; naming the rungs makes A1/A5 deliberate roadmap items rather
than open holes:

- **Rung 1 — agent self-attestation (v0.1 base).** The agent signs its own receipt. Proves
  the agent's statement; principal consent and authority are *asserted, not verified*.
- **Rung 2 — verified delegation (DAT, v0.2).** Principal-signed **Delegated Authority
  Tokens** (see `spec/arp/0.1/dat-companion.md`) that verifiers evaluate for validity,
  non-revocation, and **scope coverage** — binding principal consent and closing
  A1/A2/A6.
- **Rung 3 — witnessed Agency Log.** An external append-only / transparency witness over
  issuer chains detects forks, gaps, and equivocation — closing A5. (Same shape as
  `sm-conformance`'s rung-3 transparency log.)

## 7. Relying-party / verifier checklist

Steps 1–4 are the normative `MUST` of §6.3; 5–10 are where most RPs under-reach.

1. **Schema** (strict; reject unknown top-level members) and `version == "arp/0.1"`.
2. **Verify signature:** resolve `issuer_did` → public key, recompute JCS canonical `C`,
   verify Ed25519. Reject on failure. If the receipt carries post-quantum signatures
   (`pq-signatures.md`), decide your **policy** deliberately: `auto` checks them when it
   can and tells you when it could not; `pq-required` rejects anything without a
   post-quantum signature verified under a key **you** supplied (a key resolver or a
   pin), not the key the receipt carries. Read `pq_status` and `pq_key_source` — an
   accepted receipt that is `not-checked`, or `verified` with key source `inline`,
   rests on Ed25519 alone. If you need protection against a forged Ed25519 signature
   (A11), use `pq-required` **and** record each issuer's ML-DSA key now, while Ed25519
   holds. Verification never pins a key by itself: enrol keys deliberately (an entry in
   your store, or `pq_pin_new=True` with a resolver that already holds the issuer's
   key). `pq_pin_new` pins a key that only the receipt vouches for only together with
   `pq_trust_inline_pub=True`, and writes nothing for a receipt that any stage
   rejects. Once an issuer is pinned, a receipt from it without the pinned key's
   signature is rejected under `auto` too. Keep `pq_trust_inline_pub` off; if you turn
   it on, it still never replaces the key of a pinned issuer or of one your resolver
   holds keys for (have the resolver raise `PQKeyNotEnrolledError`). Under
   `auto` the verdict on a receipt with a wrong post-quantum signature depends on
   whether the `pq` extra is installed: where two parties must agree on a verdict, fix
   the policy. `pq-required` covers the receipt, its grant and the original it
   reverses; it does not cover witness co-signatures, VRP attestations, or the
   predecessor in a hash chain, which the chain check does not authenticate at all.
3. **Freshness window:** when accepting a receipt as a live event, require `issued_at`
   within the accept window (default ±300 s) of your current time. This rejects stale
   *and* forward-dated receipts (A4). Tune per deployment. Do not apply it when
   re-verifying archived receipts (§3.3); check against an evidenced ingest time
   instead if you have one.
4. **Hash chain:** if `previous_receipt_hash` is present, fetch the prior receipt by
   `receipt_id` from the issuer log and verify the SHA-256 over its canonical bytes
   *including its signature*; treat presence-without-validity as a hard fail (A5).
5. **Replay guard (normative):** maintain the spec-mandated bounded `(issuer_did,
   receipt_id)` seen-set (TTL ≥ 600 s) and reject duplicates; for high-value actions
   (`payment_*`), back it with a **persistent** ledger so single-use survives beyond the
   TTL (A3).
6. **Resolve the principal binding out of band** (DAT grant / platform ledger) — do **not**
   trust `principal_did` on the agent's word alone (A1).
7. **Evaluate `authority_chain`:** unrevoked, and **covers the action category and scope**.
   Mandatory once DAT/v0.2 is in scope; until then, treat authority as *unproven*, not
   *granted* (A2/A6).
8. **Track issuer key history** and choose a grandfathering policy across rotation (A9).
9. Treat `jurisdiction` / `applicable_regimes` as issuer-asserted **evidence** — cross-check
   downstream; never rely on it as validated (A7).
10. **Minimize principal PII** when archiving or presenting receipts (A8).
