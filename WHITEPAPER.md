# sm-arp: The Agency Receipt Protocol

*Personal research contribution by [Stellarminds.ai](https://stellarminds.ai).*

---

## Abstract

The Agency Receipt Protocol (ARP) is a per-action accountability primitive for autonomous AI agents acting on behalf of humans: a signed, human-readable record that an agent took a specific action, for a specific principal, under a specific authority, with a chain of evidence behind it. Each receipt is verifiable by anyone holding the issuing agent's public key, readable in a single sentence by the human it represents, and linkable to the grant of authority the action was taken under. ARP is runtime-agnostic — an agent built on any model, framework or custom stack emits the same receipt — and sits *above* the tool-integration and transport protocols as the human-facing layer those deliberately do not provide.

This whitepaper makes the case that the *receipt* — the portable, human-facing record of an agent's action — is a primitive in its own right, separable from the runtimes that produce it and from the substrate evidence that engines emit. A signed receipt records an issuer's claim about one action. The optional task acceptance profile (§7.1) binds a provider-confirmed agreement, delivery, artifact bytes and recipient decision into an offline-checkable exchange. The *aggregate* of an agent's receipts is the substrate for portable, counterparty-corroborated **reputation** (§8) — a standing any party recomputes and verifies offline. The base receipt envelope, signing, evidence model, and authority chain are documented in the [`arp/0.1` spec](spec/arp/0.1/spec.md); the task exchange has its own [working draft](spec/task-acceptance/0.1/spec.md). This document covers motivation, design choices, composition, task acceptance and the reputation profile built on the receipt.

---

## 1. Problem

Agents are moving from chat assistants to systems that *act*: they purchase services, file records, agree to terms, transfer funds, book appointments, and dispatch messages on a person's behalf. The human they represent is, increasingly, not in the loop for each action — and has no standardized, verifiable, human-readable record of what was done in their name.

The records that exist today fail the human on every axis:

- **Conversation logs are too low-level.** Thousands of tokens of model trace are not a record a person, a regulator, or an insurer can read or act on. They are not signed, and they do not say *which* of a person's agents took an action or *under what authority*.
- **Vendor receipts are merchant-scoped.** A payment processor's charge or a calendar invite confirms a transaction happened, but tells the principal nothing about which agent acted, why it chose that action, or what authority it held. They are scoped to one merchant, not to the human's whole agency surface.
- **There is no cryptographic binding** between an action, the agent that took it, and the human it represents. No portable artefact a third party — a regulator, an insurer, a downstream agent, or the human's own diary application — can independently verify or dispute with evidence.

As agents take more consequential actions under delegated authority, this gap becomes a public-safety, regulatory, and consumer-trust problem — and, under the EU AI Act and analogous regimes, a legal one. For delegation to be legible, the human needs a different artefact: a **per-action, cryptographically-signed, one-sentence-readable receipt, linked to the authority it was taken under**. That artefact is the Agency Receipt.

## 2. The Receipt Primitive

A receipt binds, in one signed object, the facts a human and a third party need to understand and dispute one agent action:

| Fact | Field(s) | Notes |
|---|---|---|
| **Who** acted, **for whom** | issuer `did:key`, principal | the agent and the human (or organisation) it represents |
| **What** was done, in one sentence | `human_summary` (+ `alt_summaries`) | readable without tooling, in the principal's preferred language |
| **The action**, structured | `action` (verb, category, parameters) | machine-readable description of the act |
| **The evidence** | `evidence` references | a chain that can substantiate the action under audit |
| **Under what authority** | `action.granted_by_receipt_id` / authority chain | links the action to a delegated-authority grant |
| **Bound and ordered** | Ed25519 `signature`, hash chain | signed over canonical JSON; chained to prior receipts |

The whole is signed with the issuing agent's Ed25519 key over a canonical encoding of the receipt. A receipt is therefore both immediately legible to a human and independently verifiable by a machine — neither property sacrificed for the other. The wire format is documented in [`SPEC.md`](spec/arp/0.1/spec.md) §3–§7.

**Post-quantum signatures (optional).** A receipt is a long-lived record: it may be checked years after it was signed, and an Ed25519 signature would not survive an adversary with a large quantum computer. A receipt can therefore carry a second signature, ML-DSA (FIPS 204), next to the Ed25519 one. It is stored in the receipt's `extensions` object, inside the signed body, so the wire version stays `arp/0.1` and a verifier that has never heard of it accepts the receipt exactly as before. The agent's identity stays its Ed25519 `did:key`. A verifier chooses a policy: ignore the second signature (`classical`), check it whenever it can and say when it could not (`auto`, the default), or require it under an ML-DSA key the verifier already trusts (`pq-required`). The key a receipt carries with it is not such a key: whoever could forge the Ed25519 signature could supply that too. The design choice is that migration must not break anything: nothing that verifies today stops verifying, and "not checked" is never reported as "verified". The limit is stated plainly in [`pq-signatures.md`](spec/arp/0.1/pq-signatures.md): once Ed25519 is breakable, the tie between an agent's Ed25519 identity and its ML-DSA key is only as good as the record of it made before that point, so verifiers that care should record keys early, and deliberately: checking a receipt never pins a key as a side effect.

ARP specifies the *shape* of a receipt when one is emitted. It does **not** specify *which* actions an agent must record — that is a runtime policy decision, and increasingly a regulatory one. ARP is domain-neutral: it applies to a refund-arbitration agent under SLA constraints, a procurement agent moving money, or a scheduling agent booking on a person's behalf, without forking.

## 3. Why a Receipt Is a Separate Primitive

The natural reaction to "agents act through tools and transports" is to assume those layers can also produce the human's record. The argument against that conflation:

- **Tool and transport protocols are plumbing, not accountability.** A tool-integration protocol connects tools; a transport protocol moves messages between agents. Neither produces a record the *represented human* can read, hold, and dispute. Folding the human-facing receipt into the tool or transport layer couples an accountability artefact to plumbing that has no reason to carry it.
- **The receipt outlives the action.** A tool call is ephemeral; the receipt is the durable record a regulator reads a year later or an insurer consults after a dispute. It must be portable across the runtime, the platform, and the transport — independent of all three.
- **One human, many agents and runtimes.** A person may be represented by agents on several stacks. A receipt format anchored to a single runtime cannot give that human one coherent, verifiable record of everything done in their name. The receipt is a primitive precisely because it is the common shape above heterogeneous runtimes.

So: the receipt is a primitive because it is human-facing, durable, and runtime-neutral — properties none of the layers beneath it provide.

## 4. Design Axioms

ARP is built on four axioms. They are not preferences; they are load-bearing for the receipt to compose with the rest of the portfolio.

### 4.1 Human-readable and machine-verifiable, at once

Every receipt resolves to one sentence a person can act on, and to bytes a verifier can check.

Consequence: the `human_summary` is a first-class, length-bounded field, not a derived afterthought — and the same object carries the structured `action`, evidence, and signature a machine needs. Neither audience is served by stripping the other.

### 4.2 Verifiable by anyone, offline

A receipt carries the issuer's `did:key`; verification needs only that and standard cryptography — no issuer service, no registry on the path.

Consequence: a regulator, insurer, or downstream agent that has never contacted the issuing runtime can confirm a receipt unforged. The optional post-quantum signature (§2) keeps this property: it is checked offline with the same canonical bytes, and its public key can travel in the receipt. A verifier that *requires* the post-quantum signature uses a key from its own record instead (a key it was given, or one it pinned earlier), which is local as well. The human's record does not depend on the continued cooperation of the party that produced it.

### 4.3 Runtime- and transport-agnostic

The receipt shape is independent of the model, the hosting platform, and the underlying tool and transport plumbing.

Consequence: an agent on any stack emits the same receipt, and a single client can interpret a person's receipts across all of them. The format is the layer *above* tools and transport, not bound to either.

### 4.4 Records the shape, not the policy

ARP fixes what a receipt looks like; what *must* be receipted is left to the runtime and its jurisdiction.

Consequence: ARP stays domain-neutral and avoids encoding any one regulatory regime. Policy — which actions to record, under which law — lives with the deployer, where the legal obligation actually sits.

## 5. The Authority Chain

The distinctive structure ARP adds beyond a signed log is the **authority chain**. A receipt does not merely record *what* an agent did; it links to the grant of authority the action was taken *under* — via `action.granted_by_receipt_id` and the companion Delegated Authority Token sketch (`dat-companion.md`).

This is what makes a chain of agent actions auditable as *delegated* rather than merely *sequential*. When a human grants an agent authority to act within bounds, and that agent sub-delegates to another, each action references the receipt that authorized it. An auditor can walk from any action back to the human grant at the root — answering not just "what did the agent do" but "was it allowed to, and by whom." The authority chain is the structure that turns a pile of signed receipts into a defensible account of delegated agency.

## 6. Where This Fits

ARP is the **human-facing accountability layer above the tool and transport protocols**. The tool protocol connects tools; the transport protocol moves messages; ARP records, for the human, the outcome an agent produced through them.

```
  +-----------------------------------------------------------+      +-----------------+
  |     sm-arp — Agency Receipts                              |      |                 |
  |     "agent X did Y for human Z, under authority A"        |      |  sm-conformance |
  |     signed · one-sentence-readable · authority-chained    |  ←   |                 |
  +-----------------------------------------------------------+      |  sm-arp defines |
  |     transport protocol  ·  tool-integration protocol      |      |  receipt vectors|
  |     the plumbing ARP records the outcome of               |      |  + criteria and |
  +-----------------------------------------------------------+      |  POINTS HERE for|
                                                                     |  its conformance|
                                                                     |  badge          |
                                                                     +-----------------+
```

**Conformance.** A runtime implementing ARP proves it by shipping a signed conformance badge. ARP owns its receipt vectors and conformance criteria; it **imports [`sm-conformance`](https://github.com/Sharathvc23/sm-conformance)** for the badge envelope and verifier rather than minting its own (`conformance/arp/badge.py` pins the ARP corpus and signs through the primitive) — the badge mechanism is a shared substrate, and ARP is its first consumer in code, not only in prose.

## 7. Composition With Sister Primitives

| Producer | Output | Consumer |
|---|---|---|
| an agent runtime (any stack) | a signed ARP receipt of one action | the represented human's diary, a regulator, an insurer, a downstream agent |
| ARP receipts (chained) | a defensible account of delegated agency | audit and dispute resolution |
| a corpus of corroborated receipts | a recomputable reputation score + `behavioral_merkle_root` (§8) | a registry's admission gate, an insurer, or a downstream agent deciding whom to trust |
| `sm-arp` conformance suite | receipt vectors + criteria | `sm-conformance`, which produces the runtime's badge |
| `sm-conformance` | a signed conformance badge | a registry admitting the ARP runtime |

A common deployment: an agent acts through its tool and transport protocols, emits an ARP receipt of the outcome, and ships a `sm-conformance` badge proving its ARP implementation is conformant. The human holds the receipts; a registry holds the badge.

### 7.1 Task acceptance: from agreement to recipient decision

One action receipt cannot establish whether a counterparty accepted a delivered task. The optional `task-acceptance/0.1` profile, implemented by the `0.9.0` Python and Node source/build candidates, composes `arp/0.2` receipts into a task exchange. The requester signs an agreement that names the provider, task digest and acceptance criteria; the provider co-signs it. The provider then signs a delivery naming the agreement and hashes of its artifacts. The recipient or agreed assessor signs a decision on a particular delivery. Party-signed disputes remain part of the supplied evidence.

An offline verifier checks the signed records, authority, revision and time ordering, the caller's independently held agreement and delivery hashes, and the actual artifact bytes. Its result separates evidence validity (`ok`) from task acceptance (`accepted`). Acceptance requires a selected recipient decision, matching artifact bytes and an attested pass for each required criterion. The verifier does not run the criterion verifier or establish that the task was completed in the world. It also cannot discover unprovided disputes or revocations, or prove that a selected delivery is the latest.

The Python candidate includes an installed [`arp-task verify` command](docs/task-cli.md) for this check. It takes caller-held hashes and artifact files, reports a structured verdict and uses a fixed Ed25519 signature policy. Applications needing post-quantum verification can use the Python SDK with trusted issuer-bound keys. The [profile](spec/task-acceptance/0.1/spec.md) defines the wire bindings and result semantics; the [API reference](docs/task-api.md) describes both SDKs. This is a source/build candidate, not a claim of registry publication or independent external conformance.

An experimental Python and Node [task status proof](spec/task-status/0.1/spec.md) composes
the exchange with a signed log checkpoint and a monitored latest-bundle map.
The monitor replays the submitted event log and checks its map projection.
Python offers a SQLite-backed reference producer with atomic registrations,
retained signed bundles and checkpoints, and restart recovery.
It also offers a [durable reference monitor](docs/task-status-monitor.md) that
fetches checkpoint-pinned event pages, checks continuity and map projection,
stores verified history before signing, and compares a separately held peer
checkpoint. Signed registration acknowledgments make a conflicting event at a
promised index demonstrable. The monitor can export signed checkpoint-attestation
pairs and fork evidence to operator-controlled, immutable files, then reconcile
them after a crash. Independent external operation and complete submission
remain outside the current implementation.
This supports a historical statement about the latest **registered** bundle
at that checkpoint; a later registered dispute supersedes that view. It does
not prove that every party submitted every record or that no other log has a
newer record.

An experimental Python and Node [evaluator attestation](spec/task-evaluation/0.1/spec.md)
binds one criterion to a selected delivery, artifact digests, evaluator key,
implementation and input commitments, and evidence references. A relying
party pins the evaluator policy and supplies evidence bytes. This assurance
is reported separately from recipient acceptance; an attested pass remains
the evaluator's signed claim, not proof that its check was executed correctly.

## 8. Verifiable Reputation: From Receipts to Standing

A single receipt records a signed claim about one action. The *aggregate* of an agent's receipts is the substrate for a portable, verifiable **reputation**. The Verifiable Receipts Profile (shipped as the `sm_arp.vrp` module) turns a receipt log into a standing any party can **recompute and verify offline**, with no trust in the agent's host.

**Commitment.** `behavioral_merkle_root` commits to an agent's set of receipts, taken in a canonical order (by `issued_at`, then `receipt_id`), so the order a log lists them in does not change it. A published score is bound to a specific receipt set: substitute a receipt and the root changes. The tree duplicates the last node of an odd level, so a list that repeats its last receipt has the same root; a verifier therefore refuses a ledger that lists a receipt twice.

**Self-attested score (`sm-rep/0.1`).** A category-weighted score over the agent's own valid receipts (`reputation_score`). It is honest about its weakness: an agent can inflate it by emitting receipts to itself, so 0.1 is a *baseline*, not a trust signal.

**Corroborated, collusion-resistant score (`sm-rep/0.2`).** The load-bearing one. A receipt counts toward reputation only if the **counterparty co-signs it** (`cosign_receipt` → `evidence.witness_signatures`; `is_corroborated`). Uncorroborated receipts earn zero — standing cannot be manufactured by acting alone. On top of corroboration, the profile runs **collusion severance**: it builds the corroboration graph, finds dense mutually-co-signing rings (strongly-connected components weighted by internal density), and severs them, so a clique trading co-signs cannot farm reputation. `corroboration_rate` reports how much of a log is corroborated; `reputation_score_v2` is the gated, severed score.

**Attestation.** A credentialed authority (a registry or hosting community the resolver already trusts) signs the agent's published standing — binding identity, the ledger reference, and the behavioral root (`build_attestation` / `verify_attestation`, over `facts_digest`). A resolver can then rely on the standing **without trusting the agent's live server**: it verifies the signature, recomputes the score from the receipts, and confirms it matches.

The property that makes this *verifiable* reputation rather than asserted reputation: the score is a **pure function of the receipts**. A registry's admission gate, an insurer, or a downstream agent each recomputes it independently and gets the byte-identical value. Reputation becomes portable — it travels with the agent across communities — corroborated rather than self-claimed, collusion-resistant, and offline-verifiable. That is the difference between "this agent says it is reputable" and "anyone can check."

**Names on the wire.** sm-arp 0.6.0 begins a two-phase rename of the scoring methods (`nanda-rep/0.1` → `sm-rep/0.1`, `nanda-rep/0.2` → `sm-rep/0.2`) and of the Receipts Ledger media type (`application/vnd.nanda.receipts-ledger+json` → `application/vnd.sm.receipts-ledger+json`). Verifiers accept both names and treat each old name exactly as its new name; a scoring method that is neither name is refused. Throughout 0.6.x, writers still use the old names by default, because sm-arp 0.5.2 and earlier score any other name with the 0.1 formula and do not check corroboration; the new names are opt-in and become the default in 0.7.0. A ledger or a signed record that carries an old name keeps verifying unchanged, because nothing rewrites it. The mapping, the deprecation policy and the safe upgrade order are in [`spec/arp/0.1/README.md`](spec/arp/0.1/README.md#renamed-wire-values-sm-arp-060).

The IETF Internet-Draft [Portable Evidence, Local Trust](https://datatracker.ietf.org/doc/draft-chandra-portable-evidence-local-trust/) describes how a receiving network uses this signed evidence to make its own admission decision.

## 9. Internet of Agents Alignment

An open Internet of Agents must solve four problems: **DNS** (discovery), **CA** (decentralized identity), **Orchestration** (routing), and **Attestation** (verifiable evidence). ARP contributes verifiable, per-action, human-facing evidence of what agents do under delegated authority — complementing per-*credential* primitives (an agent-facts record describes what an agent *is*; a know-your-agent attestation records *who vouches* for it; an ARP receipt records what it *did* for a human).

> **Relationship to AAE.** The Attested Action Envelope, as [`sm-aae`](https://github.com/Sharathvc23/sm-aae) implements it, is a signed **pre-action authorization verdict**: eight members (`agent_id`, `action{verb, resource, params}`, `policy_id`, `outcome` ∈ `authorized`/`denied`/`conditional`, `prev_hash`, `issued_at`, `sig`, `pubkey`), chained per agent by `prev_hash`. It records what an agent was permitted or refused before acting. An ARP receipt records what the agent did, for a human, afterwards. The two are independent formats today. Neither references the other, sm-aae has no envelope kinds, checkpoints or Merkle commitments, and nothing ties an envelope's key to a receipt's `issuer_did`. A defined binding between them is future work. See `spec.md` §16.

## 10. Future Work

Items deferred from v0.1, in rough priority order:

1. **The Delegated Authority Token (DAT) companion**, promoted from sketch (`dat-companion.md`) to a normative spec the authority chain references.
2. **Richer action categories.** Sub-payload shapes for specific action classes (purchase, transfer, agreement), kept additive to the base receipt.
3. **A normative reputation profile.** The model in §8 ships as the `sm_arp.vrp` library; promote it to a published profile spec alongside the receipt spec, with its own conformance vectors.
4. **An ARP ↔ AAE binding** (§9, `spec.md` §16): whether a receipt names the sm-aae verdict that authorized its action, how the two signer identities are tied, and whether a shared checkpoint covers both. None of this exists yet.
5. **Published-spec governance.** Maintain the canonical working draft in this repository and the public overview at `agencyreceipts.ai`; establish the planned conformance registry separately.
6. **Independent task-profile validation.** Follow the [task assurance roadmap](docs/task-assurance-roadmap.md) from the experimental checkpoint proof through cross-language verification, evaluator evidence, privacy and external validation. Publish external conformance results before claiming independent adoption or real-world task assurance.

## 11. Related Packages

| Package | Role |
|---|---|
| [`sm-conformance`](https://github.com/Sharathvc23/sm-conformance) | The conformance substrate ARP points at for its badge |
| [`sm-locp`](https://github.com/Sharathvc23/sm-locp) | Open Compliance Protocol — what an agent is *permitted* to do; ARP records what it *did* |
| [`sm-aae`](https://github.com/Sharathvc23/sm-aae) | Attested Action Envelope: a signed pre-action authorization verdict, chained per agent (see §9) |
| [`sm-attest-viewer`](https://github.com/Sharathvc23/sm-attest-viewer) | Renderer for AAE action-envelope chains (complementary to ARP — see §8) |

---

*First published: 2026-05-31 | Last modified: 2026-12-10*

*Personal research contributions. [Stellarminds.ai](https://stellarminds.ai)*
