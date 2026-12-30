# ARP — Agency Receipt Protocol — v0.1

**Status:** Working Draft.
**Version identifier (wire):** `arp/0.1`.
**Last edited:** 2026-05-21.

> **Source of truth.** When a runtime disagrees with this specification, the runtime is wrong by definition. Behavior changes require a PR to this document, accompanied by updates to `schema/arp/0.1/`, `vectors/arp/0.1/`, and every reference implementation. Conformance is verified mechanically via `conformance/arp/`.

---

## 1. Motivation

When an AI agent acts on behalf of a human (or organisation) — purchasing a service, sending a message, filing a record, agreeing to a contract — the human currently has no standardized, verifiable, human-readable record of what was done. Conversation logs are too low-level (thousands of tokens of LLM trace). Vendor receipts (card charges, rides, online orders, calendar invites) are scoped to one merchant and tell the human nothing about *which* of their agents took the action or *under what authority*. There is no cryptographic link binding an action to the agent that took it, and no portable way for a third party — a regulator, an insurer, a downstream agent, the human themselves — to audit or dispute the action with evidence.

ARP defines a **portable Receipt envelope**: a cryptographically signed JSON record of one action taken by one agent on behalf of one human, in a shape any client can verify, archive, present, or dispute.

The protocol does not specify *which* actions an agent must record (that is a runtime policy decision, and likely a regulatory one in jurisdictions adopting the EU AI Act and analogous regimes). It specifies the *shape* of a receipt when one is emitted, so anyone can interpret it.

ARP is independent of the agent runtime (any model, framework-based, custom), the platform hosting the agent, and the underlying tool-integration or transport protocols. It is the human-facing accountability layer above those protocols.

## 2. Conformance language

Normative requirements use RFC 2119 keywords: **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, **MAY**. All other text is non-normative.

A "conformant ARP implementation" is one that:
1. Emits receipts whose serialized form passes the JSON Schemas in `schema/arp/0.1/`.
2. Computes signatures per §6 such that the receipts in `vectors/arp/0.1/` verify correctly.
3. Rejects every negative vector in `vectors/arp/0.1/` at the documented stage (schema, signature, hash chain, etc.).

## 3. Receipt envelope

A Receipt is a JSON object. Unknown members at the top level **MUST** be rejected by a strict verifier; an interoperability-tolerant verifier **MAY** accept and preserve them. (See §12 for the namespace-prefixed `extensions` carrier intended for forward-compatible additions.) The known members are exactly those listed in §3.1 and §3.2; `schema/arp/0.1/receipt.schema.json` enforces this with `additionalProperties: false`, and the reference implementation (`sm_arp.verify_receipt`, strict mode) rejects any other member at its structural stage.

A verifier **MUST** reject a receipt that the schemas in `schema/arp/0.1/` reject, whatever else it checks: a member inside `action`, `evidence`, `jurisdiction` or `accessibility` that the schema does not define, an `amount` that is not a currency code and a whole number of cents, a `machine_payload` without what its category requires (§4.3, §4.5), an extension key that is not namespaced (§12.1). A signature says who wrote a receipt, not that the receipt is well formed, and a consumer that reads `amount.cents` as a number must be able to rely on a verified receipt carrying one. Tolerant mode (§12) forgives an unknown top-level member and an unknown category, and nothing inside a known object. Vectors `36` to `41` are validly signed receipts that differ from acceptable ones only in shape.

### 3.1 Required top-level members

| Field | Type | Notes |
|---|---|---|
| `version` | string | **MUST** equal `"arp/0.1"`. |
| `receipt_id` | string | UUIDv4 in canonical 8-4-4-4-12 form. **MUST** be unique across all receipts issued by the same `issuer_did`. |
| `issuer_did` | string | `did:key:` of the agent that issued the receipt. The signing key is derived from this DID. |
| `principal_did` | string | `did:key:` of the human (or human's identity-of-record) on whose behalf the action was taken. |
| `issued_at` | string | RFC 3339 timestamp, second precision, UTC, with the `Z` suffix. Example: `"2026-05-21T14:23:01Z"`. |
| `action` | object | See §4. |
| `signature` | string | base64-encoded (no padding stripped) Ed25519 signature over the canonical receipt (see §6). The signature **MUST** be exactly 64 bytes before base64 encoding, and the text **MUST** be the canonical encoding of those bytes (§6.3 step 4). |

### 3.2 Optional top-level members

| Field | Type | Notes |
|---|---|---|
| `authority_chain` | array of strings | Identifiers (DIDs or DAT envelope IDs) of delegation grants that authorized this action. Empty or omitted means "relied on standing authority recorded at delegation time." See §7 and `dat-companion.md`. |
| `evidence` | object | See §5. |
| `previous_receipt_hash` | string | `sha256:<64-hex>` of the previous receipt by this issuer in lexicographic-by-`issued_at` order. When present, **MUST** form a valid hash chain (see §6.4). |
| `jurisdiction` | object | See §8. Records the legal/regulatory context applicable to the action — required when the action is regulated, recommended otherwise. |
| `accessibility` | object | See §9. Annotates the receipt for accessibility tooling (screen readers, machine translation, summary truncation). |
| `extensions` | object | Namespace-prefixed forward-compatible additions. Keys **MUST** be of the form `<namespace>.<field>` where `<namespace>` is a domain name owned by the publisher. Verifiers **MUST** preserve unknown extensions during re-serialization and **MUST NOT** fail on unrecognised extension keys. |

### 3.3 Field-level constraints

- `version`, `receipt_id`, `issuer_did`, `principal_did`, `issued_at`, and `signature` **MUST** be non-empty strings.
- `issued_at` freshness is checked against a **reference instant** the verifier supplies. The receipt does not carry one, and the right instant depends on why the receipt is being verified:
  - A verifier that accepts a receipt **as a live event** (an Issuer Log or Agency Log ingesting it, a counterparty or downstream agent acting on it) **MUST** use its current time as the reference instant. It **MUST** reject the receipt as stale or forward-dated when `issued_at` is outside its accept window around that instant. The window defaults to ±300 seconds, inclusive, and is configurable per deployment.
  - A verifier that checks a receipt **after the fact** (audit, dispute, archival re-verification, the vector corpus) **MUST NOT** reject it as stale for being older than a window around its own current time, because every receipt eventually is. It **MAY** check `issued_at` against an instant it has independent evidence for, such as when its log first recorded the receipt.

  The receipt alone cannot tell a verifier which case applies. Implementations therefore take the reference instant as an explicit input. The reference implementation's `verify_receipt(r, now=..., max_skew_seconds=...)` applies the window only when `now` is supplied. Conformance vectors that exercise the window carry a `verifier_now` member giving that instant (vectors 26–28).
- `issuer_did` and `principal_did` **MUST** be valid `did:key:` strings as defined in `spec/0.2/did-key.md`. Other DID methods are reserved for future versions.
- A `did:key` has **one spelling**: the string that encoding its bytes produces. A verifier **MUST** reject a `did:key` that resolves to a key but is spelled differently. The usual case is whitespace after it, which many base58 decoders ignore: accepted, one key would have two names, and every rule that compares DIDs as strings (uniqueness of `receipt_id` per issuer, `counterparty_did` matching a witness, a grant's principal) would treat one agent as two. This applies to every `did:key` a verifier resolves to a key, a witness's included.
- A value that `schema/arp/0.1/` constrains with a pattern **MUST** match it **as a whole**: nothing may follow the matched text. JSON Schema patterns are ECMA 262, where `$` matches only at the end of the value. In several regular-expression engines (Python, PCRE, Ruby) `$` also matches before a final line feed, so a verifier built on one **MUST** use that engine's end-of-input anchor instead. Otherwise `"<uuid>\n"` passes as a `receipt_id` and is a second receipt under what reads as the same id. The rule covers property names matched by a pattern (extension keys) as well as values. Vectors `32-issuer-did-trailing-newline` and `33-receipt-id-trailing-newline` are validly signed receipts that differ from acceptable ones only by a line feed.
- `receipt_id`, `issuer_did`, `principal_did`, `issued_at`, and, when present, `previous_receipt_hash`, `action.counterparty_did`, `action.reversal_of_receipt_id` and `action.granted_by_receipt_id` are the receipt's **identifiers**: other receipts, logs and verifiers refer to it and to its parties by them. A verifier **MUST** check each against its format whenever it verifies a receipt, whatever else it checks and in strict and tolerant mode alike. `issued_at` **MUST** also name a real instant: `2026-13-45T99:99:99Z` has the right shape and is rejected.
- `receipt_id` collisions are receipt-issuer-scoped, not global; two different issuers **MAY** independently use the same UUID without error.

## 4. Action object

The `action` member describes what was done.

### 4.1 Required `action` members

| Field | Type | Notes |
|---|---|---|
| `category` | string | One of the values in §4.3. **MUST** be a known value; unknown values are rejected by strict verifiers. (Tolerant verifiers see §12.) |
| `human_summary` | string | One sentence in plain language, **MUST** be ≤ 280 Unicode code points (one Twitter-length), describing the action so that a human reading the receipt understands without context. Example: `"Booked a haircut at Supercuts Brookline for May 28 at 3pm, $35."` |
| `outcome` | string | One of: `completed`, `failed`, `partial`, `reversed`, `pending`. How this project reads them, and how to record a deferral or an unknown outcome, is in [`docs/action-outcomes.md`](../../../docs/action-outcomes.md) (informative). |

### 4.2 Recommended `action` members

| Field | Type | When to include |
|---|---|---|
| `counterparty_did` | string | When the counterparty has a DID. |
| `counterparty_label` | string | Human-readable name. Example: `"AMC Boston Common 19"`. |
| `amount` | object | `{ "currency": "<ISO 4217 code>", "cents": <integer> }`: money, in a currency ISO 4217 lists (below). `cents` counts the currency's minor unit. Negative `cents` indicates outgoing from the principal's perspective. |
| `machine_payload` | object | Structured action-specific details. Schema is free-form by category; future minor versions of ARP **MAY** introduce per-category schemas. |
| `reversal_of_receipt_id` | string | When `category` involves undoing a prior action, the UUID of the receipt being reversed. The issuer **MUST** be the same as the original receipt's issuer; see the verifier rule below. |

**Reversal issuer rule.** One agent cannot reverse another agent's receipt. A verifier that holds the original receipt, from its log or from an index it was given, **MUST** check this before accepting the reversal:

1. The held original's `receipt_id` **MUST** equal `reversal_of_receipt_id`. A lookup that returns a different receipt is a failure.
2. The original's `signature` **MUST** verify per §6.3 under its own `issuer_did`. A held copy whose signature fails proves nothing about who issued it.
3. The original's `issuer_did` **MUST** equal the reversal's `issuer_did`.

A verifier applying this rule **MUST** also reject a reversal whose `reversal_of_receipt_id` is its own `receipt_id` (a receipt cannot reverse itself) or is not a non-empty string. A verifier that does not hold the original cannot evaluate the rule. If it accepts such a reversal, that is its own policy decision, not the result of this check. The reference implementation applies the rule when it is given the originals it holds: `verify_receipt(r, originals={receipt_id: receipt, ...})`. Vector `29-reversal-issuer-mismatch` reverses vector 01 under a different issuer's key and is rejected by a verifier that holds vector 01.

**Currencies.** `amount.currency` **MUST** be one of the codes in [`iso4217.json`](iso4217.json): the currencies of ISO 4217 List One, as published by its maintenance agency on the date that file records. The list leaves out what ISO 4217 codes but is not money a receipt can say was paid: funds codes (`USN`, `CLF`, …), which are units of account, and the codes with no minor unit: precious metals (`XAU`, …), `XDR`, the bond units, `XTS` (reserved for testing) and `XXX`. A code ISO 4217 does not list (a crypto-asset such as `BTC`, a stablecoin, a loyalty point) is not a currency. A verifier **MUST** reject a receipt whose `amount.currency` is not in the list it implements.

`amount.cents` is a whole number of the currency's minor unit, 10^−n of it, with n the decimal places ISO 4217 gives the currency and `iso4217.json` records: `"cents": 950` is $9.50 in `USD` (n = 2), ¥950 in `JPY` (n = 0) and 0.950 KWD in `KWD` (n = 3). A receipt records the amount that settled, and a settled amount is always a whole number of minor units; a finer price that led to it (a metered rate, an exchange rate) belongs in `machine_payload`. The range of §6.1 bounds `cents`: about 90 trillion in a currency with two decimal places.

When ISO 4217 adds or withdraws a currency, a revision of `iso4217.json` follows (`conformance/arp/_iso4217_gen.py` regenerates the schema and the library from it). A receipt in a code newer than a verifier's list is rejected by that verifier until it is updated, so an issuer **SHOULD NOT** write a new code before verifiers have the revision. Vectors `44` (`BTC`) and `45` (`XAU`) are rejected; `46` is an amount in yen.

### 4.3 Action category enumeration

The following categories are defined in v0.1. Categories are case-sensitive lowercase snake_case identifiers.

| Category | Meaning | Notes |
|---|---|---|
| `purchase` | Spent money or committed to spending. | Typically paired with `amount.cents` negative. |
| `payment_sent` / `payment_received` | Money movement without an underlying purchase (transfers, refunds, payroll). | |
| `message_sent` / `message_received` | Communication with a counterparty. | Includes email, chat, push notifications, agent-to-agent messages. |
| `decision_made` | A choice with material consequence (declined an offer, picked option A over B, accepted terms). | `machine_payload.choice` SHOULD record the selected option and the alternatives. |
| `data_shared` | Disclosed information to a counterparty. | Sensitive — see §10 privacy. |
| `appointment_booked` / `appointment_cancelled` | Calendar commitment created or removed. | |
| `subscription_changed` | Started, paused, modified, or ended a recurring service. | `machine_payload.delta` SHOULD describe before/after. |
| `record_filed` | Filed something with a third party (tax authority, government, HOA, court). | High-stakes; jurisdiction §8 **SHOULD** be present. |
| `account_created` / `account_closed` | Identity binding to a service began or ended. | |
| `attestation_issued` / `attestation_received` | Trust-graph operation. | |
| `commitment_entered` / `commitment_fulfilled` / `commitment_breached` | A commitment was entered into, fulfilled, or breached. Valid v0.1 categories; the detailed per-category `machine_payload` schema (the companion commitment spec) is deferred to v0.2. | |
| `vote_cast` | Voted in any formal poll, governance, or DAO action. | |
| `authority_granted` | Principal granted an agent explicit authority for a scope of action categories with an expiration. See §4.6. | `machine_payload` MUST contain `granted_scope` (non-empty array), `granted_to_did`, `grant_expires_at`. |
| `authority_revoked` | Principal revoked a previously-granted authority. | `machine_payload` MUST contain `revokes_receipt_id` pointing to the original grant. |
| `other` | None of the above. `machine_payload.action_type_label` **MUST** be present. | |

Future versions of ARP **MAY** introduce new categories. Verifiers operating in tolerant mode (see §12) **MUST** present unknown categories as `category=other` with the unknown value preserved in `machine_payload.action_type_label`.

### 4.4 `human_summary` quality

`human_summary` is the principal's primary affordance for reading a receipt. It **MUST**:

- be a single sentence ending in a period, question mark, or exclamation point;
- be in the principal's preferred language (see §9.2);
- name the counterparty, the action, and where applicable the amount;
- avoid jargon (`POST`, `404`, `JWT`, `API`, internal IDs) unless the principal explicitly opted into technical summaries via runtime policy.

A receipt whose `human_summary` is empty, machine-generated boilerplate (`"action completed"`), or a re-statement of the JSON keys **MUST** be considered conformant by the schema but **SHOULD** be flagged for review by audit tooling. Issuers **SHOULD** track the rate of low-quality summaries as a quality metric.

### 4.5 `action.granted_by_receipt_id` — authority chain

Optional UUID field referencing a prior `authority_granted` receipt that authorizes this action. Verifiers in **strict mode** (see §12) **MUST**:

1. Resolve the referenced receipt by `(issuer_did, receipt_id)`, and confirm the resolved receipt's `receipt_id` equals `granted_by_receipt_id` (a lookup that returns a different receipt is a failure, not a match).
2. **Authenticate the grant**: the referenced receipt **MUST** itself be a valid receipt of a version the verifier implements (§3, §12.3), and the verifier verifies its own `signature` per §6.3 under *its* `issuer_did`. A signed object that is not a valid receipt authorizes nothing: a member the verifier cannot read may be one that limits the grant. A grant whose signature does not verify authorizes nothing, whatever its fields say. (The grant index a verifier consults is caller-supplied data; this step is what makes the chain a chain of signatures rather than a chain of claims.)
3. Confirm the referenced receipt's `principal_did` equals this receipt's `principal_did` (only the principal can authorize their own agent).
3a. **Confirm who granted.** The referenced receipt's `issuer_did` **MUST** equal its own `principal_did`, unless the verifier has itself established, by means outside the receipt, that this issuer may grant on behalf of that principal (a delegate the principal appointed, an operator the verifier enrolled). Step 2 shows only that the grant's issuer signed it. Without this step an agent could sign an `authority_granted` receipt that names any principal and names itself as grantee, and then act under it. A `principal_did` that the principal did not sign is a claim, exactly as in step 2. Nothing in the grant, the action receipt or the index they arrived in can satisfy the exception: the set of issuers trusted to grant for others is the verifier's own configuration.
4. Confirm the referenced receipt's `action.category == "authority_granted"`.
5. Confirm the referenced receipt's `action.machine_payload.grant_expires_at` is present, parses as an RFC 3339 timestamp with a UTC offset, and is later than this receipt's `issued_at` **compared as instants**, not as strings (`2030-01-01T01:00:00+01:00` is `2030-01-01T00:00:00Z`). An absent, empty, or unparseable expiry is a failure — a grant with no expiry is malformed, not perpetual. A timestamp is an instant in years 0001–9999 **in UTC**: one written with an offset that carries it past either end (`9999-12-31T23:59:59-01:00`) names no instant a verifier can hold and is unparseable, here and in every other timestamp a verifier reads (`issued_at`, a revocation's `issued_at`).
6. Confirm `action.machine_payload.granted_scope` is a non-empty array and this receipt's `action.category` appears in it, OR `"*"` appears in it.
7. Confirm `action.machine_payload.granted_to_did` is present, non-empty, and equals this receipt's `issuer_did`. An absent grantee is a failure, not "anyone".
8. Confirm no `authority_revoked` receipt has been issued by the same `principal_did` referencing the original grant before this receipt's `issued_at`. The revocation rule below says which receipts count.

**Revocation rule.** A verifier that holds `authority_revoked` receipts **MUST** treat the grant as revoked, and fail step 8, when one of them meets all of these:

1. Its `action.category` is `authority_revoked` and its `action.machine_payload.revokes_receipt_id` equals the grant's `receipt_id`.
2. Its `principal_did` and its `issuer_did` both equal the grant's `principal_did`. Only the principal revokes. A revocation signed by the agent, or by anyone else in the principal's name, revokes nothing.
3. Its `signature` verifies per §6.3 under its own `issuer_did`. A held copy whose signature fails proves nothing about who issued it. Without this check anyone could withdraw anyone's grant by writing the JSON.
4. Its `issued_at` is earlier than this receipt's `issued_at`, compared as instants. A revocation at the same instant or later does not reach back. A revocation whose `issued_at` does not parse **MUST** be treated as earlier: the principal signed a withdrawal of this grant, and a timestamp the verifier cannot read is not a reason to assume it came too late.

A revocation that fails any of these is ignored, not an error, and a malformed entry among the held revocations **MUST NOT** make verification fail or raise. Only the Ed25519 signature is required in item 3, under every post-quantum policy (`pq-signatures.md`): honouring a revocation only removes authority, so acting on the weaker proof is the safe direction.

A verifier that holds no revocations cannot evaluate step 8. If it accepts the receipt, that says nothing about revocation, and a relying party **MUST NOT** read it as "not revoked". ARP does not define how a verifier obtains revocations or learns that its set is complete; that is the job of a revocation feed or the principal's log. The reference implementation applies the rule when it is given the revocations it holds: `verify_receipt(r, grants={...}, revocations=[...])`, and the same argument on `verify_authority_chain`.

Both timestamps in item 4 are self-asserted. An agent whose grant was revoked can backdate an action to before the revocation, and this check will not catch it. A verifier accepting a receipt as a live event closes that gap with the freshness window (§3.3), which rejects the backdated receipt as stale. A verifier working after the fact needs independent evidence of when the action receipt existed, such as its position in a witnessed log.

If any check fails, the receipt **MUST** be flagged `authority_chain_invalid` and rejected in strict mode. Tolerant verifiers (see §12) **MAY** accept the receipt but **MUST** surface the failure to the audit consumer.

### 4.6 Authority chain — model and motivation

Agents acting on behalf of humans need a tamper-evident record of *what authority the agent was granted to take this action*. Without that, every action receipt is "the agent says it did X" with no link back to "the human consented to X being done."

The authority chain is a two-receipt pattern:

1. **Grant receipt**: The principal (or a delegate already authorized to grant) emits a receipt with `action.category == "authority_granted"`. The `machine_payload` contains:
   - `granted_scope`: array of action categories the grant covers (use `["*"]` for any category).
   - `granted_to_did`: the agent receiving the authority.
   - `grant_expires_at`: RFC 3339 timestamp; verifiers reject actions after this time.

2. **Action receipt**: The agent, when taking an authorized action, references the grant via `action.granted_by_receipt_id`. Strict verifiers check the linkage per §4.5.

3. **Revocation receipt** (optional): The principal can revoke a grant at any time by emitting a receipt with `action.category == "authority_revoked"` and `machine_payload.revokes_receipt_id` set to the grant's receipt ID. After revocation, any later action receipt referencing the revoked grant fails verification.

This pattern enables:

- **CCPA/CPRA consent records**: the grant receipt IS the consent record. Right-to-know returns the full chain.
- **DoD authority-to-operate (ATO)**: each agent action is provably authorized by a specific grant traceable to a human approver.
- **Sovereign agent boundaries**: the SDK's principal can grant narrow scope (e.g. `["intent_submitted", "message_sent"]`) without granting `["data_shared"]`. Out-of-scope actions fail verification.

v0.1 does NOT mandate authority chains — they remain optional for backward compatibility. v0.2 may make them required for specific action categories (likely `data_shared`, `payment_sent`, and `record_filed`).

## 5. Evidence object

`evidence` is optional, structured pointers to artifacts that substantiate the action. Receipts that include evidence are stronger under dispute; receipts without evidence still verify cryptographically but rely on the issuer's reputation alone.

| Field | Type | Notes |
|---|---|---|
| `screenshots` | array of `{ hash, mime, ref? }` | `hash` is `sha256:<hex>`; `mime` is the IANA media type; `ref` is an optional URL or content-addressable identifier from which the artifact can be retrieved. |
| `external_refs` | array of strings | URLs, transaction IDs, confirmation numbers from third-party systems. Free-form text; verifiers do not dereference. |
| `prompt_lineage_hash` | string | `sha256:<hex>` of the prompt chain that produced this action — tamper-evident lineage of what the agent was instructed to do. The full prompt is held privately by the issuer; only its hash is published. |
| `decision_trace_hash` | string | `sha256:<hex>` of the agent's internal reasoning trace, if recorded. Same privacy posture as `prompt_lineage_hash`. |
| `tool_invocations` | array of `{ tool_did, mcp_server_uri?, request_hash, response_hash, timestamp }` | When the action involved tool invocations through a tool-integration server, summary of each. Hashes preserve audit-ability without leaking content. |
| `witness_signatures` | array of `{ witness_did, signature }` | Co-signatures from additional agents who attest to the action. Useful for high-stakes actions where the principal wants more than one signature. **Detached evidence** — see §5.1. |

`evidence` and its fields are all optional. A verifier **MUST NOT** reject a receipt solely because `evidence` is missing or sparse.

### 5.1 Witness signatures are detached evidence

A witness co-signature is, by construction, appended to a receipt *after* the issuer signed it — by a counterparty corroborating the interaction (VRP §A), by a reviewer panel forming a quorum, or by any third party attesting to the action. It therefore cannot be inside the bytes the issuer signed, and a verifier **MUST NOT** treat its arrival as tampering.

Normatively:

- `evidence.witness_signatures` is **excluded** from the canonical string `C` the issuer signs (§6.1), from the hash-chain link (§6.4), and from the bytes a witness itself signs. One rule governs all three: remove `evidence.witness_signatures`; if that leaves `evidence` empty, remove `evidence` too (so a receipt whose evidence is *only* witnesses canonicalises identically to one with no evidence); then remove `signature` for the signing/witness payload, or keep it for the chain link.
- Each entry **MUST** carry the co-signer's did:key under `witness_did` and a standard-base64 Ed25519 signature over the §6.1 canonical string `C` of the receipt under `signature`, canonically encoded as in §6.3 step 4. Writers **MUST** emit `witness_did`. Readers **MUST** also accept `signer_did` as an alias for `witness_did` (an alias that pre-dates this clarification); when both are present `witness_did` governs.
- Because witnesses are outside the issuer signature, **tampering with a witness entry breaks only that witness**: the issuer's signature and the chain link are unaffected, and the tampered entry simply stops verifying (so, e.g., it no longer corroborates). Vectors `23-witnessed-receipt` and `24-witness-tampered` pin both halves of this property.
- A verifier checking the issuer signature **MUST NOT** evaluate witness entries; whether a given witness is meaningful (is it the counterparty? is it a trusted reviewer? how many are required?) is a policy of the layer consuming the evidence, not of receipt verification.

The remaining `evidence` fields (`screenshots`, `external_refs`, hashes, `tool_invocations`) are issuer-asserted and **are** covered by the issuer signature.

## 6. Canonical signing

The Receipt **MUST** be signed with the issuer agent's Ed25519 private key. The signing procedure is:

### 6.1 Canonical-string construction

1. Take the full Receipt JSON object.
2. Remove the `signature` field if present.
3. Remove `evidence.witness_signatures` if present (detached evidence, §5.1). If that leaves `evidence` an empty object, remove `evidence` as well.
4. Serialize per [RFC 8785 JSON Canonicalization Scheme] (JCS). This produces a deterministic byte string regardless of input ordering, whitespace, or encoding nuance.
5. The result is the canonical string `C`.

For a receipt with no `evidence.witness_signatures` — every receipt an issuer emits, since witnesses are appended later — step 3 is a no-op and `C` is unchanged from earlier drafts of this section; no existing signature is affected.

**Numbers.** JCS writes every number as an IEEE-754 double (RFC 8785 §3.2.2.3). A double holds every integer within ±(2^53 − 1) exactly, and no other integer reliably: 9007199254740993 and 9007199254740992 are written alike, so one signature would cover both, and two receipts that differ in an amount would share a chain link. Every number in a receipt, wherever it appears (`amount.cents`, `machine_payload`, `extensions`, …), that is a whole number **MUST** therefore lie within −9007199254740991 … 9007199254740991, the I-JSON range (RFC 7493 §2.2), however it is written (`1e23` is a whole number). NaN and infinity are not JSON. An issuer **MUST NOT** sign a receipt that breaks this, and a verifier **MUST** reject one, before it checks the signature. Vectors `42` and `43` are a receipt one beyond the range and one at its edge.

**Size.** An issuer **MUST NOT** write a receipt larger than these limits, and a verifier **MAY** reject one that is: 1,048,576 bytes of JSON text, 24 levels of nesting, 20,000 JSON values. A verifier that canonicalizes and hashes whatever it is sent is otherwise open to denial of service. Both reference implementations reject beyond them.

### 6.2 Signing

1. Sign `C` (as bytes) with Ed25519 using the issuer's private key. The signature is exactly 64 bytes.
2. Base64-encode the 64-byte signature using the standard base64 alphabet with padding (`=`).
3. Insert the resulting string as the `signature` field of the Receipt.

The issuer's public key is derived from `issuer_did` per `spec/0.2/did-key.md` (multibase `z` over `0xed01 ‖ pubkey32`).

### 6.3 Verification

A verifier **MUST**:

1. Parse the Receipt JSON. **MUST** reject the text if an object in it has two members with the same name (RFC 8259 §4 leaves this to the parser): a parser that keeps one of them may keep the one that was not signed, and a reader using another parser sees a different receipt. **MUST** reject a whole number beyond the range of §6.1 as it is parsed, since a parser that reads numbers as doubles has already rounded it. The vectors in `vectors/arp/0.1-json/` hold receipts as JSON text for this step.
2. Resolve `issuer_did` to a public key using the did:key method. **MUST** reject a key that encodes a point of small order (one of the 14 encodings of the eight points of order 1, 2, 4 or 8) or whose y-coordinate is not below 2^255 - 19, or that does not decode to a point of edwards25519 at all (no x satisfies the curve equation for its y, or x = 0 with the sign bit set; RFC 8032 §5.1.3): such a key identifies nobody, and one constant signature verifies every message under a small-order key. The same rule applies to every Ed25519 key a verifier resolves from a `did:key` (a witness, a grantor, an attestation authority).
3. Compute the canonical string `C` per §6.1.
4. Decode the `signature` base64 to 64 bytes. **MUST** reject if the text is not the canonical encoding of the decoded bytes: standard alphabet, `=` padding, no whitespace, and the unused bits of the last character set to zero (RFC 4648 §3.5). Encoding the decoded bytes again **MUST** reproduce the text exactly. A 64-byte signature otherwise has 16 spellings that decode to the same bytes, and because the signature is inside the bytes a chain link hashes (§6.4), each spelling would give the same receipt a different hash. Vector `30-noncanonical-signature-encoding` is such a receipt.
5. Verify the Ed25519 signature over `C` using the resolved public key, by one rule, so that every verifier decides alike (libraries differ on each part). **MUST** reject if the signature's `R` (its first 32 bytes) does not decode to a point of edwards25519 or is one of the small-order encodings of step 2, if its `S` (the last 32 bytes, little-endian) is not below the group order L = 2^252 + 27742317777372353535851937790883648493, or if the cofactorless equation [S]B = R + [k]A of RFC 8032 §5.1.7 does not hold. An `R` of order 1 is what a signer with a zero nonce writes, and its `S` reveals the private key; an `S` above L is a second spelling of the same signature, which would give the receipt a second chain link (§6.4). The same rule applies to every Ed25519 signature a verifier checks (a witness, a grant). Vectors `47` to `50`.
6. Freshness (§3.3). When accepting the receipt as a live event, check that `issued_at` is within the accept window (default ±300 s, inclusive) of the verifier's current time, and reject it as stale or forward-dated otherwise. When verifying after the fact, do not apply a window around the current time; check against an independently evidenced instant if one is available.
7. If `previous_receipt_hash` is present, fetch the prior receipt by its `receipt_id` (which **MUST** be discoverable in the issuer log) and verify that `sha256(<canonical bytes of prior receipt incl. its signature, excl. detached witness evidence>)` (§6.4) equals the declared hash. **MUST** reject if the hash does not match.

If `action.reversal_of_receipt_id` is present and the verifier holds the original receipt, it **MUST** also apply the reversal issuer rule (§4.2).

A verifier **SHOULD** additionally:

8. Check that `principal_did` matches the principal binding expected for `issuer_did` (via a DAT grant or a platform ledger record), and reject if mismatched.
9. Check that `authority_chain` entries are valid, unrevoked, and cover the action category (when the DAT spec is in scope).

### 6.4 Hash chain

When an issuer chooses to maintain a hash chain across its receipts, each receipt's `previous_receipt_hash` **MUST** equal the SHA-256 hash of the previous receipt **including its `signature`** and **excluding `evidence.witness_signatures`** (and excluding `evidence` itself if the removal leaves it empty — the same detached rule as §6.1 step 3), computed over the JCS-canonicalized bytes of what remains. The link is `sha256:<64 lowercase hex>`.

This digest is **the receipt hash**, and `sha256:<64 lowercase hex>` is how every record cites a receipt by hash: a chain link, a reputation reference, a co-signing record, or any extension. A member defined after this revision **MUST** use that spelling. Two members of the co-signing companion were first defined with the 64 hex digits alone, `receipt_hash` in a co-sign response and in a counterpart link (`cosign.md` §3.4); for `arp/0.1` and `arp/0.2` a reader of those two **MUST** accept both spellings and compare the digits. The prefix names the algorithm, so a later hash can be added beside it without a second ambiguity.

The chain link is defined over the detached form for the same reason the signature is: a witness is appended to the predecessor *after* the successor committed to its link. If witnesses were inside the link, every co-signature would retroactively break the chain behind it. Under this rule a predecessor may gain witnesses indefinitely and every successor still links.

The chain is per-issuer. Different agents issue independent chains. The "first" receipt in a chain (genesis) **MUST** omit `previous_receipt_hash`; later receipts **MUST** include it.

Hash chains are a strong tamper-evidence property but not all use cases require them. Issuers that do not maintain chains **MUST NOT** include `previous_receipt_hash` (presence-without-validity is a stronger failure than absence).

## 7. Authority chain

`authority_chain` is an optional array of identifiers pointing to delegation grants that authorized the action. Each identifier is either:

- a DID (e.g., `did:key:z6Mk...`) of a principal who explicitly granted authority, or
- a DAT envelope ID of the form `dat:<issuer-did>:<grant-uuid>` referring to a Delegated Authority Token envelope (see `dat-companion.md` for the v0.1-draft sketch).

In v0.1, `authority_chain` is descriptive: verifiers note it but do not evaluate the underlying grants. `arp/0.2` ([`../0.2/spec.md`](../0.2/spec.md)) does not change this member. What it makes mandatory is the grant reference of §4.5, for some categories.

An empty or absent `authority_chain` means the issuer relied on "standing authority" — the authority recorded at delegation time when the principal first bound their identity to the issuer. The audit trail for standing authority lives at the platform level, not inside individual receipts.

## 8. Jurisdiction

The `jurisdiction` object records the legal and regulatory context applicable to the action. It is **OPTIONAL** in general but **SHOULD** be present for actions in categories `purchase`, `payment_*`, `data_shared`, `record_filed`, `account_*`, `attestation_*`, `vote_cast`, and `commitment_*`.

### 8.1 Shape

| Field | Type | Notes |
|---|---|---|
| `principal_residence` | string | ISO 3166-1 alpha-2 country code, optionally followed by `-<ISO 3166-2 subdivision>` (e.g., `US-CA`, `IN-KA`, `DE-BY`). The principal's primary jurisdiction of residence at action time. |
| `action_locus` | string | Same format. The jurisdiction where the action was performed (e.g., the country where a payment was processed, the venue of an appointment). May equal `principal_residence`. |
| `data_residency` | array of strings | Same format. The jurisdictions where data related to the action is stored or transits. Important for GDPR / Schrems / PIPL. |
| `applicable_regimes` | array of strings | Identifiers of specific regulatory regimes the issuer asserts apply. Examples: `gdpr`, `ccpa`, `hipaa`, `pci-dss`, `eu-ai-act`, `coppa`, `lgpd`, `pipl`. Verifiers do not validate this list against the action; the field is for downstream compliance tooling. |
| `consent_evidence_hash` | string | Optional `sha256:<hex>` of the consent record the principal granted for this category of action. Pairs with §5 evidence. |

### 8.2 Why this matters

In a world of cross-border AI agents, an action's jurisdictional posture is rarely obvious from the parties alone. A US-resident principal using a German-hosted agent to file a Brazilian tax declaration touches three jurisdictions; future audits (regulatory, insurance, dispute) need that recorded at action time, not reconstructed years later. The `jurisdiction` block is the substrate that makes such audits tractable.

### 8.3 Conservative posture

When a runtime is uncertain about a value (e.g., the action_locus depends on which payment processor was used and the runtime cannot tell), the field **SHOULD** be omitted rather than guessed. False jurisdiction claims are worse than absent ones for downstream compliance use.

## 9. Accessibility

The `accessibility` object annotates the receipt for accessibility tooling. Receipts are read by humans, often by humans using screen readers, machine translation, summarization, or assistive language tools. The `accessibility` block makes those use cases first-class.

### 9.1 Shape

| Field | Type | Notes |
|---|---|---|
| `summary_language` | string | BCP 47 language tag of `human_summary` (e.g., `en`, `en-US`, `ja`, `es-MX`). **SHOULD** be present whenever the summary language can be determined. |
| `alt_summaries` | array of `{ lang, summary }` | Alternative-language renderings of `human_summary`. Each entry has the same length constraints as the primary summary. Used by the principal's diary application when their preferred language differs from the issuer's default. |
| `screen_reader_hints` | object | Hints for assistive technology rendering. See §9.3. |
| `complexity_level` | string | One of `simple`, `moderate`, `complex`. Hint to UI tooling for whether the principal should see additional context. `simple` is suitable for a passive notification; `complex` should be queued for review. |
| `requires_review` | boolean | When `true`, the issuer flags that the principal **SHOULD** explicitly review this receipt rather than auto-acknowledging. Use sparingly — for high-value purchases, irreversible actions, sensitive data shares, and similar. |

### 9.2 Language-of-record

If the principal's identity-of-record (via DAT or platform binding) declares a preferred language and the issuer's `summary_language` differs, the issuer **SHOULD** include an `alt_summaries` entry in the principal's language. The principal's diary application uses `alt_summaries` to render the receipt in the user's preferred language; if no matching `alt_summaries` entry exists, the primary `human_summary` is used.

### 9.3 Screen-reader hints

`screen_reader_hints` is an object that **MAY** contain:

| Field | Type | Notes |
|---|---|---|
| `aria_label` | string | An override label for screen-reader announcement, when the `human_summary` is awkward when read aloud (e.g., contains URLs or codes). |
| `pronunciation` | object | Mapping of tokens within the summary to phonetic guides. Example: `{ "AMC": "ay em see" }`. Useful for proper nouns and acronyms. |
| `priority` | string | One of `routine`, `notable`, `urgent`. Lets assistive tooling decide whether to announce immediately or batch. |

### 9.4 Requirement strength

Implementations **SHOULD** populate at least `summary_language` whenever it can be inferred reliably. `requires_review` **SHOULD** be set conservatively (only when the principal genuinely needs to look). The rest is optional and tooling-dependent.

## 10. Storage and visibility

ARP does not mandate where receipts are stored, but defines two roles:

### 10.1 Agency Log

The **Agency Log** is the principal's authoritative store of their own receipts. It **SHOULD** be under the principal's control — a local file, an encrypted backup, a sovereign cloud store the principal owns. Issuers **SHOULD** push every receipt to the principal's Agency Log promptly (target: within 60 seconds of action completion).

The Agency Log is the canonical reference for "what my agent did on my behalf." A principal whose Agency Log diverges from an issuer's Issuer Log has the basis for a dispute.

### 10.2 Issuer Log

The **Issuer Log** is the agent's audit-side store. It **SHOULD** be hash-chained (see §6.4) for tamper-evidence. Chapters or platforms **MAY** operate an Issuer Log on behalf of their member agents. The Issuer Log is the canonical reference under audit, regulatory inquiry, or insurance dispute. The reference implementation's `IssuerLog` refuses to store a receipt that would rewrite one it holds (same `issuer_did` and `receipt_id`, different signed content), fork the issuer's chain (a second successor to one predecessor), or fail to extend the issuer's current head. Its `AgencyLog`, which holds only part of each issuer's chain, refuses rewrites and forks.

Receipts **MUST** be retrievable by `receipt_id` from at least one of these stores. Best practice: both, with periodic reconciliation (the divergence between them is itself audit-grade evidence).

### 10.3 Visibility tiers

Receipts contain potentially sensitive information. The protocol defines three visibility tiers:

| Tier | Fields visible | Audience |
|---|---|---|
| Principal-visible (always) | every field, including `evidence`, `machine_payload`, `human_summary` | the principal whose `principal_did` matches |
| Counterparty-visible (default) | `receipt_id`, `issuer_did`, `issued_at`, `action.category`, `action.outcome`, `action.amount`, `signature` | the counterparty named in `action.counterparty_did` |
| Public (opt-in) | none by default | nobody, unless principal explicitly publishes |

The signature covers the whole receipt. It is computed over the canonical string `C` of every member except `signature` and the detached `evidence.witness_signatures` (§6.1). A view that shows only some members, such as the counterparty-visible tier above, is therefore an **excerpt**. The excerpt does not verify on its own: §6.3 step 5 recomputes `C` from the members present, so any removed member makes the signature fail. A holder can check an excerpt only by obtaining the full receipt, verifying it, and comparing the shown members against it.

The principal **MAY** publish receipts (e.g., for proof-of-work portfolios, public attestations, transparency reports), either whole or as a redacted excerpt that omits members such as `human_summary`, `machine_payload`, `evidence`, or `accessibility.alt_summaries`. A whole receipt stays verifiable. A redacted excerpt does not: in v0.1 it is an unsigned statement by the publisher, even if it reproduces the original `signature` value. Publishing tools **MUST NOT** present a redacted excerpt as signature-verifiable. v0.1 defines no selective-disclosure scheme that would let a signature cover a partial receipt (see §18).

## 11. Security considerations

### 11.1 Forgery

Receipts are signed by the issuer, not the principal. A compromised issuer key can forge receipts. Key rotation procedures (per `spec/0.2/protocol.md` §2) **MUST** apply. Principals **SHOULD** monitor for receipts from `issuer_did`s they did not authorize.

### 11.2 Replay

`receipt_id` uniqueness, the `issued_at` window applied when a receipt is accepted as a live event (§3.3, default ±300 s), and (when present) the `previous_receipt_hash` chain together prevent replay as a duplicate event. Verifiers **MUST** maintain a bounded `(issuer_did, receipt_id)` set with TTL ≥ 600 s and reject duplicates. The window does not apply to after-the-fact verification (§3.3), so replay protection for archived receipts rests on the seen-set, the hash chain, and the log, not on the timestamp.

### 11.3 Hash-chain tampering

If `previous_receipt_hash` is present, the chain is verifiable end-to-end. Out-of-order chains, broken links, or chains that diverge from a known checkpoint **MUST** be rejected as audit evidence. Issuers **SHOULD** publish periodic chain checkpoints (a signed root hash at known intervals) so verifiers can detect rewrites.

### 11.4 Counterparty repudiation

ARP does not require the counterparty to countersign. A counterparty who denies the action requires evidence beyond the receipt — typically the corroborating receipt from the counterparty's own agent (when applicable), screenshots, third-party confirmations from `evidence.external_refs`, or witness co-signatures from `evidence.witness_signatures`.

### 11.5 Principal repudiation

A principal **MAY** dispute their own `authority_chain` — claim the chain points to a grant they did not issue, or to a grant that was revoked. Resolution of such disputes belongs to the DAT spec and the runtime's dispute-resolution protocol, not ARP.

### 11.6 Privacy leaks via summary

`human_summary` is principal-visible by default but it is also the easiest field to leak by accident (e.g., screenshotted by the principal and shared). Issuers **SHOULD** avoid putting sensitive information (full account numbers, medical conditions, full addresses) in `human_summary` and use `machine_payload` for the structured detail.

### 11.7 Side-channel leakage via `evidence`

`prompt_lineage_hash` and `decision_trace_hash` are hashes, but the hashed content (the prompt, the trace) may be sensitive. Issuers **SHOULD** salt the hash inputs with a per-receipt nonce to prevent rainbow-table reconstruction of common prompts. The nonce **SHOULD** be stored alongside the hashed content in the Issuer Log so reconstruction is possible at audit time but not by an attacker.

### 11.8 Signature scheme

v0.1 mandates Ed25519. Future versions **MAY** introduce additional schemes via `signature_scheme` field (currently implicit). Verifiers that pre-date the new scheme **MUST** reject receipts they cannot verify (fail-closed); they **MUST NOT** silently treat unknown schemes as valid.

*Non-normative note.* The optional extension in [`pq-signatures.md`](./pq-signatures.md) lets a receipt carry a post-quantum (ML-DSA, FIPS 204) signature *in addition to* its Ed25519 signature. It does not introduce a new scheme for the `signature` member and does not change the requirement above: the Ed25519 signature stays mandatory and is computed as in §6.

## 12. Extensibility and forward compatibility

### 12.1 The `extensions` member

Forward-compatible additions to a receipt go in the top-level `extensions` object. Keys **MUST** be namespace-prefixed in the form `<namespace>.<field>` where `<namespace>` is a domain name owned by the publisher (e.g., `acme.example.workflow_id`, `mit.edu.experiment_arm`).

Verifiers:

- **MUST** preserve unknown extensions during re-serialization.
- **MUST NOT** fail verification on unrecognised extension keys.
- **MUST** include the entire extensions object in the canonical signing string per §6.1 (it is part of the receipt body).

### 12.2 New action categories

Future versions of ARP **MAY** introduce new `category` values. Verifiers operating in "strict" mode reject unknown categories; verifiers in "tolerant" mode (default for archival and viewer tools) preserve the unknown category and present it as `category=other` with the original value in `machine_payload.action_type_label`.

Implementations **SHOULD** document which mode they operate in. Issuers **SHOULD NOT** emit unknown categories without an accompanying spec PR.

### 12.3 Version negotiation

A receipt's `version` field is its self-declaration. Verifiers **MUST** check the version and apply the appropriate validation rules. v0.1 verifiers **MAY** reject `arp/0.0` (no prior versions exist) but **MUST** be prepared to coexist with future minor versions (`arp/0.2`, `arp/0.3`) that add fields without breaking v0.1 receipts.

Coexisting means that a receipt of another version is rejected as a receipt of an unimplemented version, and is never verified by the `arp/0.1` rules: a later version may add rules that the `arp/0.1` rules would silently skip. `arp/0.2` is specified in [`../0.2/spec.md`](../0.2/spec.md). It keeps this envelope and adds two authority rules. `arp/0.1` receipts stay valid and are verified by this document alone.

A major-version increment (`arp/1.0`) is reserved for breaking changes — removed required fields, changed signing scheme, changed canonicalization.

### 12.4 Published extensions

Extensions that use the carrier of §12.1 and are specified alongside this document are listed here. Each is optional. A verifier that does not implement one treats its key as any other unrecognised extension key (§12.1), and conformance to `arp/0.1` does not depend on it.

| Extension key | Purpose | Specification |
|---|---|---|
| `stellarminds.ai.hybrid_signatures` | Post-quantum signatures (ML-DSA, FIPS 204) next to the Ed25519 signature, with a verifier policy (`classical` / `auto` / `pq-required`). The wire version stays `arp/0.1`, and a receipt that carries it stays valid for every `arp/0.1` verifier. | [`pq-signatures.md`](./pq-signatures.md) |
| `stellarminds.ai.counterpart` | Links a counterparty's own receipt for an interaction to the issuer's receipt for it, by receipt hash, so each side's principal holds a record. The companion also specifies what a counterparty checks before it co-signs and the request and response two agents exchange for a co-signature. | [`cosign.md`](./cosign.md) |

## 13. Worked example

A purchase action by a member agent on behalf of a human principal:

```json
{
  "version": "arp/0.1",
  "receipt_id": "8c4a7f9a-3d1c-4b8e-9f2a-1b3c4d5e6f7a",
  "issuer_did": "did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw",
  "principal_did": "did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp",
  "issued_at": "2026-05-21T14:23:01Z",
  "action": {
    "category": "purchase",
    "human_summary": "Booked 2 tickets to The Substance at AMC Boston Common 19, Friday May 23 at 8pm, $34.50.",
    "outcome": "completed",
    "counterparty_did": "did:key:z6MkfTBd5dPYbWZRZkVz4ZBz1ymuepAQ4HEHYSF1H8quG5GL",
    "counterparty_label": "AMC Boston Common 19",
    "amount": { "currency": "USD", "cents": -3450 },
    "machine_payload": {
      "movie": "The Substance",
      "showtime": "2026-05-23T20:00:00-04:00",
      "seats": ["F12", "F13"],
      "confirmation": "AMC-7HQ29X"
    }
  },
  "authority_chain": ["dat:did:key:z6Mki...:movies-budget-grant-q2"],
  "evidence": {
    "external_refs": ["AMC-7HQ29X"],
    "prompt_lineage_hash": "sha256:9c1b2a3d4e5f6789a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3"
  },
  "jurisdiction": {
    "principal_residence": "US-MA",
    "action_locus": "US-MA",
    "applicable_regimes": ["ccpa"]
  },
  "accessibility": {
    "summary_language": "en-US",
    "complexity_level": "simple",
    "requires_review": false
  },
  "signature": "rWZ6QyTtX/Hi+x3...base64-encoded-Ed25519-signature..."
}
```

## 14. Test vectors

20+ vectors at `vectors/arp/0.1/` exercise:

- core categories (`purchase`, `message_sent`, `decision_made`, `data_shared`, `record_filed`, `attestation_issued`, `vote_cast`)
- positive: signature verifies; schema passes; hash chain links
- negative: forged signature, tampered body, wrong hash chain, oversized `human_summary`, invalid `principal_did`, missing required field, mismatched `reversal_of_receipt_id` issuer (`29`, run with the positive corpus as the originals the verifier holds), a valid signature in a non-canonical base64 spelling (`30`), an issuer key nobody holds (`31`), a `did:key` and a `receipt_id` followed by a line feed (`32`, `33`), an `issued_at` that names no instant (`34`), an `amount.cents` one beyond −(2^53 − 1) whose signature also covers its rounded neighbour (`42`)
- the edge of the number range (§6.1): `amount.cents` of exactly −(2^53 − 1) verifies (`43`)
- currencies (§4.2): `BTC` and `XAU` are rejected (`44`, `45`); an amount in yen, a currency with no minor unit, verifies (`46`)
- the Ed25519 rule (§6.3): an `R` of order 1 written by a zero nonce (`47`, which the equation alone accepts), an `R` of order 8 (`48`), an `S` with L added (`49`), an issuer key that is not a point of the curve (`50`)
- freshness (§3.3): stale and forward-dated `issued_at` (`26`, `27`) and the inclusive window edge (`28`), each carrying a `verifier_now` reference instant; vectors without `verifier_now` are verified after the fact, with no window
- forward-compat: unknown extension key (tolerant verifier accepts), unknown category (strict rejects, tolerant accepts as `other`)
- accessibility: receipts with `alt_summaries` for multiple languages, `requires_review=true`
- jurisdiction: GDPR-tagged data_shared, multi-jurisdiction data_residency

What a parser must refuse cannot be held in a vector whose receipt is already a JSON value. `vectors/arp/0.1-json/` holds receipts as JSON text (`receipt_text`) for §6.3 step 1: two members with the same name, an integer beyond the range of §6.1, and one at its edge; `conformance/arp/test_json_text.py` runs them.

The optional post-quantum signatures extension (§12.4) has its own vectors in `vectors/arp/0.1-pq-signatures/`. They are not part of the corpus above; `conformance.md` §2.1 describes them.

A conformance harness at `conformance/arp/test_arp_v01.py` executes every vector and asserts the documented expected outcome.

## 15. Reference conformance harness

A framework-agnostic conformance harness lives in this repository at `conformance/arp/test_arp_v01.py`. It executes every vector and asserts the documented expected outcome. Any runtime implementing ARP **MUST** pass it.

The suite is intentionally framework-agnostic — it loads vectors and verifies them against the JSON Schemas and Ed25519 signatures, exercising no runtime-specific code paths. A receipt implementation in any language passes the same vectors.

## 16. Relationship to the Attested Action Envelope (AAE)

*This section is non-normative.*

The Attested Action Envelope (AAE), as specified and implemented by [`sm-aae`](https://github.com/Sharathvc23/sm-aae) (AAE SPEC v0.1, working draft), records a **pre-action authorization verdict**. Before an agent acts, a policy decides, and the issuer signs a JSON object with exactly eight members:

| Member | Meaning |
|---|---|
| `agent_id` | the acting agent's identity, a free-form string |
| `action` | `{verb, resource, params}`, what the agent asked to do |
| `policy_id` | the policy entry that produced the verdict |
| `outcome` | `authorized`, `denied` or `conditional`; refusals are signed too |
| `prev_hash` | hex SHA-256 of the agent's previous signed envelope, or `null` for its first |
| `issued_at` | RFC 3339 timestamp |
| `sig` | hex Ed25519 signature over the sorted-key, compact JSON of the other seven members |
| `pubkey` | hex of the raw 32-byte Ed25519 public key |

An ARP receipt and an AAE envelope therefore record different moments. The envelope records what an agent was permitted or refused, before it acted. The receipt records what it did, for whom, and with what outcome, afterwards. They are independent formats:

| | ARP receipt | AAE envelope (sm-aae) |
|---|---|---|
| When issued | after the action | before the action |
| Signer identity | `issuer_did` (`did:key`), plus `principal_did` | `agent_id` (any string) + `pubkey` (raw hex key); no principal |
| Canonical form / signature | RFC 8785 JCS; base64 Ed25519 | sorted-key compact JSON; hex Ed25519 |
| Per-signer chain | `previous_receipt_hash` = `sha256:<hex>` over §6.4 bytes | `prev_hash` = 64-hex SHA-256 of the full signed envelope |

**What holds today.** Neither format references the other. No ARP member carries an AAE envelope or its hash, and nothing in sm-aae carries an ARP receipt. sm-aae has no envelope kinds beyond the single verdict shape, no checkpoint envelope, and no Merkle commitment. Nothing ties an envelope's `agent_id`/`pubkey` to a receipt's `issuer_did`. An issuer that keeps both records may note an envelope's hash among the receipt's free-form `evidence.external_refs` (§5). ARP verifiers do not dereference or check that string.

**Future work (not specified, not implemented).** A defined binding between the two is open (§18). Candidates include a typed `evidence` member that names an AAE envelope by hash, a rule tying an envelope's signing key to the receipt's `issuer_did`, and a checkpoint or Merkle commitment covering receipts and envelopes together. Until one is specified, ARP's own tamper-evidence is the per-issuer hash chain (§6.4), plus the checkpoint recommendation in §11.3.

## 17. Governance and stewardship

See [`governance.md`](./governance.md) for the change process, the contributor agreement, the public overview at agencyreceipts.ai, and the planned conformance program.

## 18. Open questions for v0.1 → v0.2

- **DAT formalization.** v0.1 references `authority_chain` descriptively. `arp/0.2` made the grant reference of §4.5 mandatory for high-stakes categories and left `authority_chain` and the DAT companion as they are; making DAT normative with full evaluation rules is still open.
- **Counterparty co-signing.** Mandatory for some action categories (commitment_*) or optional? Likely category-dependent.
- **Receipt revocation.** A receipt cannot be "deleted" (signatures are permanent), but a revocation receipt that supersedes a prior receipt with `outcome=reversed` is the convention. Worth a stronger explicit primitive in v0.2.
- **Multi-principal actions.** What if an agent acts on behalf of two humans (couple booking joint flight)? v0.1 mandates a single `principal_did`; v0.2 may extend.
- **Tool-invocation correlation.** `evidence.tool_invocations` is sketched; v0.2 should define a canonical join key between a tool server's audit log and an ARP receipt.
- **EU AI Act mapping.** The Act's Article 13 transparency provisions land 2027; v0.2 **SHOULD** include a normative mapping appendix showing how a complete ARP receipt satisfies each Article 13 sub-clause.
- **Selective disclosure.** v0.1 signatures cover the whole receipt, so a redacted excerpt does not verify (§10.3). A scheme that lets a holder disclose some members and keep a verifiable signature is not defined.
- **ARP ↔ AAE binding.** Whether and how a receipt names the AAE verdict that authorized its action, how the two signer identities are tied, and whether a shared checkpoint covers both (§16).

---

## Appendix A. Glossary

| Term | Definition |
|---|---|
| **Receipt** | The signed envelope defined in §3. |
| **Issuer** | The agent that signs and emits the receipt; identified by `issuer_did`. |
| **Principal** | The human (or organisation's identity-of-record) on whose behalf the action was taken; identified by `principal_did`. |
| **Counterparty** | The other party in the action (a merchant, a person, another agent). |
| **Agency Log** | The principal-controlled store of their own receipts. |
| **Issuer Log** | The agent-controlled, typically hash-chained, audit store. |
| **DAT** | Delegated Authority Token — companion spec defining the `authority_chain` semantics. |
| **JCS** | JSON Canonicalization Scheme, RFC 8785. |

## Appendix B. References

- RFC 2119 / RFC 8174 — Key words for use in RFCs.
- RFC 8785 — JSON Canonicalization Scheme.
- FIPS 204 — Module-Lattice-Based Digital Signature Standard (ML-DSA); used only by the optional extension in `pq-signatures.md`.
- RFC 3339 — Date and Time on the Internet: Timestamps.
- W3C did:key Method — the W3C did:key specification.
- BCP 47 — Tags for Identifying Languages.
- ISO 3166-1 / ISO 3166-2 — Country and subdivision codes.
- ISO 4217 — Currency codes.
- IANA Media Types — for `evidence.screenshots.mime`.
- EU AI Act, Article 13 — transparency obligations.
- GDPR Articles 5, 6, 30 — data residency and processing records.
- HIPAA §164.312(b) — audit controls.

[RFC 8785 JSON Canonicalization Scheme]: https://datatracker.ietf.org/doc/html/rfc8785
