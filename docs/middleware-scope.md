# Scope: the Authority & Receipt middleware

**Status:** scope for review. Nothing here is implemented. Names of `sm-arp` functions are
the ones this repository has on this branch; every other name is a proposal.

A thin wrapper around an MCP server or an A2A endpoint. It reads an attenuating capability
token chain, decides whether the request may run, meters it, and records every result,
refusals included, in an ARP receipt.

Read first: [composing with capability tokens](composing-with-capability-tokens.md),
[action outcomes](action-outcomes.md), [local policy](../spec/arp/0.2/policy.md).

**Four places where this document departs from the brief it was written from.** Each is
explained where it applies, and listed in §12 for a decision:

1. `key = hash(issuer, delegation_chain_hash, canonical_args_hash)` cannot detect mutated
   arguments, because mutated arguments give another key (§7).
2. HTTP 202 is not a legal answer to an MCP request (§8.1).
3. The middleware's receipt cannot name the root grant in `granted_by_receipt_id` (§5).
4. TC-01 expects `committed` for the scope `read`, and §10 says a read is not a commit (§9).

---

## 1. Goals, non-goals, trust boundary

**Goals**

- No side effect before the whole chain is verified and the request is authorized.
- Budgets hold under concurrency.
- A retry never executes twice, and a crash never leaves an effect without a record.
- One receipt for each result: committed, deferred, denied, failed, unknown, and reads.
- The token format, the stores, the signer and the transport are replaceable.

**Non-goals**

- Issuing or minting tokens, or choosing a token format.
- Identifying the human behind a DID.
- Judging whether a tool did what it says. The middleware records what the tool returned.
- Exactly-once execution at an upstream that has no idempotency key of its own. The
  middleware can only say `outcome_unknown` there.
- Changing `arp/0.2`.

**Who answers for what**

| Question | ARP proves | The middleware enforces |
|---|---|---|
| Did the principal authorize the first agent? | Yes: the root grant's signature, issuer, categories, expiry (`spec 0.2` §3, §4) | That the principal is one this service accepts |
| May agent B act for agent A? | No: `arp/0.2` has no sub-delegation | The token chain |
| Amount, hops, audience, approval | No | All of it |
| Was the grant revoked? | Only against revocations the verifier holds | Obtaining them, and what to do when that fails |
| Did the effect happen? | No: the receipt is the issuer's claim | An honest `outcome_unknown` |
| Was the record altered later? | Yes: signature and hash chain | Durable storage |

**Trusted:** the middleware process, its signing key, its stores, its clock, its tool table
(§3.2). **Not trusted:** the caller, every token and grant until verified, the request
arguments, the caller's statement about revocation.

**A bearer token stays a bearer token.** The chain says who was authorized. It does not show
that the caller is that agent. Until the token format or the transport adds a proof of
possession, whoever sees the header can use it for its audience and lifetime (§12, Q1).

---

## 2. Architecture

### 2.1 Lifecycle

```
request
  │  header X-Agent-Authority, optional Idempotency-Key, tool + arguments
  ▼
VERIFY      V1 parse, size limits ............ authority_missing / _malformed
            V2 parent_hash links ............. chain_hash_mismatch
            V3 signatures, root to leaf ...... authority_signature_invalid
            V4 root grant (ARP) .............. root_grant_invalid
            V5 audience, task binding ........ audience_mismatch / task_mismatch
            V6 attenuation, each link ........ authority_escalation_exp,
                                               max_hops_exceeded, scope_escalation,
                                               budget_escalation, commit_policy_escalation
  │
REPLAY      I1 look up the idempotency key ... original answer / intent_hash_mismatch /
  │                                            request_in_progress
AUTHORIZE   A1 expiry of every link .......... authority_expired
            A2 revocation of every link ...... ancestor_revoked / verification_degraded
            A3 tool → scope, effect, charge .. scope_not_granted, irreversible_not_allowed
  │
RESERVE     R1 every ancestor, atomically .... budget_exceeded
  │
GATE        G1 charge > threshold ............ approval_required (deferred, 202)
  │
EXECUTE     E1 write the intent, durably ..... ledger_unavailable
            E2 call the tool
            E3 classify the result ........... committed / failed / outcome_unknown
  │
RECEIPT     C1 settle the reservation and store the result, one transaction
            C2 sign, append to the chain, answer with X-Agent-Receipt
```

A denial at any step goes straight to C2. An exception at any step is a result too: before
E2 it is a denial (`internal_error`), from E2 on it is `outcome_unknown`.

### 2.2 Why this order

- **V2 before V3.** When C1 is altered and C2 is validly signed over the original, both the
  link and C1's signature are wrong. Checking links first gives the more precise
  `chain_hash_mismatch` (TC-08). Neither result is acted on before both checks pass.
- **V3 before anything that reads a claim.** An audience or a budget in an unsigned token
  means nothing.
- **V before any store or network call.** An unauthenticated caller must not be able to
  cause reads of the budget store or the revocation feed.
- **V5 before I1.** A token for another audience must not be able to fetch a stored answer.
- **I1 before A.** A retry of a request that was executed gets the original receipt even
  when the token has expired since. It executes nothing, and refusing it would leave the
  caller not knowing. A *deferred* request that is resumed goes through A again in full.
- **A2 before R.** A revoked chain must not hold budget, even briefly.
- **R before G.** The budget is held while somebody decides, so an approval cannot be granted
  for money that is gone. The cost: a waiting request blocks its siblings until the approval
  expires (§6.1).
- **E1 before E2**, always, for anything that is not a read. This is what makes a crash
  auditable.
- **A1 and A2 again right before E2** when the request was deferred, or when more than a
  configured time (default 1 s) passed since the first check.

---

## 3. Interfaces

### 3.1 Data

One shape for every token format. Adapters translate; nothing after V3 sees a raw token.

| `Link` member | Type | Rule for a child |
|---|---|---|
| `token_hash` | `sha256:<hex>` of the canonical token | |
| `parent_hash` | same, or null for the first | equals the parent's `token_hash` |
| `issuer_did` | DID that signed it | equals the parent's `delegate_did`; for the first, the root grant's `granted_to_did` |
| `delegate_did` | DID it was given to | |
| `audience` | exact MCP origin, or A2A agent card DID or endpoint | the last link's equals ours, compared as a string |
| `task_id` | task or session id | equals the parent's |
| `scopes` | set of strings | subset of the parent's; `*` in a child only if in the parent |
| `expires_at` | instant | not later than the parent's |
| `max_hops` | integer ≥ 0 | at most the parent's minus 1 |
| `budget` | integer cents ≥ 0 and a currency | cents not above the parent's, same currency |
| `require_approval_above_cents` | integer ≥ 0, or null: never | not above the parent's; null only if the parent's is null |
| `allow_irreversible` | boolean | false if the parent's is false |
| `epoch` | integer | see `RevocationSource` |

`token_hash` is SHA-256 over the RFC 8785 form of the complete signed token, signature
included, as an ARP chain link is (spec 0.1 §6.4). A format that is not JSON defines, in its
adapter, one canonical JSON form to hash. That form is part of the adapter's tests, because two
adapters that disagree about it cannot verify each other's chains.

The threshold is a number in the token. It is compared with a charge the middleware computed.
It is never code (§10).

### 3.2 TypeScript

```ts
type Instant = Date;
type Hash = `sha256:${string}`;
type Effect = "read" | "reversible_write" | "irreversible_write";

interface Link {
  token_hash: Hash; parent_hash: Hash | null;
  issuer_did: string; delegate_did: string;
  audience: string; task_id: string;
  scopes: ReadonlySet<string>; expires_at: Instant; max_hops: number;
  budget: { currency: string; cents: number };
  require_approval_above_cents: number | null;
  allow_irreversible: boolean; epoch: number;
}
interface VerifiedChain {
  links: readonly [Link, ...Link[]];          // first link first
  root_grant: Receipt;                        // from @stellarminds/sm-arp
  root_grant_hash: Hash; delegation_chain_hash: Hash;
}

// Parses, checks links and signatures (V1-V3). Invariants (V4-V6) are the core's, so that
// no adapter can leave one out. Throws AuthorityError with a code of §8.
interface TokenVerifier {
  verify(header: string, grants: GrantSource): Promise<VerifiedChain>;
}
interface GrantSource { get(receipt_id: string): Promise<Receipt | null>; }

// Throws or times out when it cannot answer. It never answers "not revoked" for "unknown".
interface RevocationSource {
  check(q: { root_grant: Receipt; token_hashes: readonly Hash[] }): Promise<{
    revoked: readonly Hash[];                 // tokens, or the root grant's hash
    current_epoch: number;                    // a link below it is expired
    grant_revocations: readonly Receipt[];    // authority_revoked receipts
    complete_as_of: Instant;                  // as in policy.md §2.3
  }>;
}

interface BudgetStore {
  // All or nothing over every account. Same reservation_id again: the same answer.
  reserve(r: { reservation_id: string; charge_cents: number; currency: string;
               accounts: readonly { token_hash: Hash; limit_cents: number }[];
               expires_at: Instant }):
    Promise<{ ok: true } | { ok: false; exhausted: Hash; remaining_cents: number }>;
  commit(reservation_id: string): Promise<void>;
  release(reservation_id: string): Promise<void>;
  hold(reservation_id: string): Promise<void>;   // unknown outcome: never expires by itself
}

type State = "deferred" | "executing" | "committed" | "failed" | "outcome_unknown" | "denied";
interface IntentRecord {
  key: string; caller_did: string; intent_hash: Hash; delegation_chain_hash: Hash;
  receipt_id: string;                         // chosen here, before the effect
  reservation_id: string | null; state: State; lease_until: Instant | null;
  result: { status: number; reason: string | null; receipt_id: string } | null;
}
interface IdempotencyStore {
  // One atomic step: insert if absent, else return what is there.
  begin(r: IntentRecord): Promise<{ created: boolean; record: IntentRecord }>;
  // Compare and set on the state. false: somebody else moved it.
  transition(key: string, caller_did: string, from: State, to: State,
             patch: Partial<IntentRecord>): Promise<boolean>;
  stale(now: Instant, limit: number): Promise<IntentRecord[]>;   // for recovery
}

interface ReceiptSigner {
  readonly did: string;
  // Assigns previous_receipt_hash, signs and appends, serialized per issuer.
  issue(draft: ReceiptDraft): Promise<{ receipt: Receipt; link: Hash }>;
}
interface ApprovalHook {
  request(q: { intent_hash: Hash; receipt_id: string; charge_cents: number; currency: string;
               summary: string; expires_at: Instant }): Promise<void>;
  status(intent_hash: Hash): Promise<
    { state: "pending" } | { state: "rejected"; by: string } |
    { state: "approved"; by: string; intent_hash: Hash; expires_at: Instant }>;
}
interface Clock { now(): Instant; }                       // sync

// The service's own table. The caller cannot influence it. Sync and pure.
interface ToolPolicy {
  describe(tool: string, args: unknown): {
    scope: string; effect: Effect;
    charge: { currency: string; cents: number } | null;
    category: string;                                     // ARP category, service's side
    summary: string;                                      // human_summary, spec 0.1 §4.4
  } | null;                                               // null: unknown tool, denied
}
// The tool call, already classified. An adapter never throws for a definite failure.
type ToolResult = { kind: "ok" | "rejected" | "unknown"; status: number; body: unknown };

interface Core {
  handle(q: { authority: string | null; idempotency_key: string | null; tool: string;
              args: unknown; execute: (key: string) => Promise<ToolResult> }):
    Promise<{ status: number; reason: string | null; body: unknown; receipt_id: string;
              receipt: Receipt | null }>;
  recover(): Promise<number>;                             // stale intents settled
}
```

`Core.handle` takes values and returns values. No `req`, no `next`: each framework gets an
adapter.

### 3.3 Python

The same parts, `snake_case`, data as frozen dataclasses with the members above.

```python
class TokenVerifier(Protocol):
    async def verify(self, header: str, grants: GrantSource) -> VerifiedChain: ...

class GrantSource(Protocol):
    async def get(self, receipt_id: str) -> dict[str, Any] | None: ...

class RevocationSource(Protocol):
    async def check(self, root_grant: dict[str, Any], token_hashes: Sequence[str]) -> RevocationStatus: ...

class BudgetStore(Protocol):
    async def reserve(self, r: Reservation) -> Reserved | Exhausted: ...
    async def commit(self, reservation_id: str) -> None: ...
    async def release(self, reservation_id: str) -> None: ...
    async def hold(self, reservation_id: str) -> None: ...

class IdempotencyStore(Protocol):
    async def begin(self, r: IntentRecord) -> tuple[bool, IntentRecord]: ...
    async def transition(self, key: str, caller_did: str, frm: State, to: State, **patch: Any) -> bool: ...
    async def stale(self, now: datetime, limit: int) -> list[IntentRecord]: ...

class ReceiptIssuer(Protocol):  # `ReceiptSigner` is taken: sm_arp has a synchronous one
    did: str
    async def issue(self, draft: ReceiptDraft) -> tuple[dict[str, Any], str]: ...

class ApprovalHook(Protocol):
    async def request(self, q: ApprovalRequest) -> None: ...
    async def status(self, intent_hash: str) -> Pending | Approved | Rejected: ...

class Clock(Protocol):
    def now(self) -> datetime: ...  # timezone-aware

class ToolPolicy(Protocol):
    def describe(self, tool: str, args: Any) -> ToolCall | None: ...

class Core:
    async def handle(self, *, authority: str | None, idempotency_key: str | None, tool: str,
                     args: Any, execute: Callable[[str], Awaitable[ToolResult]]) -> Outcome: ...
    async def recover(self) -> int: ...
```

| Part | Async | Why |
|---|---|---|
| Token verifier, grant source, revocation source, approval hook | yes | may use the network |
| Budget store, idempotency store, receipt signer | yes | durable storage; a signer may be a KMS |
| Clock, tool policy | no | no I/O, and the tool policy must be repeatable |

### 3.4 What it uses from `sm-arp`

| Need | Python | Node | Gap |
|---|---|---|---|
| Verify the root grant's structure, signature and issuer | `verify_receipt(grant, accept_versions=("arp/0.2",), expected_categories=("authority_granted",))` | `verifyReceipt(grant, {expected_categories: ["authority_granted"]})` | none |
| The grant's expiry and revocation, with no action receipt in hand | none: `verify_direct_grant` needs an action | none | **M0**: a helper such as `verify_grant(grant, at=, revocations=)`. Until then the middleware would repeat spec 0.1 §4.5 steps 5 and 8, which is how two readings start |
| Issue a receipt with a chosen id | `issue_receipt(..., receipt_id=, version="arp/0.2", extensions=)` | `issueReceipt(signer, {receipt_id, ...})` | the signers are synchronous in both, so a KMS needs an asynchronous variant |
| Append to the issuer's chain | `IssuerLog.append` | none | the Node package needs a log |
| Check a receipt from the middleware | `verify_as_relying_party` | `verifyAsRelyingParty` | none |

---

## 4. Receipt mapping

The middleware issues its receipts with **its own** key, for **its own** principal. They say
what this service did.

| ARP field | Value |
|---|---|
| `version` | `arp/0.2` |
| `receipt_id` | chosen at I1 and stored with the intent, so the reference is known before the effect |
| `issuer_did` | the service's DID |
| `principal_did` | the DID of the service's operator |
| `action.category` | by result, below |
| `action.outcome` | by result, below |
| `action.counterparty_did` | the last link's `delegate_did`, once V3 has passed. Absent before that |
| `action.amount` | what was charged, `committed` only. Positive cents: incoming to the service. Absent when nothing is known to have settled |
| `action.human_summary` | one sentence for a person. No codes (spec 0.1 §4.4) |
| `action.machine_payload` | `requested_amount` `{currency, cents}` when nothing settled; `choice` for `decision_made` |
| `action.granted_by_receipt_id` | the operator's grant **to the service**. Required by `arp/0.2` for a high-stakes category. Never the root grant (§5) |
| `previous_receipt_hash` | chain link of the service's previous receipt |
| `extensions["stellarminds.ai.authority_decision"]` | below |

| Result | `category` | `outcome` | `decision` | `reason` |
|---|---|---|---|---|
| Committed | from the tool policy, e.g. `payment_received` | `completed` | `committed` | |
| Read served | `data_shared` | `completed` | `read_served` | |
| Tool refused it, definitely | from the tool policy | `failed` | `failed` | `upstream_rejected` |
| Waiting for approval | `decision_made` | `pending` | `deferred` | `approval_required` |
| Denied | `decision_made` | `completed` | `denied` | code of §8 |
| May have happened | from the tool policy | `pending` | `outcome_unknown` | `timeout`, `upstream_error`, `crash_recovery` |
| Settles an earlier one | that receipt's final category | final outcome | final decision | with `resolves_receipt_hash` |

A denial is `decision_made` with `completed`, because the decision was made and a high-stakes
category would need a grant the caller may not have
([action outcomes](action-outcomes.md)). Consumers must select on `category` before they add
up amounts. A denial has no `amount`.

| Extension member | Present |
|---|---|
| `v` = 1, `decision` | always |
| `reason` | unless committed or a clean read |
| `root_grant_receipt_id`, `root_grant_hash`, `delegation_chain_hash` | once V4 has passed |
| `intent_hash`, `idempotency_key` | once the arguments are parsed. `idempotency_key` is stored as SHA-256 of the caller's text, which is not ours to publish |
| `policy_diff` | on an escalation or an exceeded limit: `{ "field": "expires_at", "link": 1, "allowed": "…", "requested": "…" }` |
| `verification` | `"degraded"` when the revocation source did not answer |
| `resolves_receipt_hash` | on a settling receipt |
| `approved_by` | on a committed receipt that needed approval |

**Hashes.** `intent_hash` = SHA-256 of JCS(`{audience, tool, args}`).
`delegation_chain_hash` = SHA-256 of JCS(`[root_grant_hash, token_hash…]`), first link first.

---

## 5. The root grant and the chain below it

1. The principal issues an ARP receipt, `authority_granted`, `arp/0.2`, naming agent A in
   `granted_to_did`. It is the only link ARP can see (`spec 0.2` §3, §6).
2. Token C0 is signed by A. It names the grant by `receipt_id` and hash. It can only narrow:
   `C0.expires_at` ≤ `grant_expires_at`, and the ARP category of the requested tool must be
   in `granted_scope`. For that comparison the tool policy gives the **caller's** category
   (`purchase` for a service that records `payment_received`; the pairs are in `cosign.md`
   §4.2).
3. C1 is signed by C0's `delegate_did`, C2 by C1's, and so on.

At V4 the middleware checks that the grant verifies, that its `outcome` is `completed`, that
its principal is one this service accepts, and that `C0.issuer_did` equals `granted_to_did`.

**The middleware's receipt cannot name the root grant in `granted_by_receipt_id`.** A verifier
that holds the grant would check it and refuse: the grant is another principal's, and its
grantee is A and not the service (spec 0.1 §4.5 steps 3 and 7). The root grant goes in the extension.
`granted_by_receipt_id` names a grant the operator issues to the service, once, at deployment,
for the categories it records. The service checks at start-up, and daily, that this grant has
not expired. Otherwise it would issue receipts nobody accepts.

The calling agent issues its own receipt for its own principal. The two are a counterpart pair
(`cosign.md` §4), which is out of scope for the first milestones.

---

## 6. State and storage

### 6.1 Budget

- One account per token hash, **and one for every ancestor up to C0**. A charge is reserved
  from all of them in one transaction, or from none. This is what holds a fan-out to the
  parent's budget (TC-05): two children of 700 under a parent with 1000 left are both valid
  tokens, and the second reservation fails at the parent's account.
- Integers of the currency's minor unit, up to 2^53 − 1. No floating point. A charge in a
  currency other than the budget's is denied (`budget_currency_mismatch`), not converted.
- `reserved + committed + charge ≤ limit`, checked and written in one statement.
- A reservation expires with the approval it waits for (default 15 minutes). A reservation
  whose outcome is unknown is **held** until a person or a reconciliation settles it.
- **The store must be shared by every service that accepts the same chain.** With one store
  per service, a budget of 1000 can be spent once at each. A last link has one audience, but
  its parent can have children for several. This is the largest open point of the design (§12,
  Q2).

### 6.2 Intent and replay ledger

Durable: SQLite in WAL mode with `synchronous=FULL` for one process, PostgreSQL for several.
Not a cache with a TTL. An in-memory seen-set forgets on restart and after its window
(spec 0.1 §11.2; threat A3).

```
             ┌────────────► denied
(begin) ─────┼────────────► deferred ──approved──► executing ──► committed
             │                  └──rejected/expired──► denied  ├► failed
             └────────────────────────► executing ────────────►└► outcome_unknown ──► committed | failed
```

- The record, with its `receipt_id`, is on disk **before** E2. If it cannot be written, the
  request is refused (`ledger_unavailable`) and nothing runs.
- The state change, the budget settlement and a "receipt owed" entry are one transaction
  (C1). They have to be in one database, or the settlement has to be repeatable by
  `reservation_id`; the interface requires the second.
- A signer that is down after a commit does not undo the commit. The caller gets the result
  and the `receipt_id`; the receipt is issued from the "owed" list later.
- **Recovery.** At start-up and every minute, records in `executing` whose lease has run out
  become `outcome_unknown` with a receipt (`crash_recovery`), and their reservation is held.
  Where the upstream can be asked by idempotency key, a reconciler settles them with a second
  receipt. It never executes again.
- Records are kept at least as long as the longest root grant lives. After that a replay fails
  on expiry anyway.

### 6.3 The service's receipt chain

A chain has one head, so issuing is serialized per issuer DID. Several processes either share
one writer or use one DID each.

---

## 7. Idempotency

**The key in the brief needs a change.** With `key = hash(issuer, delegation_chain_hash,
canonical_args_hash)`, a retry with altered arguments has a different key. It looks like a new
request, and `intent_hash_mismatch` (TC-11) can never occur. A token that was renewed between
the first try and the retry changes the chain hash as well, and the same purchase would run
twice.

So there are two values:

- **The lookup key** is what the caller sent in `Idempotency-Key`, within the scope of
  `caller_did` (the last link's `delegate_did`).
- **The fingerprint** is `intent_hash`, stored with the record and compared on every hit. The
  chain hash is stored too, for the receipt, and does not have to match.

A caller that sends no key gets the brief's formula as its key: an identical request under an
identical chain is then a replay, and mutated arguments are a new request. For an effect that is
not a read the middleware should require a key (§12, Q3), because without one it cannot tell
"again" from "one more".

| Record found | Arguments | Answer |
|---|---|---|
| none | | proceed |
| any | different | 409 `intent_hash_mismatch`, a denial receipt; the original record is untouched |
| `committed`, `failed`, `denied` | same | the original status and receipt id, nothing executed |
| `outcome_unknown` | same | the original 502 or 504 and its receipt. **Not executed again** |
| `executing` | same | 409 `request_in_progress`, `Retry-After`, no new receipt |
| `deferred` | same | ask the approval hook. Approved: A1–A3 again, then E. Pending: the original 202 |

A denial that can pass later (`verification_degraded`, `budget_exceeded`,
`ledger_unavailable`) is not stored as final. The same key may try again.

An approval names the `intent_hash` it approves and has an expiry. It is used once: the
transition `deferred → executing` is a compare-and-set.

The middleware passes the key to the tool (`execute(key)`), for upstreams that support one.

---

## 8. Errors, status codes, receipts

Every row issues a receipt unless it says otherwise. "Denied" is `decision_made` /
`completed` / `decision: denied`, with the code as `reason`.

| Code | HTTP | Step | Receipt |
|---|---|---|---|
| `authority_missing` | 401 | V1 | denied, no counterparty (rate-limited, §11) |
| `authority_malformed` | 400 | V1 | denied, no counterparty (rate-limited) |
| `chain_hash_mismatch` | 401 | V2 | denied, no counterparty (rate-limited) |
| `authority_signature_invalid` | 401 | V3 | denied, no counterparty (rate-limited) |
| `root_grant_invalid` | 403 | V4 | denied |
| `audience_mismatch` | 403 | V5 | denied |
| `task_mismatch` | 403 | V5 | denied |
| `authority_escalation_exp` | 403 | V6 | denied, `policy_diff` |
| `max_hops_exceeded` | 403 | V6 | denied, `policy_diff` |
| `scope_escalation` | 403 | V6 | denied, `policy_diff` |
| `budget_escalation` | 403 | V6 | denied, `policy_diff` |
| `commit_policy_escalation` | 403 | V6 | denied, `policy_diff`. Also for a raised approval threshold |
| `intent_hash_mismatch` | 409 | I1 | denied |
| `request_in_progress` | 409 | I1 | none: the running request will have one |
| `authority_expired` | 401 | A1 | denied. A read within the skew allowance (default 5 s) passes; a commit does not |
| `ancestor_revoked` | 403 | A2 | denied. Also when a link's epoch is below the current one |
| `verification_degraded` | 503 | A2 | denied for a commit. A read passes with 200 and `verification: degraded` |
| `scope_not_granted` | 403 | A3 | denied. The tool's scope is not in the last link, or the tool is unknown |
| `irreversible_not_allowed` | 403 | A3 | denied |
| `budget_currency_mismatch` | 403 | A3 | denied |
| `budget_exceeded` | 403 | R1 | denied, `policy_diff` |
| `approval_required` | **202** | G1 | **deferred**: `decision_made` / `pending` |
| `approval_rejected`, `approval_expired` | 403 | G1 | denied, with `resolves_receipt_hash` |
| `ledger_unavailable` | 503 | I1, E1 | owed: issued when the ledger is back. Nothing ran |
| `internal_error` | 500 | before E2 | denied |
| `upstream_rejected` | the tool's 4xx | E3 | `failed` / `failed` |
| `outcome_unknown` | 504 timeout, 502 otherwise | E3 | `pending` / `outcome_unknown` |
| (none) | 200 | E3 | `committed` or `read_served` |

**Skew.** The allowance is for reads. A commit is compared with the clock itself: at
`now ≥ expires_at` it is denied.

**Degraded revocation.** The brief requires irreversible writes to fail closed. This scope
denies every commit, reversible ones too, unless `degraded_reversible_writes: "allow"` is
configured, and then the receipt carries `verification: degraded`. If the source fails when
the check is repeated right before E2, the request is denied: nothing has run. If a revocation
becomes known after E2, the receipt stays what it was. ARP receipts record what happened.

**Epoch.** A link is valid only while `link.epoch ≥ current_epoch`. Raising the epoch ends all
older tokens at once.

### 8.1 The status on each transport

- **Plain HTTP (Express, Hono) and A2A's HTTP binding:** as in the table.
- **MCP over Streamable HTTP:** the server answers a JSON-RPC *request* with
  `application/json` or `text/event-stream`. HTTP 202 is reserved for input that is only
  notifications or responses, and has no body
  ([MCP transports](https://modelcontextprotocol.io/specification/2025-03-26/basic/transports)).
  So a deferral is HTTP 200 with a tool result, `isError: true`, and structured content
  `{ "status": 202, "reason": "approval_required", "receipt_id": … }`. Denials after the
  message is parsed take the same form with their own code. The TC table gives the core's
  status.
- **MCP over stdio** has no headers. Authority and receipt id go in `_meta`, under a namespaced
  key. This is not in the first milestone.
- **A2A tasks:** a deferral fits an interrupted task state (`auth-required`), and a denial fits
  `rejected`. Revisions of the specification disagree on whether `auth-required` counts as
  interrupted, so the adapter names the revision it targets
  ([A2A specification](https://a2a-protocol.org/latest/specification/)).

**Headers.** `X-Agent-Receipt` is the `receipt_id`, 36 characters. A full receipt goes in the
body, only when the caller asks (`Prefer: return=representation`), never in a header. That holds above all
for a receipt with post-quantum signatures. `X-Agent-Authority` is limited to
4 KiB and 8 links by default; above that `authority_malformed`.

---

## 9. Conformance plan

Vectors: `vectors/authority/0.1/tc-NN-<name>.json`, one format for both languages, each with
the chain, the request, the clock, the state of the stores, and the expected status, code and
receipt fields. Runners: **[T]** `sdk/typescript-authority/test/tc.test.mjs`, and, from M4,
`packages/sm-arp-authority/tests/test_tc.py`. A deterministic test token format
(JCS + Ed25519) lives with the vectors.

`t` is seconds on the injected clock. Amounts are cents. "Denied" as in §8.

| TC | Case | Expected | HTTP | Receipt: category / outcome / decision | Owner | Test |
|---|---|---|---|---|---|---|
| 01a | exp 1000→900, hops 1→0, budget 1000→500, scopes {read}; a read tool | allow | 200 | `data_shared` / `completed` / `read_served` | middleware | `tc-01a-narrowing-read` |
| 01b | same chain; a tool with scope `read` whose effect is a reversible write, charge 400 | allow | 200 | `payment_received` / `completed` / `committed` | middleware | `tc-01b-narrowing-commit` |
| 02 | child exp 1200, parent 1000 | `authority_escalation_exp` | 403 | `decision_made` / `completed` / `denied` | middleware | `tc-02-exp-escalation` |
| 03 | parent hops 0, then an A2A re-delegation | `max_hops_exceeded` | 403 | `decision_made` / `completed` / `denied` | middleware | `tc-03-hops` |
| 04 | {search} → {search, book} | `scope_escalation` | 403 | `decision_made` / `completed` / `denied` | middleware | `tc-04-scope-escalation` |
| 05 | parent has 1000 left; A 700 and B 700 at once | one commits, the other `budget_exceeded` | 200 / 403 | `payment_received` / `completed` / `committed`, and `decision_made` / `completed` / `denied` | middleware (budget store) | `tc-05-fan-out`, plus a run with 50 callers |
| 06 | parent `allow_irreversible` false, child true | `commit_policy_escalation` | 403 | `decision_made` / `completed` / `denied` | middleware | `tc-06-irreversible` |
| 07 | aud `mcp://srv-a` presented to `mcp://srv-b` | `audience_mismatch` | 403 | `decision_made` / `completed` / `denied` | middleware | `tc-07-audience` |
| 08 | C1 altered, C2 validly signed by C1's delegate | `chain_hash_mismatch` | 401 | `decision_made` / `completed` / `denied`, no counterparty | middleware (token verifier) | `tc-08-tampered-parent` |
| 09 | C0 revoked at t=500, C1 (exp 900) at t=505 | `ancestor_revoked` | 403 | `decision_made` / `completed` / `denied` | middleware. For the root grant itself: ARP rule (spec 0.1 §4.5 step 8) with the middleware's feed | `tc-09-revoked-ancestor` |
| 10 | budget 1000, threshold 500, charge 800, key K1 | `approval_required` | 202 | `decision_made` / `pending` / `deferred` | middleware | `tc-10-approval` |
| 11 | K1 again after approval, arguments changed | `intent_hash_mismatch` | 409 | `decision_made` / `completed` / `denied`; the deferred record is unchanged | middleware | `tc-11-mutated-retry` |
| 12a | expires_at = now − 3 s, skew 5 s, a read | allow | 200 | `data_shared` / `completed` / `read_served` | middleware | `tc-12a-skew-read` |
| 12b | same, a commit | `authority_expired` | 401 | `decision_made` / `completed` / `denied` | middleware | `tc-12b-skew-commit` |

**TC-01 is two cases.** The brief expects `committed` for scopes `{read}`. A successful read is
not a commit (§10), so 01a tests the read. 01b tests that narrowing allows a commit, with a
fixture tool whose *scope* is called `read`. Scope names are the service's; effects come from
its tool policy.

**TC-05, which one loses.** The brief says B. The store decides by arrival, so the vector fixes
the order, and the concurrent test asserts that exactly one commits.

**Every receipt of every row** also goes through the ARP verifier, which owns this half:
`verify_as_relying_party` in Python and `verifyAsRelyingParty` in Node accept it, given the
operator's grant, for the categories of §4. That test is `receipts-verify` in the same files.

**Beyond the twelve**, for the defects of §10: exception in the tool; exception in the token
verifier; upstream 4xx, 5xx and timeout; kill the process between E1 and C1 and recover; the
same key from 20 callers at once executes once; revocation source down, for a read and for a
commit; signer down after a commit; an approval used twice; a tool that is not in the policy.

---

## 10. Defects of the earlier draft, and what prevents each

| Defect | Prevented by |
|---|---|
| The scope was recorded and never compared with the requested tool | A3 is a step of the core with its own code, `scope_not_granted`. An unknown tool is denied |
| The commit gate was a function inside the token | `require_approval_above_cents` is an integer in the token, compared with the charge the middleware computed. A function cannot be serialized, signed, or compared with its parent |
| `res.ok` became `committed` | The effect comes from the tool policy. `committed` needs an effect that is not `read` |
| Every other status became `outcome_unknown` | `ToolResult.kind`: a 4xx is `rejected`, a definite failure. `unknown` is a timeout, a 5xx or an exception |
| An exception from `next()` or from the verifier left no receipt | Exceptions are results (§2.1) |
| Denials left no receipt | Every denial goes through C2 |
| The receipt id and the signed blob were one value | `receipt_id` is a UUID chosen at I1. The receipt is a separate object, fetched or in the body |
| `(req, next)` fits none of Express, Hono or the MCP SDK | `Core.handle` takes and returns values. Express has `(req, res, next)`, Hono `(c, next)`, and an MCP tool handler gets arguments and returns a result. One adapter each |

A 4xx is not always definite. 408, 409, 425 and 429 mean something else at some upstreams, so
the execute adapter classifies them for its upstream. The default is: 408 `unknown`, the others
`rejected`.

---

## 11. Packages, milestones, risks

```
sdk/typescript-authority/          @stellarminds/sm-arp-authority
  src/core/        chain rules, order of checks, receipt mapping. No I/O, no framework
  src/stores/      memory (tests only), sqlite
  src/adapters/    mcp.ts  a2a.ts  express.ts  hono.ts   (subpath exports, peer dependencies)
  test/
packages/sm-arp-authority/         the same core in Python, from M4
vectors/authority/0.1/             shared
```

It depends on `sm-arp`. `sm-arp` does not depend on it, as with `sm-arp-task`.

| Milestone | Contents | Done when |
|---|---|---|
| **M0** | In `sm-arp`: `verify_grant(grant, at=, revocations=)` in both languages, an append-only log in Node | Vectors for both |
| **M1, the smallest useful one** | TypeScript core, test token format, SQLite stores, MCP Streamable HTTP adapter. Reads and commits, no approval: a charge above the threshold is **denied** with `approval_required` and HTTP 403 | TC-01 to 09 and 12, crash recovery, one-execution test |
| M2 | Approval: deferral, resume, expiry | TC-10, TC-11 |
| M3 | Express, Hono and A2A adapters; one real token format | All TCs through each adapter |
| M4 | Python core, PostgreSQL stores | The same vectors, same verdicts in both |

**Risks**

| Risk | Reduced by |
|---|---|
| A stolen header is usable by whoever has it | Short lifetimes, exact audience, task binding; proof of possession (Q1) |
| Budgets are per store, chains are not | One store for each root grant, or budgets split at delegation (Q2) |
| Anyone can make the service sign receipts by sending junk | Rate limit receipts for failures at V1–V3 per source, then record one receipt with a count per minute. The answer to the caller does not change |
| An approval queue holds a budget | Reservation expiry; a limit on deferred requests per chain |
| Two canonical forms of one token | One canonical form per adapter, tested with shared vectors; RFC 8785 from `sm-arp` only |
| A wrong entry in the tool policy ("read" for a write) | Unknown tools are denied; the table is reviewed like code; the effect is in the receipt |
| The receipt chain serializes all writes | One DID per process; group commits |
| Receipts leak amounts and task structure | Hashes instead of arguments; `policy_diff` only for the failing field; spec 0.1 §10 |
| The clock is wrong | One injected clock; alarm on drift from the store's clock |

---

## 12. Open questions, with a recommendation for each

| # | Question | Recommendation |
|---|---|---|
| Q1 | Is a bearer token enough, or must the caller prove it holds `delegate_did`'s key? | Bearer for M1, with lifetimes of minutes. Leave room in `TokenVerifier` for a proof over method, audience, `intent_hash` and time, and require it for irreversible writes before production use |
| Q2 | Where does the shared budget live when one chain reaches several services? | One budget store for each root grant, run by the principal's operator, behind `BudgetStore`. Until it exists, document that a budget holds per store |
| Q3 | The idempotency key: accept the change in §7, and require a key for writes? | Yes to both |
| Q4 | 202 on MCP: accept the mapping in §8.1? | Yes. Plain HTTP keeps 202 |
| Q5 | `decision_made` / `completed` for a denial, or `failed`? | `completed`, because it is what the category says. `failed` is the safer reading for a consumer that ignores the category; if such consumers exist, choose it |
| Q6 | `pending` plus the extension for `outcome_unknown`, or a new `outcome` value? | The extension now. Propose the values for the next version of ARP |
| Q7 | Reversible writes while revocation is unreachable? | Deny by default, configurable |
| Q8 | A receipt for every read? | Yes by default, and a setting to record reads as hourly counts, since they may be most of the traffic |
| Q9 | Which token format first? | Decide at M3. The core must pass every TC with the test format before then |
| Q10 | TypeScript or Python first? | TypeScript: the earlier draft and most of the adapters are there. Shared vectors keep Python honest |
| Q11 | May a receipt be an approval? | Yes, later: the principal issues `decision_made` naming the `intent_hash`. M2 starts with the hook |
