# Composing ARP with capability tokens

ARP records what an agent did and which grant it did it under. It does not hand authority
from one agent to the next, and it does not meter it. A capability token does both. This
page says how the two fit, and which of them answers for what. It describes a pattern. It
is not normative, and this repository ships no token code. The planned component that
implements the pattern is scoped in [middleware-scope.md](middleware-scope.md).

## The two layers

```
principal ──signs──▶ ARP receipt, category authority_granted          "root grant"
                       granted_to_did: agent A
                       granted_scope: ["purchase"], grant_expires_at
                            ▲
                            │ C0 names the root grant by receipt_id and hash
agent A ──signs──▶ token C0  (amount, expiry, hops, audience, scopes)
agent A ──signs──▶ token C1  for agent B, narrower than C0            "attenuating chain"
agent B ──signs──▶ token C2  for agent C, narrower than C1
                            │
                            ▼
relying party: verifies the grant, then the chain, then enforces the limits
               and records what it did in an ARP receipt of its own
```

1. **The root is an ARP grant issued by the principal.** In `arp/0.2` nobody else can issue
   one (`spec.md` §3). It says which agent may act, in which categories, until when.
2. **Below it is a chain of tokens.** Each link narrows the one above and is signed by the
   holder of the one above. ARP does not see it: a grantee cannot pass its authority on in
   ARP (`spec.md` §6), so `granted_to_did` of the root is the only agent ARP can tie to the
   principal's grant.
3. **The relying party enforces the chain, before it acts.** Whether the amount fits, the
   token is meant for this audience, and no link widens its parent are questions for the
   party that holds the money or the data. A receipt comes after the fact.

A consequence for receipts: agent B, acting under C1, cannot issue a valid `arp/0.2`
`purchase` that names the root grant, because the grant names agent A. The holder of the
root grant issues that receipt, or the principal issues B a grant of its own. The relying
party's receipt has the same limit: the root grant names A, and not the relying party. So
the relying party names the root grant in the extension below, and uses
`granted_by_receipt_id` only for a grant made to itself.

## Where the token evidence goes in a receipt

In one entry under `extensions`, with a namespaced key. The issuer's signature and the
chain link cover it (spec 0.1 §6.1, §6.4, §12.1). A verifier that does not know the key
ignores it, so the receipt stays valid everywhere.

```json
"extensions": {
  "stellarminds.ai.authority_decision": {
    "v": 1,
    "decision": "committed",
    "root_grant_receipt_id": "a0a0a0a0-a0a0-4a0a-8a0a-a0a0a0a0a0a0",
    "root_grant_hash": "sha256:…",
    "delegation_chain_hash": "sha256:…",
    "intent_hash": "sha256:…",
    "idempotency_key": "sha256:…"
  }
}
```

| Member | What it is |
|---|---|
| `v` | The shape of this object. An integer, 1. |
| `decision`, `reason` | See [action outcomes](action-outcomes.md). |
| `root_grant_receipt_id`, `root_grant_hash` | The principal's grant, by id and chain link. An id is unique per issuer only, so the hash is what identifies it. |
| `delegation_chain_hash` | SHA-256 of the RFC 8785 form of the array of token hashes, root first. |
| `intent_hash` | SHA-256 of the RFC 8785 form of what was asked for: tool or method, audience and arguments. It ties the receipt to one request without publishing the request. |
| `idempotency_key` | The key under which a retry is recognised. |
| `resolves_receipt_hash` | On a receipt that settles an earlier `pending` one: that receipt's chain link. |

Things to know:

- **A hash is not a verdict.** These members are the issuer's claim about what it checked.
  A third party can compare them with the tokens and the request, if it is given them.
- **A hash of guessable input is not private.** Someone who can enumerate the arguments can
  find them from `intent_hash`. Include a random value in the hashed intent when that
  matters, and keep the value with the request.
- **Do not put the tokens in the receipt.** A receipt is kept and shown to others, and a
  bearer token in it can be used.
- **The key is a proposal.** Nothing in this repository writes or reads it, and it is not in
  the registry of spec 0.1 §12.4.

## Why these limits are not in `arp/0.2`

| Limit | Why not in the receipt format |
|---|---|
| **Amount, count, budget** | A total depends on every other action under the grant, some of them at the same moment elsewhere. A verifier of one receipt sees one action. Only a party that reserves from a shared balance before acting can keep a total. A cap *per action* could be checked from one receipt; see spec 0.2 §9 for a suggested shape. |
| **Lifetime (TTL)** | The root grant has `grant_expires_at`. Short lifetimes on the links below protect a token that can be replayed. A receipt is evidence and authorizes nobody to do anything again. |
| **Hops** | `arp/0.2` has no sub-delegation, so there is nothing to count. |
| **Audience** | A token is presented to somebody, and an audience stops another party from using it. A receipt is meant to be shown to anyone. |

There is also a compatibility reason. An `arp/0.2` verifier does not refuse a grant whose
`machine_payload` has a member it does not know. A limit added there today would be ignored
by every existing verifier, and the principal would believe it was enforced. A new limit
needs a new version, which old verifiers refuse (`spec.md` §2 item 2).

## What the relying party checks, in order

1. The root grant, as an ARP receipt: its signature, its issuer is the principal, it has not
   expired, and the principal has not revoked it. `verify_receipt(grant)` covers the first
   two. The principal must be one this party has a reason to accept: a grant from a key
   nobody knows proves nothing.
2. The chain: the first token is signed by the grant's `granted_to_did`, every link by the
   holder above it, and no link widens its parent.
3. The request against the last link: audience, tool, amount, lifetime.
4. The budget: reserve, then act, then commit or release.
5. Its own receipt, for every result, refusals included.

When the relying party later receives the agent's own receipt, `verify_as_relying_party`
([policy](../spec/arp/0.2/policy.md)) answers whether that receipt is one to rely on. It
does not replace steps 2 to 4.

## Sending the receipt back

Send a reference in an HTTP header and the receipt in the body, or let the caller fetch it:

```
X-Agent-Receipt: 04040404-0404-4404-8404-040404040404
```

Never put a receipt with post-quantum signatures in a header. ML-DSA-65 adds about 4.6 KB
without the public key and about 7.3 KB with it, servers and proxies commonly stop at 8 KiB
for all headers together, and base64 makes it a third larger
([`pq-signatures.md` §8](../spec/arp/0.1/pq-signatures.md)). A receipt without them is
about 0.6 KB at the smallest and can hold 1 MiB, so the reference is the better pattern for
every receipt.
