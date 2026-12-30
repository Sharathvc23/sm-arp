# sm-arp — Agency Receipt Protocol

The portable, cryptographically signed receipt format AI agents emit when
they act on behalf of humans. Runtime-agnostic, vendor-neutral, MIT-licensed.

A receipt records what an agent did, for which principal and, under `arp/0.2`,
the grant it relied on. Receipts are signed with Ed25519, chain by hash and
verify offline.

## Status

- [Portable Evidence, Local Trust](https://datatracker.ietf.org/doc/draft-chandra-portable-evidence-local-trust/) — related IETF Internet-Draft that cites ARP receipts and the verifiable reputation module.
- **[WHITEPAPER.md](./WHITEPAPER.md)** — motivation, design choices, and how ARP fits the portfolio.
- **[spec/arp/0.1/spec.md](./spec/arp/0.1/spec.md)** — the canonical normative document (RFC-style).
- **[spec/arp/0.2/spec.md](./spec/arp/0.2/spec.md)** — `arp/0.2`: the same receipt, with two rules about authority that a verifier must apply. `arp/0.1` receipts stay valid.
- **[spec/arp/0.1/pq-signatures.md](./spec/arp/0.1/pq-signatures.md)** — optional extension: a post-quantum (ML-DSA, FIPS 204) signature next to the Ed25519 one. The wire version stays `arp/0.1`.
- **[THREATMODEL.md](./THREATMODEL.md)** — what a receipt does and does not prove, threats A1–A11, the delegation/transparency trust-rung roadmap, and a verifier checklist.

## Task receipts are a separate package

Task acceptance, evaluator attestations and task status are built on these receipts in
a separate package, `sm-arp-task` (Python) and `@stellarminds/sm-arp-task` (Node). It
depends on `sm-arp`; `sm-arp` does not depend on it. See
[`packages/sm-arp-task`](packages/sm-arp-task/README.md).

## Use it as a library

The Python library `sm_arp` provides the base build/sign/verify/store API below.
Its runtime dependencies are declared in `pyproject.toml`. The Node SDK,
`@stellarminds/sm-arp` in [`sdk/typescript`](sdk/typescript), issues, verifies and
witnesses `arp/0.2` receipts; it does not support `arp/0.1`, reversals or
post-quantum signatures.

```python
from sm_arp import Identity, build_action, issue_receipt, verify_receipt, IssuerLog

me = Identity.generate()
r = issue_receipt(
    me,
    principal_did=me.did,
    action=build_action(category="data_shared", human_summary="shared my calendar"),
)
assert verify_receipt(r).ok  # structure (§3) → issuer signature (§6.3); nothing else by default
IssuerLog("log.sqlite").append(r)  # SQLite Issuer Log; refuses rewrites, forks and gaps
```

`verify_receipt(r)` checks structure and issuer signature. Mandatory `arp/0.2`
authority rules also apply: a high-stakes action is rejected without its grant.
Additional checks require caller-supplied context:

```python
from datetime import UTC, datetime

verify_receipt(r, now=datetime.now(UTC))         # + freshness (§3.3): issued_at within ±300 s
                                                 #   of now (max_skew_seconds= to change it)
verify_receipt(r, originals=held)                # + reversal issuer (§4.2): held = {receipt_id:
                                                 #   receipt} of the receipts you hold
grants = {grant["receipt_id"]: grant}            # the authority_granted receipts you trust
verify_receipt(r, grants=grants)                 # + authority chain (§4.5): the grant is signed
                                                 #   by its own principal, names this agent as
                                                 #   grantee, covers the category, has not expired
verify_receipt(r, grants=grants,                 # + grants signed by someone else for a principal
               trusted_grant_issuers=[op_did])   #   count only from issuers you list here
verify_receipt(r, grants=grants, revocations=revs)  # + revocation (§4.5 step 8): revs = the
                                                 #   authority_revoked receipts you hold
verify_receipt(r2, prior=r1, check_chain=True)   # + hash chain (§6.4); prior=None for genesis
verify_receipt(r, mode="tolerant")               # accept unknown categories / top-level members
```

Pass `now` when you accept a receipt as a live event. Leave it out when you re-verify an
old receipt for audit: every receipt eventually falls outside a window around the
current time, so the spec applies the window only at live acceptance. You can also pass
an instant you have independent evidence for, such as when your log first recorded the
receipt.
`mode` is `"strict"` (default) or `"tolerant"`; anything else raises `ValueError`.

In both modes the structure stage checks the format of every identifier: `receipt_id`,
the DIDs, `issued_at` (which must also name a real instant), `previous_receipt_hash`
and the action's receipt references. Each must match as a whole, so an id followed by
a line feed is rejected.

The structure stage also checks the shape of every other member, as the JSON Schemas
in `schema/arp/0.1/` give it: `action` (no member the schema does not define, `amount`
as a currency code and a whole number of cents, the `machine_payload` a category
requires), `authority_chain`, `evidence`, `jurisdiction`, `accessibility` and
`extensions`. A receipt the schemas reject is rejected by `verify_receipt`, in both
modes. Tolerant mode forgives two things only: a top-level member and a category this
version does not know. `issue_receipt` raises `ValueError` rather than sign a receipt
the structure stage would reject.

To record where an action happened, or to annotate a receipt for assistive tooling,
pass the §8 and §9 objects to `issue_receipt`; both are signed with the rest:

```python
r = issue_receipt(
    me,
    principal_did=me.did,
    action=build_action(category="data_shared", human_summary="shared my calendar"),
    jurisdiction={"principal_residence": "US-CA", "action_locus": "DE-BY",
                  "data_residency": ["DE"], "applicable_regimes": ["gdpr"]},
    accessibility={"summary_language": "en",
                   "alt_summaries": [{"lang": "de", "summary": "Kalender geteilt"}]},
)
```

The receipt logs are append-only. `IssuerLog` (an issuer's own log) refuses a receipt
that rewrites one it holds, forks the chain, or does not extend the issuer's current
head. `AgencyLog` (a principal's log, which holds partial chains) refuses rewrites and
forks. Re-appending an identical receipt is a no-op, and a copy that only adds witness
co-signatures updates the stored one. Refusals raise `AppendRefused` (a `ValueError`)
with a `.reason`. `append` does not verify signatures, so verify before you append.
`verify_direct_grant(action, grant, at=...)` is the stricter, fully authenticated
single-grant check (see below). Witness co-signatures in `evidence.witness_signatures`
are **detached evidence** (spec §5.1): appending one after issuance leaves the issuer
signature and the chain link intact — `sm_arp.vrp.cosign_receipt` / `is_corroborated`
read and write them.

`sm_arp`'s verifier is tested against the canonical 50-vector corpus, and the 36
`arp/0.2` vectors, and asserted to reach the conformance harness's verdict on every
vector, so the library and the harness cannot disagree on any vector. Beyond the
vectors, `sm_arp/tests/test_schema_shape.py` gives 10,000 randomly altered, validly
signed receipts to the library and to the JSON Schemas and requires the same answer
on each.

### `arp/0.2`: a purchase carries the grant it was made under

In `arp/0.1` a receipt for a payment verifies whether or not anyone authorised the
agent to pay. `arp/0.2` ([`spec/arp/0.2/spec.md`](./spec/arp/0.2/spec.md)) is the same
receipt with two rules a verifier applies:

1. A receipt that grants or revokes authority is issued by its principal.
2. A receipt for a `purchase`, `payment_sent`, `payment_received` or
   `commitment_entered` names its grant, and the verifier must hold that grant and
   find it valid. Without the grant the receipt is rejected.

```python
from sm_arp import build_action, issue_receipt, verify_receipt

# The principal authorises the agent. The principal's own key signs this.
grant = issue_receipt(
    human, principal_did=human.did, version="arp/0.2",
    action=build_action(
        category="authority_granted", human_summary="My agent may buy books for me.",
        machine_payload={"granted_to_did": agent.did, "granted_scope": ["purchase"],
                         "grant_expires_at": "2027-01-01T00:00:00Z"}))

# The agent acts, and names the grant.
purchase = issue_receipt(
    agent, principal_did=human.did, version="arp/0.2",
    action=build_action(category="purchase", human_summary="Bought a paperback, $23.99.",
                        amount_cents=-2399, granted_by_receipt_id=grant["receipt_id"]))

verify_receipt(purchase).ok                                           # False: no grant held
verify_receipt(purchase, grants={grant["receipt_id"]: grant}).ok      # True
verify_receipt(purchase, grants={...}, revocations=[...])             # and not revoked
```

- **The rules do not apply to `arp/0.1`.** `issue_receipt` still writes `arp/0.1` unless
  you pass `version="arp/0.2"`, and an `arp/0.1` purchase still verifies without a grant.
- **The issuer chooses the version, and the category.** An agent with no grant can
  still issue its purchase as `arp/0.1`, or as an `arp/0.2` receipt in a category the
  rule does not list (`other`, `subscription_changed`). Both verify. If you rely on the
  rules above, accept only `arp/0.2` where you need them,
  `verify_receipt(r, accept_versions=("arp/0.2",), grants=...)`, verify in strict mode
  (the default), and check that `r["action"]["category"]` is the category you are
  about to act on: `expected_categories=("purchase",)`.
- **The grant can travel with the receipt.** `cosign_request(receipt, grants=[grant])`
  sends it to the counterparty, which checks it like any grant: it counts only if the
  principal signed it. Whether a grant was revoked is never taken from the sender;
  pass the revocations you hold as `revocations=`. A co-signer that wants only grants
  it already holds to count passes `accept_carried_grants=False`.
- **What it does not show.** Who the principal is, that a grant was not revoked when
  you hold no revocations, that the grant existed when the action was taken (the two
  dates are not compared), and limits on amount (a grant lists categories). See
  `spec/arp/0.2/spec.md` §6.

### Before you act on a receipt: the strict preset

`verify_receipt` skips every check whose context you do not give it, and says so only in
its documentation. If you are about to act on a receipt, use `verify_as_relying_party`. It
runs all of them and refuses when something is missing:

```python
from datetime import datetime, timezone
from sm_arp import verify_as_relying_party

now = datetime.now(timezone.utc)
res = verify_as_relying_party(
    purchase, now=now,
    expected_categories=["purchase"],            # what you are about to act on
    grants={grant["receipt_id"]: grant},
    revocations=revs,                            # [] says "none"; None says "not looked up"
    revocations_complete_as_of=asked_the_feed,   # your statement: no earlier one is missing
    expect_genesis=True)                         # or prior=<the issuer's previous receipt>
res.ok, res.stage, res.policy_reason
```

It accepts `arp/0.2` in strict mode only. It also refuses a reversal whose original you do
not hold, a grant whose DAT nobody evaluated, and a predecessor that is not this issuer's
own signed receipt. The parts are separate options of `verify_receipt`, all off by default:

| Option | Refuses |
|---|---|
| `expected_categories=[...]` | a category you did not name (use it with `accept_versions`) |
| `require_grant_precedes_action=True` | an action dated before its grant. Both dates are their issuers' own claims, so this finds mistakes and not a careful liar |
| `require_revocation_evidence=True` | an action under a grant, unless you pass `revocations` and `revocations_complete_as_of` |

A refusal by one of these has `stage == "policy"`. It means "not one I act on", not
"invalid". ARP does not define how you obtain revocations or learn that you have them all.
The preset does not detect replays and does not limit amounts: see
[`spec/arp/0.2/policy.md`](./spec/arp/0.2/policy.md) and
[composing with capability tokens](./docs/composing-with-capability-tokens.md).

### Two agents: co-signing and the counterparty's own receipt (optional)

When an action involves another agent, that agent (the counterparty) can co-sign the
receipt. `sm_arp.cosign` is the counterparty's half, specified in
`spec/arp/0.1/cosign.md`.

```python
from sm_arp import (ReceiptLog, answer_cosign_request, apply_cosign_response,
                    cosign_request, issue_counterpart, verify_counterpart)

# Alice's agent issued `receipt`, naming Bob's agent as counterparty_did.
request = cosign_request(receipt)                      # send this to Bob's agent

# Bob's agent. confirm() is Bob's own knowledge of what happened: True co-signs,
# False declines, None means "not yet" (the answer is then "pending").
response = answer_cosign_request(
    request, bob,
    confirm=lambda r: payment_arrived(r),
    log=ReceiptLog("bob-cosigned.sqlite"),            # what Bob co-signed, kept
    counterpart=lambda r: issue_counterpart(           # optional: Bob's own receipt
        bob, r, principal_did=bobs_human, action=bobs_side_of_it),
)

# Alice's agent. Only a co-signature that verifies under Bob's key is attached.
outcome = apply_cosign_response(receipt, response)
outcome.status        # "cosigned" | "pending" | "refused" | "invalid_response"
outcome.counterpart   # Bob's receipt, if it was sent and verify_counterpart accepts it
```

- **The co-signer checks first.** `witness_receipt` (which `answer_cosign_request`
  calls) verifies the receipt, refuses one that does not name the signer as
  counterparty, asks `confirm`, stores the receipt with the co-signature in `log`, and
  only then returns it. It refuses a second version of a receipt it has already seen.
  `confirm` is required: a signature that verifies shows who wrote a receipt, not that
  it is true. Pass a `log`: without one the co-signer cannot notice a second version
  or answer a retry from its record.
- **Hostile input is refused, not raised on.** Requests come from agents you do not
  trust. A receipt that is nested too deep, has the wrong types, or cannot take a
  co-signature gets `invalid_receipt`. A replayed request gets the co-signature
  already given and makes the counterparty sign nothing new.
- **Not at the same time.** A co-signature is detached evidence, so it can be added
  whenever it arrives. `pending` means "ask again later", and asking again is safe:
  the answer for a receipt already co-signed comes from the log.
- **Nothing is trusted from the transport.** The request and response are plain JSON
  objects. A forged response cannot add a co-signature; it can only leave the receipt
  without one, and a receipt without one is still valid.
- **The counterparty's own receipt.** `issue_counterpart` issues Bob's receipt for
  Bob's human, with `extensions["stellarminds.ai.counterpart"]` pointing at Alice's
  receipt by `receipt_hash`. `verify_counterpart(counterpart, original)` checks that the
  two mirror each other: parties, categories, and amounts that add up to zero. A
  verifier that ignores the extension accepts the receipt as before.
- **Reputation.** A pair records one interaction, so it counts once. The scoring method
  `sm-rep/0.3` (`sm_arp.vrp.SCORING_METHOD_V3`, opt-in) applies that: a receipt that
  carries the counterpart link earns no weight and adds no edge to the collusion graph.
  It also scores a receipt only in the ledger of its own issuer or principal. `sm-rep/0.1`
  and `sm-rep/0.2` are unchanged and do neither, so do not put counterpart receipts, or
  receipts that are not the subject's, in a ledger scored with them.

### Post-quantum signatures (optional)

Receipts are long-lived, and an Ed25519 signature would not survive a large quantum
computer. A receipt can carry a second signature, ML-DSA (FIPS 204), next to the
Ed25519 one. Nothing is replaced: the wire version stays `arp/0.1`, identities stay
Ed25519 `did:key` values, and a receipt with the extra signature is still a valid
receipt for every existing verifier. The full rules are in
[`spec/arp/0.1/pq-signatures.md`](./spec/arp/0.1/pq-signatures.md).

It needs the optional `pq` extra, which installs the `sm-signing` package (0.3.1 or
later) from PyPI:

```bash
pip install 'sm-arp[pq]'
```

```python
from sm_signing import SigAlg, generate_secret, load_signer

# An ML-DSA-65 key. The secret is a 32-byte seed; store it like any signing key.
pq = load_signer(SigAlg.ML_DSA_65, generate_secret(SigAlg.ML_DSA_65))

r = issue_receipt(me, principal_did=me.did, action=action, pq_signer=pq)
r["extensions"]["stellarminds.ai.hybrid_signatures"]
# {"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": "sha256:…", "sig": "…", "pub": "z…"}]}

res = verify_receipt(r)                      # pq_policy="auto" is the default
res.ok, res.classical_ok, res.pq_status      # True, True, "verified"
res.pq_key_source                            # "inline": only the receipt vouches for the key
res.pq_verified                              # None: no key you trust signed it

verify_receipt(r, pq_policy="classical")     # ignore it: what a pre-0.5 verifier does

# Require it. The verifier must already trust the issuer's ML-DSA key: here, a
# resolver over the keys it holds, one per issuer. The key a receipt carries in
# "pub" is not enough, and neither is a key held for some other issuer.
trusted = {me.did: pq.public_key_bytes()}
res = verify_receipt(r, pq_policy="pq-required",
                     pq_key_resolver=lambda issuer_did, alg, kid: trusted.get(issuer_did))
res.ok, res.pq_key_source                    # True, "resolver"

verify_receipt(r, pq_policy="pq-required").ok   # False: pq_reason == "key-untrusted"
```

The three policies:

| `pq_policy` | What it requires |
|---|---|
| `"classical"` | The Ed25519 signature. The post-quantum signature is ignored. |
| `"auto"` (default) | The Ed25519 signature. If a post-quantum signature is present and can be checked, it must verify: a wrong signature, a `kid` that does not match its key, a malformed container or an unknown `alg` rejects the receipt. If it cannot be checked (the `pq` extra is not installed, or the key is not available), the receipt is accepted and `pq_status` is `"not-checked"`. With no resolver, the receipt's own `pub` is accepted as the key, and reported as `pq_key_source == "inline"`; with a resolver that has no key for the issuer, it is not (`"not-checked"`, `pq_reason == "key-untrusted"`). |
| `"pq-required"` | Both, and the post-quantum signature must verify under **a key the verifier trusts for the receipt's issuer**: one returned by `pq_key_resolver`, or the one pinned for the issuer in `pq_binding_store`. A receipt without one is rejected, including when the `pq` extra is missing. With neither a resolver nor a pin, every receipt is rejected. |

The result always reports the two signatures separately: `classical_ok`, `pq_present`,
`pq_status` (`"verified"`, `"failed"` or `"not-checked"`), `pq_reason`,
`pq_key_source` (`"resolver"`, `"pinned"`, `"inline"` or `None`), `pq_pin_required`,
and `pq_verified` (`True` / `False` / `None`). `pq_verified` is `True` only when the
signature verified under a key you vouch for (`pq_key_source` `"resolver"` or
`"pinned"`); under the receipt's own key it is `None`. `ok=True` with
`pq_status="not-checked"` means the receipt rests on its Ed25519 signature only. A
post-quantum rejection has `stage == "pq_signature"`.

Things to know:

- **`pq-required` needs a key from you, not from the receipt.** Anyone who can forge the
  Ed25519 signature can also replace the post-quantum signature with one made by a key
  of their own and put that key in `pub`. So a signature that verifies only under the
  receipt's own `pub` does not satisfy `pq-required`: it is reported as
  `pq_status="not-checked"`, `pq_reason="key-untrusted"`, and the receipt is rejected.
  Give the verifier the issuer's key (`pq_key_resolver`) or pin it
  (`pq_binding_store`). `pq_trust_inline_pub=True` turns the rule off; it then proves
  only that *some* ML-DSA key signed the receipt. It applies only to an issuer you have
  no record of: for a pinned issuer, or one whose keys your resolver holds, a different
  key in the receipt is never trusted and never pinned.
- **A key is trusted for one issuer, and the resolver wins.**
  `pq_key_resolver(issuer_did, alg, kid)` returns the raw public key bytes of the key
  you trust **for that issuer**, or `None`. `issuer_did` is the issuer of the receipt
  being checked (for a grant or an original, its own issuer). Never answer for one
  issuer with a key you hold for another: if you did, every party whose key you hold
  could sign in every other party's name. The simplest resolver is a map from
  `issuer_did` to that issuer's key; it answers with the issuer's key whatever the
  `kid`, so a signature under any other key fails (`kid-mismatch`) under `auto` too.
  The resolver is asked for every signature, with or without `pub`, and its key is the
  one that is used; a `pub` that differs from it rejects the receipt (`key-conflict`).
  When it returns `None`, the receipt's own `pub` is not trusted in its place: the
  signature is `"not-checked"` / `key-untrusted` (accepted on Ed25519 under `auto`,
  rejected under `pq-required`). A resolver that holds keys for the issuer, asked
  about a `kid` that is none of them, should raise `sm_arp.PQKeyNotEnrolledError`
  (or return the issuer's key): `None` would read as "never heard of this issuer", and
  `pq_trust_inline_pub` would then let the receipt's own key stand in for the issuer's.
  For that reason `pq_trust_inline_pub=True` together with a resolver is accepted only
  when the resolver is marked issuer-aware, and raises `ValueError` otherwise. Build
  the resolver with `sm_arp.pq_issuer_key_resolver({issuer_did: [multibase key, ...]})`,
  which keeps this rule and is marked, or set `__sm_pq_issuer_aware__ = True` on a
  resolver of your own that keeps it. Without a resolver, `pq_trust_inline_pub=True`
  works as before.
  The marker is a promise about behaviour, kept as a plain attribute.
  `functools.partial`, a lambda and a bound method that wrap a marked resolver do not
  carry it, so combining one with `pq_trust_inline_pub=True` raises `ValueError` (mark
  the wrapper yourself if it keeps the rule). `functools.wraps` (`update_wrapper`) and
  `functools.lru_cache` copy it, so such a wrapper must keep the rule: it must never
  swallow `PQKeyNotEnrolledError` and never return `None` for an issuer whose keys it
  holds. For a `kid` that is none of an enrolled issuer's keys, the resolver from
  `pq_issuer_key_resolver` raises `PQKeyNotEnrolledError`: the signature is then
  `"not-checked"` / `key-untrusted` under `auto` (accepted on Ed25519), the receipt is
  rejected under `pq-required`, and the key is never pinned.
  If it raises anything else, the receipt is rejected (`resolver-error`), under `auto`
  too.
- **Pinning is explicit.** `pq_binding_store` (any object with `get` and `pin`, such as
  `sm_signing.InMemoryBindingStore`) holds one pinned ML-DSA key per `issuer_did`.
  Verifying a receipt only reads it. To pin, either write the pin yourself
  (`store.pin(issuer_did, alg, kid, pub=...)`) or pass `pq_pin_new=True`, which pins
  the key of an accepted receipt whose every post-quantum signature verified, for an
  issuer that has no pin yet. The pin is written last, after every check of the call
  has accepted the receipt (freshness, reversal, authority chain, hash chain); a
  rejected receipt never leaves one. Only a key your resolver returned for that issuer
  is pinned. A key that only the receipt's own `pub` vouches for is pinned only if you
  also pass `pq_trust_inline_pub=True`: that is trust on first use, and without the
  opt-in anyone who can produce the issuer's Ed25519 signature could pin a key of their
  own and lock the real issuer out. A verification that pins for two issuers (a receipt
  and its grant) is not one transaction: if another writer pins one of them in
  between, the verification is rejected and the other issuer's pin stays (spec §6.3).
  Pin while Ed25519 still holds: once it is
  breakable, a binding is only as good as the record of it made before that point.
- **A pin makes `auto` strict for that issuer.** Once an issuer is pinned, its receipts
  must carry a signature from the pinned key under `auto` as well: a receipt with the
  container removed, one that cannot be checked, and one signed by another key are all
  rejected. Issuers without a pin are unaffected.
- **`auto` is a migration policy.** It catches a post-quantum signature that is present
  and wrong. It does not stop an attacker who can forge Ed25519 from removing the
  container, or replacing it with their own, and re-signing. Use `pq-required` with
  trusted keys, or pin the issuers you care about, for that.
- **Referenced receipts.** The policy, resolver and store you pass also apply to the
  grant (`grants=`) and to the original of a reversal (`originals=`), each under its
  own issuer. Under `pq-required` the verifier needs a trusted key for each issuer
  involved. The result's `pq_status` is about the receipt you verified; the grant's or
  original's report is in `pq_dependencies`, so a hybrid action backed by a
  classical-only grant is visible under `auto`.
- **Same verdict in two places.** Under `auto` the verdict on a receipt with a wrong
  post-quantum signature depends on whether the `pq` extra is installed. Where two
  parties must reach the same verdict (for example, one builds a reputation ledger and
  another recomputes it), fix the policy explicitly: `"classical"`, or
  `"pq-required"` with keys both trust.
- **The command line** (`python -m arp_cli`, from a checkout). `arp verify FILE --pq-policy pq-required --pq-key
  ISSUER_DID=MULTIBASE` checks under a policy and a key trusted for that issuer. Every
  accepted receipt gets a line that says what its post-quantum signature established; a
  signature that was present but not checked is reported as such, never as verified,
  and so is one that verifies only under the receipt's own key ("key NOT trusted").
  `arp render` takes the same `--pq-policy` and `--pq-key` options, and shows a receipt
  rejected for its post-quantum signature with a red warning, never with the outcome
  glyph.
- **Size and limits.** An ML-DSA-65 signature adds about 7.3 KB to a receipt, or about
  4.6 KB with `issue_receipt(..., include_pq_pub=False)`, which leaves the public key
  out; the verifier then gets it from its resolver or from a pin that recorded it.
  **Never put a hybrid receipt in an HTTP header.** Common limits are 8 KiB for all
  headers together, and base64 adds a third. Send the `receipt_id` or a URL in the
  header, and the receipt in the body or from that URL. A verifier bounds what it reads before decoding it: at most 8
  signatures, 4,096 characters of `pub`, 8,192 of `sig`, 32 levels of nesting. A
  container over a limit is rejected as malformed.
- **Without the extra** everything else works. `verify_receipt` reports a post-quantum
  signature as `"not-checked"` (reason `backend-unavailable`) under `auto` and rejects
  under `pq-required`; `issue_receipt(pq_signer=...)` raises `PQUnavailableError`. A
  pin still binds: a receipt from a pinned issuer is rejected, because nothing can be
  verified.

## Layout

- `sm_arp/` — the consumable library: `identity` (Ed25519 + did:key), `receipts` (build/sign/verify/canonical/chain), `pq` (optional post-quantum signatures), `cosign` (co-signing between two agents), `store` (SQLite Issuer/Agency Log).
- `packages/sm-arp-task/` — the separate `sm-arp-task` package: task acceptance, evaluator attestations and task status over ARP receipts, with the `arp-task` and `arp-status` commands. It depends on `sm-arp`; `sm-arp` does not depend on it.
- `sdk/typescript/` — the Node receipt SDK, `@stellarminds/sm-arp`: identities, canonical JSON, and issuing, verifying and witnessing `arp/0.2` receipts.
- `sdk/typescript-task/` — the Node task SDK, `@stellarminds/sm-arp-task`, built on `@stellarminds/sm-arp`. The two are npm workspaces under `sdk/`, with one lockfile.
- `arp_cli/` — the `arp` command-line tool. It is not in the published package. Run it from a
  checkout: `pip install -e ".[cli,conformance]"`, then `python -m arp_cli --help`. Where the
  documentation says `arp verify`, type `python -m arp_cli verify`.
- `WHITEPAPER.md` — design rationale and portfolio positioning.
- `spec/arp/0.1/spec.md` — the canonical normative receipt spec (RFC-style).
- `spec/arp/0.2/spec.md` — `arp/0.2`, a delta over the 0.1 spec: principal-issued grants, and a required grant for purchases, payments and commitments.
- `spec/arp/0.2/policy.md` — informative: the opt-in checks of a relying party, and what they do not show.
- `docs/action-outcomes.md` — what `action.outcome` says, and how to record "waiting for approval" and "outcome unknown".
- `docs/composing-with-capability-tokens.md` — ARP grants with a token chain that carries limits.
- `spec/arp/0.1/pq-signatures.md` — optional extension: post-quantum (ML-DSA) signatures carried in `extensions`.
- `spec/arp/0.1/cosign.md` — optional companion: co-signing between two agents and the counterparty's own linked receipt.
- `spec/arp/0.1/conformance.md` — ARP conformance criteria; points at `sm-conformance` for the badge.
- `spec/arp/0.1/governance.md` — stewardship and the path to public publication.
- `spec/arp/0.1/dat-companion.md` — the Delegated Authority Token sketch the authority chain references.
- `schema/arp/0.1/` — JSON Schemas (Draft 2020-12) for the receipt envelope.
- `schema/arp/0.2/` — the `arp/0.2` receipt schema, which refers to the 0.1 schemas for everything but `version`.
- `vectors/arp/0.1/` — 50 language-agnostic receipt vectors.
- `vectors/arp/0.2/` — 36 `arp/0.2` vectors, each with the grants and revocations its verifier holds.
- `vectors/arp/0.2-cosign/` — 8 co-sign requests that carry grants.
- `vectors/arp/0.1-pq-signatures/` — 10 vectors for the optional post-quantum signatures extension (not part of the corpus above).
- `vectors/arp/0.1-cosign/` — 13 vectors for the optional co-signing companion (not part of the corpus above).
- `vectors/arp/0.1-json/` — 3 receipts as JSON text, for the parser rules (not part of the corpus above).
- `vectors/arp/0.2-policy/` — 22 vectors for the opt-in local policy (`spec/arp/0.2/policy.md`).
- `conformance/arp/` — framework-agnostic Python conformance harness for receipts.

## The conformance badge lives in sm-conformance

ARP owns *what a conformant runtime must do* (this repo) and the receipt vectors
it is tested against. It does **not** own the signed-badge mechanism — that is a
generic, protocol-neutral substrate that lives in its own primitive,
[`sm-conformance`](https://github.com/Sharathvc23/sm-conformance). ARP is its
first consumer.

## How to claim ARP compliance

1. Implement the spec in your runtime.
2. Run `pytest conformance/` against the bundled vectors. Every positive vector
   MUST pass; every negative vector MUST be rejected at the documented stage.
3. Produce a signed conformance badge with
   [`sm-conformance`](https://github.com/Sharathvc23/sm-conformance) and ship it
   at your runtime's `.sm/conformance.json` — and, if you serve it over HTTP,
   at the canonical `/.well-known/conformance.json` (see sm-conformance SPEC §3.2).
   The earlier path `.nanda/conformance.json` is deprecated: ship both files, with
   identical bytes, during the deprecation period (see below).

The badge is self-signed and independently re-verifiable: anyone can recompute
`pytest conformance/` against the bundled vectors and check the signature offline.

## Renamed wire values and upgrading to 0.6.0

The reputation profile's names are being renamed in two phases (mapping and details:
[`spec/arp/0.1/README.md`](spec/arp/0.1/README.md#renamed-wire-values-sm-arp-060)):
`nanda-rep/0.1` → `sm-rep/0.1`, `nanda-rep/0.2` → `sm-rep/0.2`,
`application/vnd.nanda.receipts-ledger+json` → `application/vnd.sm.receipts-ledger+json`,
and the badge path `.nanda/conformance.json` → `.sm/conformance.json`.

- **0.6.x writes the old names by default**, exactly as 0.5.2 did. Opt in to the new
  names with `build_ledger(..., method=NEUTRAL_SCORING_METHOD_V2)` and
  `facet_from_ledger(..., ledger_media_type=NEUTRAL_LEDGER_MEDIA_TYPE)`. The new names
  become the default in 0.7.0.
- **0.6.x verifies both names**, and refuses a `scoring_method` it does not know
  (`unsupported_method`).
- **`sm-rep/0.3` (from 0.6.1) has one name and is opt-in:**
  `build_ledger(..., method=SCORING_METHOD_V3)`. It is the 0.2 method plus two rules: a
  receipt earns weight only in the ledger of its issuer or principal (the ledger's
  `subject`), and a receipt carrying the counterpart link earns none. sm-arp 0.6.0 refuses
  the name; 0.5.2 and earlier score it with the 0.1 formula, as they do every name they do
  not know, so the upgrade order below applies to it too. `is_corroborated_method` stays
  false for it: it selects the 0.2 formula. Use `verify_ledger`, or
  `is_pair_aware_method` with `reputation_score_v3`.
- **`SCORING_METHOD_V2` is the default name, not a fixed name.** It is `nanda-rep/0.2`
  throughout 0.6.x and becomes `sm-rep/0.2` in 0.7.0, so never compare a stored
  `scoring_method` with it by equality; use `is_corroborated_method`, which accepts both
  names.

### Upgrading

What the released 0.5.2 does with the new names: it scores `sm-rep/0.2` (and any other
name it does not know) with the 0.1 formula and does not check corroboration. A ledger
labelled `sm-rep/0.2` can pass it without the corroboration gate. Safe order:

1. Upgrade every verifier first: anything that calls `verify_ledger`, and every
   sm-parc admission gate (to sm-parc 0.5.x, which accepts both names).
2. Then let issuers opt in to the new names, or move to 0.7.0.
3. Never verify a ledger that carries `sm-rep/*` with sm-arp 0.5.2 or earlier. Never
   upgrade sm-arp on its own next to sm-parc 0.4.x: upgrade sm-parc in the same step.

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

## Implementing ARP

ARP is runtime-agnostic — any agent stack can emit conformant receipts. Implement
the spec, pass `conformance/`, and ship a signed
[`sm-conformance`](https://github.com/Sharathvc23/sm-conformance) badge. The
receipt format depends on nothing but Ed25519, JCS, and the W3C `did:key` method.

## License

MIT — see [LICENSE](./LICENSE).

### Authenticated direct grants (0.3.3)

Use `verify_direct_grant(action, grant, at=trusted_aware_datetime)` for an explicit single-category grant. It checks both issuer signatures, the ID link, principal, grantee, and validity at the supplied time. Pass `revocations=` (the `authority_revoked` receipts you hold) and it also refuses a grant its principal revoked before that time; without it, revocation is not evaluated. A referenced DAT requires its evidence and an injected verifier. Supply an independently trusted grant issuer and policy at the application boundary. For historical checks supply the independently evidenced execution time. `verify_authority_chain` (0.4.0+) authenticates the grant it is handed — its signature, its `receipt_id` against the index key, a present grantee equal to the acting issuer, and a present RFC 3339 expiry compared as an instant — before checking scope. Witness co-signatures are detached from the issuer signature and the chain link (spec §5.1), so appending `evidence.witness_signatures` to an issued receipt preserves both.
