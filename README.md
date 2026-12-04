# sm-arp — Agency Receipt Protocol

The portable, cryptographically signed receipt format AI agents emit when
they act on behalf of humans. Runtime-agnostic, vendor-neutral, MIT-licensed.

ARP sits above MCP (tool integration) and A2A (agent-to-agent transport)
— the **human ↔ agent accountability layer** those standards deliberately
do not address.

## Status

- [Portable Evidence, Local Trust](https://datatracker.ietf.org/doc/draft-chandra-portable-evidence-local-trust/) — related IETF Internet-Draft that cites ARP receipts and the verifiable reputation module.
- **[WHITEPAPER.md](./WHITEPAPER.md)** — motivation, design choices, and how ARP fits the portfolio.
- **[spec/arp/0.1/spec.md](./spec/arp/0.1/spec.md)** — the canonical normative document (RFC-style).
- **[spec/arp/0.1/pq-signatures.md](./spec/arp/0.1/pq-signatures.md)** — optional extension: a post-quantum (ML-DSA, FIPS 204) signature next to the Ed25519 one. The wire version stays `arp/0.1`.
- **[THREATMODEL.md](./THREATMODEL.md)** — what a receipt does and does not prove, threats A1–A11, the delegation/transparency trust-rung roadmap, and a verifier checklist.

## Use it as a library

ARP ships one canonical Python implementation, `sm_arp`, so every runtime
imports the *same* build/sign/verify/store code instead of vendoring its own — the
receipt envelope cannot drift between them. The library needs nothing but
`cryptography`, `base58`, and `jcs`.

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

`verify_receipt(r)` on its own checks **structure and signature only**. The other
stages are opt-in, because each needs context the receipt does not carry:

```python
from datetime import UTC, datetime

verify_receipt(r, now=datetime.now(UTC))         # + freshness (§3.3): issued_at within ±300 s
                                                 #   of now (max_skew_seconds= to change it)
verify_receipt(r, originals=held)                # + reversal issuer (§4.2): held = {receipt_id:
                                                 #   receipt} of the receipts you hold
grants = {grant["receipt_id"]: grant}            # the authority_granted receipts you trust
verify_receipt(r, grants=grants)                 # + authority chain (§4.5): the grant's own
                                                 #   signature, grantee, scope and expiry
verify_receipt(r2, prior=r1, check_chain=True)   # + hash chain (§6.4); prior=None for genesis
verify_receipt(r, mode="tolerant")               # accept unknown categories / top-level members
```

Pass `now` when you accept a receipt as a live event. Leave it out when you re-verify an
old receipt for audit: every receipt eventually falls outside a window around the
current time, so the spec applies the window only at live acceptance. You can also pass
an instant you have independent evidence for, such as when your log first recorded the
receipt.
`mode` is `"strict"` (default) or `"tolerant"`; anything else raises `ValueError`.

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

`sm_arp`'s verifier is tested against the canonical 29-vector corpus and asserted to
reach the conformance harness's verdict on every vector, so the library and the harness
cannot disagree on any vector.

### Post-quantum signatures (optional)

Receipts are long-lived, and an Ed25519 signature would not survive a large quantum
computer. A receipt can carry a second signature, ML-DSA (FIPS 204), next to the
Ed25519 one. Nothing is replaced: the wire version stays `arp/0.1`, identities stay
Ed25519 `did:key` values, and a receipt with the extra signature is still a valid
receipt for every existing verifier. The full rules are in
[`spec/arp/0.1/pq-signatures.md`](./spec/arp/0.1/pq-signatures.md).

It needs the optional `pq` extra, which installs `sm-signing` from PyPI:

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

verify_receipt(r, pq_policy="classical")     # ignore it: what a pre-0.5 verifier does

# Require it. The verifier must already trust the issuer's ML-DSA key: here, a
# resolver over keys it holds. The key a receipt carries in "pub" is not enough.
trusted = {r["extensions"]["stellarminds.ai.hybrid_signatures"]["signatures"][0]["kid"]:
           pq.public_key_bytes()}
res = verify_receipt(r, pq_policy="pq-required",
                     pq_key_resolver=lambda alg, kid: trusted.get(kid))
res.ok, res.pq_key_source                    # True, "resolver"

verify_receipt(r, pq_policy="pq-required").ok   # False: pq_reason == "key-untrusted"
```

The three policies:

| `pq_policy` | What it requires |
|---|---|
| `"classical"` | The Ed25519 signature. The post-quantum signature is ignored. |
| `"auto"` (default) | The Ed25519 signature. If a post-quantum signature is present and can be checked, it must verify: a wrong signature, a `kid` that does not match its key, a malformed container or an unknown `alg` rejects the receipt. If it cannot be checked (the `pq` extra is not installed, or the key is not available), the receipt is accepted and `pq_status` is `"not-checked"`. The receipt's own `pub` is accepted as the key, and reported as `pq_key_source == "inline"`. |
| `"pq-required"` | Both, and the post-quantum signature must verify under **a key the verifier trusts**: one returned by `pq_key_resolver`, or the one pinned for the issuer in `pq_binding_store`. A receipt without one is rejected, including when the `pq` extra is missing. With neither a resolver nor a pin, every receipt is rejected. |

The result always reports the two signatures separately: `classical_ok`, `pq_present`,
`pq_status` (`"verified"`, `"failed"` or `"not-checked"`), `pq_reason`,
`pq_key_source` (`"resolver"`, `"pinned"`, `"inline"` or `None`), `pq_pin_required`,
and `pq_verified` (`True` / `False` / `None`). `ok=True` with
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
  only that *some* ML-DSA key signed the receipt.
- **The resolver wins.** `pq_key_resolver(alg, kid)` returns the raw public key bytes of
  a key you trust, or `None`. It is asked for every signature, with or without `pub`,
  and its key is the one that is used; a `pub` that differs from it rejects the receipt
  (`key-conflict`). If it raises, the receipt is rejected (`resolver-error`), under
  `auto` too.
- **Pinning is explicit.** `pq_binding_store` (any object with `get` and `pin`, such as
  `sm_signing.InMemoryBindingStore`) holds one pinned ML-DSA key per `issuer_did`.
  Verifying a receipt only reads it. To pin, either write the pin yourself
  (`store.pin(issuer_did, alg, kid, pub=...)`) or pass `pq_pin_new=True`, which pins
  the key of an accepted receipt whose every post-quantum signature verified, for an
  issuer that has no pin yet. That is trust on first use: do it while Ed25519 still
  holds. Once Ed25519 is breakable, a binding is only as good as the record of it made
  before that point.
- **A pin makes `auto` strict for that issuer.** Once an issuer is pinned, its receipts
  must carry a signature from the pinned key under `auto` as well: a receipt with the
  container removed, one that cannot be checked, and one signed by another key are all
  rejected. Issuers without a pin are unaffected.
- **`auto` is a migration policy.** It catches a post-quantum signature that is present
  and wrong. It does not stop an attacker who can forge Ed25519 from removing the
  container, or replacing it with their own, and re-signing. Use `pq-required` with
  trusted keys, or pin the issuers you care about, for that.
- **Referenced receipts.** The policy, resolver and store you pass also apply to the
  grant (`grants=`) and to the original of a reversal (`originals=`). Under
  `pq-required` the verifier needs a trusted key for each issuer involved.
- **Size and limits.** An ML-DSA-65 signature adds about 7.3 KB to a receipt, or about
  4.6 KB with `issue_receipt(..., include_pq_pub=False)`, which leaves the public key
  out; the verifier then gets it from its resolver or from a pin that recorded it. Do
  not put a hybrid receipt in an HTTP header unless you have checked the size limits
  end to end. A verifier bounds what it reads before decoding it: at most 8
  signatures, 4,096 characters of `pub`, 8,192 of `sig`, 32 levels of nesting. A
  container over a limit is rejected as malformed.
- **Without the extra** everything else works. `verify_receipt` reports a post-quantum
  signature as `"not-checked"` (reason `backend-unavailable`) under `auto` and rejects
  under `pq-required`; `issue_receipt(pq_signer=...)` raises `PQUnavailableError`. A
  pin still binds: a receipt from a pinned issuer is rejected, because nothing can be
  verified.

## Layout

- `sm_arp/` — the consumable library: `identity` (Ed25519 + did:key), `receipts` (build/sign/verify/canonical/chain), `pq` (optional post-quantum signatures), `store` (SQLite Issuer/Agency Log).
- `arp_cli/` — the `arp` command-line tool (`pip install 'sm-arp[cli]'`).
- `WHITEPAPER.md` — design rationale and portfolio positioning.
- `spec/arp/0.1/spec.md` — the canonical normative receipt spec (RFC-style).
- `spec/arp/0.1/pq-signatures.md` — optional extension: post-quantum (ML-DSA) signatures carried in `extensions`.
- `spec/arp/0.1/conformance.md` — ARP conformance criteria; points at `sm-conformance` for the badge.
- `spec/arp/0.1/governance.md` — stewardship and the path to public publication.
- `spec/arp/0.1/dat-companion.md` — the Delegated Authority Token sketch the authority chain references.
- `schema/arp/0.1/` — JSON Schemas (Draft 2020-12) for the receipt envelope.
- `vectors/arp/0.1/` — 29 language-agnostic receipt vectors.
- `vectors/arp/0.1-pq-signatures/` — 10 vectors for the optional post-quantum signatures extension (not part of the corpus above).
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
   at your runtime's `.nanda/conformance.json` — and, if you serve it over HTTP,
   at the canonical `/.well-known/conformance.json` (see sm-conformance SPEC §3.2).

The badge is self-signed and independently re-verifiable: anyone can recompute
`pytest conformance/` against the bundled vectors and check the signature offline.

## Implementing ARP

ARP is runtime-agnostic — any agent stack can emit conformant receipts. Implement
the spec, pass `conformance/`, and ship a signed
[`sm-conformance`](https://github.com/Sharathvc23/sm-conformance) badge. The
receipt format depends on nothing but Ed25519, JCS, and the W3C `did:key` method.

## License

MIT — see [LICENSE](./LICENSE).

### Authenticated direct grants (0.3.3)

Use `verify_direct_grant(action, grant, at=trusted_aware_datetime)` for an explicit single-category grant. It checks both issuer signatures, the ID link, principal, grantee, and validity at the supplied time. A referenced DAT requires its evidence and an injected verifier. Supply an independently trusted grant issuer and policy at the application boundary. For historical checks supply the independently evidenced execution time. `verify_authority_chain` (0.4.0+) authenticates the grant it is handed — its signature, its `receipt_id` against the index key, a present grantee equal to the acting issuer, and a present RFC 3339 expiry compared as an instant — before checking scope. Witness co-signatures are detached from the issuer signature and the chain link (spec §5.1), so appending `evidence.witness_signatures` to an issued receipt preserves both.
