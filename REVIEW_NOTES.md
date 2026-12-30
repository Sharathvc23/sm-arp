# Review notes

Branch `review-fixes`, from `3dbed24`. The results in §5 were taken before it was pushed.
Line numbers are for this branch unless a line says "base".

## 1. The background points, checked

| # | Point | Verdict | Evidence |
|---|---|---|---|
| 1 | Spec 0.2 §7 says 35 vectors, its table lists 32, README says 32 | **Confirmed. 35 was right** | Base: 35 files in `vectors/arp/0.2/`; `spec/arp/0.2/spec.md:98` said 35; README lines 118 and 416 said 32. README's 41 and 11 for `arp/0.1` and `0.1-cosign` were stale too (50 and 13 on disk), as were the 0.1 README, `governance.md` and the 0.2 changelog |
| 2 | A grant's `issued_at` is not compared with the action's | **Confirmed**, by design | `spec/arp/0.2/spec.md` §6, fourth item. `verify_direct_grant` (`sm_arp/receipts.py:2161`) already compared them |
| 3 | With no revocations held, acceptance says nothing, and there was no way to fail closed | **Confirmed** | §4 item 4 and §6; base `_authority_chain` skipped the step when `revocations is None` |
| 4 | The issuer chooses version and category; no helper | **Confirmed.** `accept_versions` existed, a category check did not | spec 0.2 §2 item 4 |
| 5 | Grants limit categories only | **Confirmed** | §6, "Limits within a category" |
| 6 | No sub-delegation | **Confirmed** | §3, §6 |
| 7 | `verify_receipt(r)` checks only structure and signature by default | **Confirmed for `arp/0.1`.** For `arp/0.2` the authority stage always runs | `sm_arp/receipts.py`, the `if authority and (...)` condition in `verify_receipt` |
| 8 | The replay set is bounded, TTL ≥ 600 s; durable single use needs a ledger | **Confirmed.** The library contains no seen-set at all; it is the verifier's job | `spec/arp/0.1/spec.md:384` |
| 9 | The Node SDK is `arp/0.2` only: no 0.1, reversals or PQ | **Confirmed** | `sdk/typescript/src/schema.ts`, `verify.ts`; threat A10 |
| 10 | A hybrid receipt adds about 4.6–7.3 KB | **Confirmed** for `ml-dsa-65`. With `ml-dsa-87`, 6.4–9.9 KB | `spec/arp/0.1/pq-signatures.md` §8, which already said SHOULD NOT |
| 11 | `action.outcome` has no way to say "deferred" or "unknown" | **Confirmed.** Values: `completed`, `failed`, `partial`, `reversed`, `pending`. The spec lists them and defines none | `spec/arp/0.1/spec.md:83` |

## 2. Findings

Status: **fixed**, **deferred** (left as it is, with a reason), **not a bug**.

| ID | Severity | Finding | Status |
|---|---|---|---|
| F1 | High | Node's `checkReceipt` returned without an error for 18 of the 22 `arp/0.2` vectors that must be refused, and nothing said it was only part of the check. Forged, expired, revoked and missing grants were among them. A caller had to know to call `checkAuthority` as well | **Fixed**, by addition: `verifyReceipt` and `verifyAsRelyingParty` (`sdk/typescript/src/verify.ts:348`, `:361`), a warning on `checkReceipt` (`receipt.ts:110`), README. `checkReceipt` itself is unchanged |
| F2 | Medium | The library accepted `T24:00:00Z` on Python 3.14 and refused it on 3.13. Measured on the base commit with vector 36: `accepted` against `structure`. The harness refused it in `issued_at` on both | **Fixed** in the library, harness and task package; vector 36. See the note under the table |
| F3 | Medium | Offset minutes 60–99 (`+00:99`) are accepted by Python and the harness, refused by Node and the task package. Only `grant_expires_at` and the like can carry an offset, not `issued_at` | **Deferred**: refusing them changes a default. Pinned in `interop/arp_fuzz.py` `known()`, recorded under A10 |
| F4 | Medium | `bounded_json.check` (`sm_arp/bounded_json.py:47`) counts characters before escaping, so a text whose canonical form exceeds 1 MiB passes in Python and is refused by Node | **Deferred**, same reason, pinned the same way. An issue-time check was tried and removed: it broke documented behaviour of the task package |
| F5 | Medium | `verify_hash_chain` accepts a predecessor from another issuer or with a bad signature. It compares a hash, and its docstring says so | Default unchanged. **Fixed for the preset** (`_unauthentic_prior`, `sm_arp/receipts.py:2143`) |
| F6 | Medium | A grant that references a DAT is accepted with the DAT's limits unevaluated and no signal, when no DAT verifier is given | Default unchanged. **Fixed for the preset**: `missing_context` |
| F7 | Medium | `verify_receipt` accepts a chained receipt without looking at the chain (`check_chain=False`); the harness refuses if the predecessor is missing | Default unchanged. **Fixed for the preset**, documented |
| F8 | Low | `arp verify` crashed with `RecursionError` on a deeply nested file | **Fixed** (`arp_cli/cli.py:53`) |
| F9 | Low | Node's `checkAuthority` reports `missing_grant` for a low-stakes receipt issued for another principal, refuses `arp/0.1` grants, and defaults to no revocations | **Deferred** for that function (the task package uses it). `verifyReceipt` follows the spec |
| F10 | Low | `ReceiptLog._conn` (`sm_arp/store.py:121`) leaves closing to garbage collection | **Deferred** |
| F11 | Low | `ReceiptLog.get(receipt_id)` without an issuer can return any issuer's receipt; ids are chosen by issuers | **Deferred**: pass `issuer_did` |
| F12 | Low | `is_corroborated` (`sm_arp/vrp.py:634`) puts no bound on its input: about 2 s for 5,000 false witnesses. After `verify_receipt`, the size limit bounds it | **Deferred** |
| F13 | Low | The harness has no size or depth limit (the spec says MAY) | **Deferred** |
| F14 | Low | `verify_receipt(r, grants=[...])`, a list where a mapping is expected, raises `AttributeError` | **Deferred**: caller's error. The preset raises `TypeError` |
| F15 | Doc | Stale vector counts (point 1) | **Fixed**, and `conformance/arp/test_documented_counts.py` compares each document with the files |
| F16 | Doc | THREATMODEL checklist item 1 described `arp/0.1` only | **Fixed**. The historical wording in A1, A2, §5 and §6 stays, as the document marks it as historical |
| F17 | Doc | README allowed a hybrid receipt in a header "unless you have checked" | **Fixed** |
| F18 | Doc | Two broken relative links in the 0.1 README and `governance.md` | **Fixed** |
| F19 | High (tool) | `arp walk-authority` accepted a tampered, revoked or wrongly addressed grant, and an expired one with a time zone offset; grants that name each other made it run forever. Found after the review, by running the tool | **Fixed**: it uses the library's verifier. `tests/cli/test_cli_authority.py` |
| F20 | Medium (tool) | `arp render` showed an authorized `arp/0.2` purchase as UNVERIFIED with the grant in the same file, and did not check a reversal against its original | **Fixed** |
| F21 | Doc | `pip install 'sm-arp[cli]'` in the README installs no `arp` command | **Fixed**: run from a checkout with `python -m arp_cli` |

**F2 changes one verdict on Python 3.14.** It is the only change to what `verify_receipt`
does with its default arguments. The value was never valid RFC 3339, the harness and Node
refuse it, and every earlier Python version refused it. If you read "do not change the
default" without that exception, revert `9c68718` and vector 36.

**Looked at and not a bug**

- `amount_cents` as `1.0` or `-0.0`: the same JSON number as the integer. `true`, `1.5`, `"5"`, 2^53 and NaN are refused, in both SDKs.
- Unicode is not normalized in either SDK, which is what RFC 8785 requires.
- Duplicate keys are refused by both parsers.
- A naive `now` raises `ValueError`; a naive timestamp in a receipt is refused.
- A reversal whose original is not held passes: documented.
- `pq_policy="auto"` reports a signature it could not check as not checked, and says so in the result.

## 3. What was added

Everything is off unless asked for. Codes are in `POLICY_REASONS` (`sm_arp/receipts.py:97`).

| Python `verify_receipt` argument | Refuses when |
|---|---|
| `expected_categories=` | the category is not in the list |
| `require_grant_precedes_action=True` | the grant is dated after the action |
| `require_revocation_evidence=True` with `revocations_complete_as_of=` | nobody states that the revocations held are complete up to that instant, or the statement is too old or in the future |

- **Preset:** `verify_as_relying_party` (`sm_arp/receipts.py:2011`), and the same in Node.
- **Harness:** `conformance/arp/policy.py`, which does not import `sm_arp`.
- **Text:** `spec/arp/0.2/policy.md` (informative), `docs/action-outcomes.md`,
  `docs/composing-with-capability-tokens.md`, spec 0.2 §9.1 (amount limits, a proposal).
- **No schema changed**, because no wire format did.

## 4. Decisions

| # | Decision for you | Recommendation |
|---|---|---|
| D1 | Is F2 acceptable as a fix? | Yes |
| D2 | Refuse offset minutes 60–99 (F3) | Yes, in the next minor release, with a vector |
| D3 | Count escapes toward the 1 MiB limit (F4) | Yes, in the same release |
| D4 | "Deferred" and "unknown": new `outcome` values, or the documented extension | The extension now; values in the next version of ARP |
| D5 | A denial: `decision_made` / `completed`, or `failed` | `completed`, with the consumer selecting on the category |
| D6 | `require_grant_precedes_action` is **off** in the preset, since it rests on two clocks the issuers set | Keep it off, turn it on where grants are issued well ahead |
| D7 | The amount limit's shape (spec 0.2 §9.1) | Discuss for a later version; do not add to `arp/0.2` |
| D8 | Add Python 3.14 to CI. It has 3.11 and 3.12, where F2 cannot be seen | Yes |
| D9 | The middleware's eleven questions | `docs/middleware-scope.md` §12 |

**Taken along the way**

- The policy vectors are in their own directory, `vectors/arp/0.2-policy/`. In `vectors/arp/0.2/` they would have become requirements for every implementation.
- The preset refuses when a piece of context is missing; it never skips the check.
- Node refuses what it does not implement with the stage `unsupported`, not with a guess.

## 5. Test results

| Suite | Base `3dbed24` | This branch, each of three runs |
|---|---|---|
| Python (`pytest`, run in three parts) | 2567 passed, 4 skipped | 2724 passed, 4 skipped (1581 + 924 + 219) |
| Node core | 19 passed | 28 passed |
| Node task package | 61 passed | 61 passed |
| `interop.arp_matrix` | did not exist | 231 rows, 0 problems |
| `interop.arp_fuzz`, 4,000 per property | did not exist | 0 problems |

Also run once on this branch:

- `interop/check.py` 110 of 110 and `adversarial.py` 224 of 224, with each of the two runners.
- Vector generators for the task package: no difference.
- Package smoke tests for both npm packages; release inventories; ruff check and format.
- `mypy` as CI runs it, on Python 3.11 and 3.12: clean. On the container's own 3.13 it fails on the installed numpy stubs, on the base commit too.
- The table's runs used Python 3.13. The same Python counts and a clean matrix on 3.11.18, 3.12.3 and 3.14.6. On 3.14 a release inventory was out of date the first time; that part passed when repeated after regeneration.
- Fuzz with seeds 1, 2 and 3: 0 problems.
- 13 deliberate faults put into copies of the code: each caught by the matrix or the tests, except hour 24, which cannot be seen on the Python used here. An unmodified copy gave no alarm.

The 4 skips are the same as on the base commit.

**Intermediate commits:** between `a56e3c5` and `c1c81ab`, the test that compares the release
inventories can fail, because the inventories were regenerated at the end.

### Vector counts

| Directory | Brief | Base | Now |
|---|---|---|---|
| `0.1` | 41 | 50 | 50 |
| `0.1-cosign` | 11 | 13 | 13 |
| `0.1-pq-signatures` | 10 | 10 | 10 |
| `0.2` | 32 | 35 | 36 |
| `0.2-cosign` | 8 | 8 | 8 |
| `0.2-policy` | | | 22 |

No existing vector file was changed.

## 6. Not verified

- CI on GitHub: not run when this was written. The steps this branch adds to the workflow were run by hand.
- The dependents workflow (other repositories against this one).
- The hosted MCP and A2A specifications: read as search excerpts, not in full. The statements that rest on them are in `docs/middleware-scope.md` §8.1.
- Everything in `docs/middleware-scope.md` is design. Checked by running: the seven receipt mappings of its §4 and §5 verify, or are refused, as stated, in Python and Node.

## 7. Cross-language verdict matrix

`python -m interop.arp_matrix --markdown`. "Unsupported" is Node's documented refusal.

| Corpus | Vector | Expected | Python | Harness | Node |
|---|---|---|---|---|---|
| 0.1 | `01-basic-purchase` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1 | `02-purchase-full` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1 | `03-message-sent` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1 | `04-data-shared-gdpr` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1 | `05-attestation-issued` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1 | `06-vote-cast` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1 | `07-decision-made` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1 | `08-record-filed` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1 | `09-appointment-booked` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1 | `10-reversal` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1 | `11-chain-genesis` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1 | `12-chain-linked` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1 | `13-multilang-summary` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1 | `14-requires-review` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1 | `15-with-tool-invocations` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1 | `16-invalid-signature` | signature_fail | signature_fail | signature_fail | unsupported (unsupported_version) |
| 0.1 | `17-wrong-version` | schema_fail | schema_fail | schema_fail | schema_fail |
| 0.1 | `18-oversized-summary` | schema_fail | schema_fail | schema_fail | unsupported (unsupported_version) |
| 0.1 | `19-broken-hash-chain` | hash_chain_fail | hash_chain_fail | hash_chain_fail | unsupported (unsupported_version) |
| 0.1 | `20-invalid-did` | schema_fail | schema_fail | schema_fail | unsupported (unsupported_version) |
| 0.1 | `21-unknown-extension` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1 | `22-unknown-category-tolerant` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1 | `23-witnessed-receipt` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1 | `24-witness-tampered` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1 | `25-unknown-top-level-member` | schema_fail | schema_fail | schema_fail | unsupported (unsupported_version) |
| 0.1 | `26-stale-issued-at` | freshness_fail | freshness_fail | freshness_fail | unsupported (unsupported_version) |
| 0.1 | `27-forward-dated-issued-at` | freshness_fail | freshness_fail | freshness_fail | unsupported (unsupported_version) |
| 0.1 | `28-fresh-at-window-edge` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1 | `29-reversal-issuer-mismatch` | reversal_fail | reversal_fail | reversal_fail | unsupported (unsupported_version) |
| 0.1 | `30-noncanonical-signature-encoding` | signature_fail | signature_fail | signature_fail | unsupported (unsupported_version) |
| 0.1 | `31-small-order-issuer-key` | signature_fail | signature_fail | signature_fail | unsupported (unsupported_version) |
| 0.1 | `32-issuer-did-trailing-newline` | schema_fail | schema_fail | schema_fail | unsupported (unsupported_version) |
| 0.1 | `33-receipt-id-trailing-newline` | schema_fail | schema_fail | schema_fail | unsupported (unsupported_version) |
| 0.1 | `34-issued-at-names-no-instant` | schema_fail | schema_fail | schema_fail | unsupported (unsupported_version) |
| 0.1 | `35-witness-under-signer-did` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1 | `36-unknown-action-member` | schema_fail | schema_fail | schema_fail | unsupported (unsupported_version) |
| 0.1 | `37-amount-cents-not-a-whole-number` | schema_fail | schema_fail | schema_fail | unsupported (unsupported_version) |
| 0.1 | `38-other-without-action-type-label` | schema_fail | schema_fail | schema_fail | unsupported (unsupported_version) |
| 0.1 | `39-region-code-in-lower-case` | schema_fail | schema_fail | schema_fail | unsupported (unsupported_version) |
| 0.1 | `40-extension-key-without-namespace` | schema_fail | schema_fail | schema_fail | unsupported (unsupported_version) |
| 0.1 | `41-evidence-hash-not-a-sha256` | schema_fail | schema_fail | schema_fail | unsupported (unsupported_version) |
| 0.1 | `42-amount-cents-beyond-safe-integer` | schema_fail | schema_fail | schema_fail | schema_fail |
| 0.1 | `43-amount-cents-at-safe-integer-limit` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1 | `44-currency-not-iso-4217` | schema_fail | schema_fail | schema_fail | unsupported (unsupported_version) |
| 0.1 | `45-currency-is-a-metal` | schema_fail | schema_fail | schema_fail | unsupported (unsupported_version) |
| 0.1 | `46-amount-in-yen` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1 | `47-signature-r-is-identity` | signature_fail | signature_fail | signature_fail | unsupported (unsupported_version) |
| 0.1 | `48-signature-r-of-order-8` | signature_fail | signature_fail | signature_fail | unsupported (unsupported_version) |
| 0.1 | `49-signature-s-not-reduced` | signature_fail | signature_fail | signature_fail | unsupported (unsupported_version) |
| 0.1 | `50-issuer-key-not-on-curve` | signature_fail | signature_fail | signature_fail | unsupported (unsupported_version) |
| 0.1 as 0.2 | `01-basic-purchase` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.1 as 0.2 | `02-purchase-full` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.1 as 0.2 | `03-message-sent` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.1 as 0.2 | `04-data-shared-gdpr` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.1 as 0.2 | `05-attestation-issued` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.1 as 0.2 | `06-vote-cast` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.1 as 0.2 | `07-decision-made` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.1 as 0.2 | `08-record-filed` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.1 as 0.2 | `09-appointment-booked` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.1 as 0.2 | `10-reversal` | authority_fail | authority_fail | authority_fail | unsupported (unsupported_reversal) |
| 0.1 as 0.2 | `11-chain-genesis` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.1 as 0.2 | `12-chain-linked` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.1 as 0.2 | `13-multilang-summary` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.1 as 0.2 | `14-requires-review` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.1 as 0.2 | `15-with-tool-invocations` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.1 as 0.2 | `16-invalid-signature` | signature_fail | signature_fail | signature_fail | signature_fail |
| 0.1 as 0.2 | `18-oversized-summary` | schema_fail | schema_fail | schema_fail | schema_fail |
| 0.1 as 0.2 | `19-broken-hash-chain` | hash_chain_fail | hash_chain_fail | hash_chain_fail | hash_chain_fail |
| 0.1 as 0.2 | `20-invalid-did` | schema_fail | schema_fail | schema_fail | schema_fail |
| 0.1 as 0.2 | `21-unknown-extension` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.1 as 0.2 | `22-unknown-category-tolerant` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.1 as 0.2 | `23-witnessed-receipt` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.1 as 0.2 | `24-witness-tampered` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.1 as 0.2 | `25-unknown-top-level-member` | schema_fail | schema_fail | schema_fail | schema_fail |
| 0.1 as 0.2 | `26-stale-issued-at` | freshness_fail | freshness_fail | freshness_fail | freshness_fail |
| 0.1 as 0.2 | `27-forward-dated-issued-at` | freshness_fail | freshness_fail | freshness_fail | freshness_fail |
| 0.1 as 0.2 | `28-fresh-at-window-edge` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.1 as 0.2 | `29-reversal-issuer-mismatch` | reversal_fail | reversal_fail | reversal_fail | unsupported (unsupported_reversal) |
| 0.1 as 0.2 | `30-noncanonical-signature-encoding` | signature_fail | signature_fail | signature_fail | signature_fail |
| 0.1 as 0.2 | `31-small-order-issuer-key` | signature_fail | signature_fail | signature_fail | signature_fail |
| 0.1 as 0.2 | `32-issuer-did-trailing-newline` | schema_fail | schema_fail | schema_fail | schema_fail |
| 0.1 as 0.2 | `33-receipt-id-trailing-newline` | schema_fail | schema_fail | schema_fail | schema_fail |
| 0.1 as 0.2 | `34-issued-at-names-no-instant` | schema_fail | schema_fail | schema_fail | schema_fail |
| 0.1 as 0.2 | `35-witness-under-signer-did` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.1 as 0.2 | `36-unknown-action-member` | schema_fail | schema_fail | schema_fail | schema_fail |
| 0.1 as 0.2 | `37-amount-cents-not-a-whole-number` | schema_fail | schema_fail | schema_fail | schema_fail |
| 0.1 as 0.2 | `38-other-without-action-type-label` | schema_fail | schema_fail | schema_fail | schema_fail |
| 0.1 as 0.2 | `39-region-code-in-lower-case` | schema_fail | schema_fail | schema_fail | schema_fail |
| 0.1 as 0.2 | `40-extension-key-without-namespace` | schema_fail | schema_fail | schema_fail | schema_fail |
| 0.1 as 0.2 | `41-evidence-hash-not-a-sha256` | schema_fail | schema_fail | schema_fail | schema_fail |
| 0.1 as 0.2 | `42-amount-cents-beyond-safe-integer` | schema_fail | schema_fail | schema_fail | schema_fail |
| 0.1 as 0.2 | `43-amount-cents-at-safe-integer-limit` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.1 as 0.2 | `44-currency-not-iso-4217` | schema_fail | schema_fail | schema_fail | schema_fail |
| 0.1 as 0.2 | `45-currency-is-a-metal` | schema_fail | schema_fail | schema_fail | schema_fail |
| 0.1 as 0.2 | `46-amount-in-yen` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.1 as 0.2 | `47-signature-r-is-identity` | signature_fail | signature_fail | signature_fail | signature_fail |
| 0.1 as 0.2 | `48-signature-r-of-order-8` | signature_fail | signature_fail | signature_fail | signature_fail |
| 0.1 as 0.2 | `49-signature-s-not-reduced` | signature_fail | signature_fail | signature_fail | signature_fail |
| 0.1 as 0.2 | `50-issuer-key-not-on-curve` | signature_fail | signature_fail | signature_fail | signature_fail |
| 0.2 | `01-message-sent` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2 | `02-authority-granted` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2 | `03-authority-revoked` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2 | `04-purchase-with-grant` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2 | `05-commitment-under-wildcard-grant` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2 | `06-purchase-under-arp-0.1-grant` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_grant_version) |
| 0.2 | `07-message-naming-a-grant` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2 | `08-purchase-before-revocation` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2 | `09-revocation-by-agent-is-ignored` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2 | `10-grant-issued-by-agent` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.2 | `11-revocation-issued-by-agent` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.2 | `12-purchase-without-grant` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.2 | `13-purchase-grant-not-held` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.2 | `14-grant-scope-excludes-category` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.2 | `15-grant-expired` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.2 | `16-grant-expiry-compared-as-instants` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.2 | `17-grantee-is-another-agent` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.2 | `18-grant-names-another-principal` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.2 | `19-grant-signed-by-agent-in-principals-name` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.2 | `20-grant-tampered` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.2 | `21-grant-revoked-before-action` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.2 | `22-reference-is-not-a-grant` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.2 | `23-unknown-version` | schema_fail | schema_fail | schema_fail | schema_fail |
| 0.2 | `24-grant-expires-at-the-actions-instant` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.2 | `25-revocation-at-the-actions-instant` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2 | `26-revocation-with-unreadable-date` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.2 | `27-revocation-with-altered-content` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2 | `28-revocation-by-another-principal` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2 | `29-purchase-under-agent-signed-arp-0.1-grant` | authority_fail | authority_fail | authority_fail | unsupported (unsupported_grant_version) |
| 0.2 | `30-named-grant-not-among-held` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.2 | `31-grant-of-unknown-version` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.2 | `32-grant-did-not-complete` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.2 | `33-grant-expiry-outside-utc-year` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.2 | `34-revocation-outside-utc-year` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.2 | `35-last-valid-utc-second` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2 | `36-issued-at-hour-24` | schema_fail | schema_fail | schema_fail | schema_fail |
| 0.2-policy | `pl-01-grant-before-action` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy, no policy | `pl-01-grant-before-action` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy | `pl-02-grant-at-the-actions-instant` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy, no policy | `pl-02-grant-at-the-actions-instant` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy | `pl-03-grant-after-action` | policy_fail (grant_after_action) | policy_fail (grant_after_action) | policy_fail (grant_after_action) | policy_fail (grant_after_action) |
| 0.2-policy, no policy | `pl-03-grant-after-action` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy | `pl-04-revocations-complete-to-the-action` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy, no policy | `pl-04-revocations-complete-to-the-action` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy | `pl-05-revocations-not-supplied` | policy_fail (revocation_evidence_missing) | policy_fail (revocation_evidence_missing) | policy_fail (revocation_evidence_missing) | policy_fail (revocation_evidence_missing) |
| 0.2-policy, no policy | `pl-05-revocations-not-supplied` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy | `pl-06-revocations-without-an-as-of` | policy_fail (revocation_evidence_missing) | policy_fail (revocation_evidence_missing) | policy_fail (revocation_evidence_missing) | policy_fail (revocation_evidence_missing) |
| 0.2-policy, no policy | `pl-06-revocations-without-an-as-of` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy | `pl-07-revocations-one-second-old` | policy_fail (revocation_evidence_stale) | policy_fail (revocation_evidence_stale) | policy_fail (revocation_evidence_stale) | policy_fail (revocation_evidence_stale) |
| 0.2-policy, no policy | `pl-07-revocations-one-second-old` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy | `pl-08-revocations-within-the-allowed-age` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy, no policy | `pl-08-revocations-within-the-allowed-age` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy | `pl-09-revocations-complete-in-the-future` | policy_fail (revocation_evidence_future) | policy_fail (revocation_evidence_future) | policy_fail (revocation_evidence_future) | policy_fail (revocation_evidence_future) |
| 0.2-policy, no policy | `pl-09-revocations-complete-in-the-future` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy | `pl-10-no-grant-no-revocation-evidence` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy, no policy | `pl-10-no-grant-no-revocation-evidence` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy | `pl-11-expected-category` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy, no policy | `pl-11-expected-category` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy | `pl-12-spending-recorded-as-other` | policy_fail (unexpected_category) | policy_fail (unexpected_category) | policy_fail (unexpected_category) | policy_fail (unexpected_category) |
| 0.2-policy, no policy | `pl-12-spending-recorded-as-other` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy | `pl-13-purchase-recorded-as-arp-0.1` | schema_fail | schema_fail | schema_fail | unsupported (unsupported_version) |
| 0.2-policy, no policy | `pl-13-purchase-recorded-as-arp-0.1` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.2-policy | `pl-14-preset-accepts` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy, no policy | `pl-14-preset-accepts` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy | `pl-15-preset-accepts-a-first-receipt` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy, no policy | `pl-15-preset-accepts-a-first-receipt` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy | `pl-16-preset-without-revocations` | policy_fail (missing_context) | policy_fail (missing_context) | policy_fail (missing_context) | policy_fail (missing_context) |
| 0.2-policy, no policy | `pl-16-preset-without-revocations` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy | `pl-17-preset-predecessor-of-another-issuer` | hash_chain_fail | hash_chain_fail | hash_chain_fail | hash_chain_fail |
| 0.2-policy, no policy | `pl-17-preset-predecessor-of-another-issuer` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy | `pl-18-preset-predecessor-altered` | hash_chain_fail | hash_chain_fail | hash_chain_fail | hash_chain_fail |
| 0.2-policy, no policy | `pl-18-preset-predecessor-altered` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy | `pl-19-preset-grant-references-a-dat` | policy_fail (missing_context) | policy_fail (missing_context) | policy_fail (missing_context) | unsupported (unsupported_dat) |
| 0.2-policy, no policy | `pl-19-preset-grant-references-a-dat` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy | `pl-20-preset-reversal-of-a-receipt-not-held` | policy_fail (missing_context) | policy_fail (missing_context) | policy_fail (missing_context) | unsupported (unsupported_reversal) |
| 0.2-policy, no policy | `pl-20-preset-reversal-of-a-receipt-not-held` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_reversal) |
| 0.2-policy | `pl-21-preset-receipt-outside-the-window` | freshness_fail | freshness_fail | freshness_fail | freshness_fail |
| 0.2-policy, no policy | `pl-21-preset-receipt-outside-the-window` | verify_pass | verify_pass | verify_pass | verify_pass |
| 0.2-policy | `pl-22-preset-grant-revoked` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.2-policy, no policy | `pl-22-preset-grant-revoked` | authority_fail | authority_fail | authority_fail | authority_fail |
| 0.1-pq-signatures, classical | `pq-01-hybrid-with-pub` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1-pq-signatures, auto | `pq-01-hybrid-with-pub` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1-pq-signatures, pq-required | `pq-01-hybrid-with-pub` | pq_signature_fail | pq_signature_fail | pq_signature_fail | unsupported (unsupported_version) |
| 0.1-pq-signatures, classical | `pq-02-hybrid-without-pub-key-resolved` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1-pq-signatures, classical | `pq-03-hybrid-without-pub-key-unavailable` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1-pq-signatures, auto | `pq-03-hybrid-without-pub-key-unavailable` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1-pq-signatures, pq-required | `pq-03-hybrid-without-pub-key-unavailable` | pq_signature_fail | pq_signature_fail | pq_signature_fail | unsupported (unsupported_version) |
| 0.1-pq-signatures, classical | `pq-04-pq-signature-tampered` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1-pq-signatures, auto | `pq-04-pq-signature-tampered` | pq_signature_fail | pq_signature_fail | pq_signature_fail | unsupported (unsupported_version) |
| 0.1-pq-signatures, pq-required | `pq-04-pq-signature-tampered` | pq_signature_fail | pq_signature_fail | pq_signature_fail | unsupported (unsupported_version) |
| 0.1-pq-signatures, classical | `pq-05-kid-mismatch` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1-pq-signatures, auto | `pq-05-kid-mismatch` | pq_signature_fail | pq_signature_fail | pq_signature_fail | unsupported (unsupported_version) |
| 0.1-pq-signatures, pq-required | `pq-05-kid-mismatch` | pq_signature_fail | pq_signature_fail | pq_signature_fail | unsupported (unsupported_version) |
| 0.1-pq-signatures, classical | `pq-06-unknown-alg` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1-pq-signatures, auto | `pq-06-unknown-alg` | pq_signature_fail | pq_signature_fail | pq_signature_fail | unsupported (unsupported_version) |
| 0.1-pq-signatures, pq-required | `pq-06-unknown-alg` | pq_signature_fail | pq_signature_fail | pq_signature_fail | unsupported (unsupported_version) |
| 0.1-pq-signatures, classical | `pq-07-malformed-container` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1-pq-signatures, auto | `pq-07-malformed-container` | pq_signature_fail | pq_signature_fail | pq_signature_fail | unsupported (unsupported_version) |
| 0.1-pq-signatures, pq-required | `pq-07-malformed-container` | pq_signature_fail | pq_signature_fail | pq_signature_fail | unsupported (unsupported_version) |
| 0.1-pq-signatures, classical | `pq-08-no-container` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1-pq-signatures, auto | `pq-08-no-container` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1-pq-signatures, pq-required | `pq-08-no-container` | pq_signature_fail | pq_signature_fail | pq_signature_fail | unsupported (unsupported_version) |
| 0.1-pq-signatures, classical | `pq-09-container-stripped` | signature_fail | signature_fail | signature_fail | unsupported (unsupported_version) |
| 0.1-pq-signatures, auto | `pq-09-container-stripped` | signature_fail | signature_fail | signature_fail | unsupported (unsupported_version) |
| 0.1-pq-signatures, pq-required | `pq-09-container-stripped` | signature_fail | signature_fail | signature_fail | unsupported (unsupported_version) |
| 0.1-pq-signatures, classical | `pq-10-hybrid-chain-linked` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1-pq-signatures, auto | `pq-10-hybrid-chain-linked` | verify_pass | verify_pass | verify_pass | unsupported (unsupported_version) |
| 0.1-pq-signatures, pq-required | `pq-10-hybrid-chain-linked` | pq_signature_fail | pq_signature_fail | pq_signature_fail | unsupported (unsupported_version) |
| 0.1-cosign | `cs-01-cosign-exchange` | cosign_attached | cosign_attached | cosign_attached | n/a |
| 0.1-cosign | `cs-02-declined` | cosign_refused | cosign_refused | cosign_refused | n/a |
| 0.1-cosign | `cs-03-witness-not-counterparty` | cosign_invalid_response | cosign_invalid_response | cosign_invalid_response | n/a |
| 0.1-cosign | `cs-04-response-for-another-receipt` | cosign_invalid_response | cosign_invalid_response | cosign_invalid_response | n/a |
| 0.1-cosign | `cs-05-counterpart-pair` | pair_accept | pair_accept | pair_accept | n/a |
| 0.1-cosign | `cs-06-counterpart-hash-mismatch` | pair_reject | pair_reject | pair_reject | n/a |
| 0.1-cosign | `cs-07-counterpart-parties-not-mirrored` | pair_reject | pair_reject | pair_reject | n/a |
| 0.1-cosign | `cs-08-counterpart-category-mismatch` | pair_reject | pair_reject | pair_reject | n/a |
| 0.1-cosign | `cs-09-counterpart-amount-mismatch` | pair_reject | pair_reject | pair_reject | n/a |
| 0.1-cosign | `cs-10-counterpart-of-counterpart` | pair_reject | pair_reject | pair_reject | n/a |
| 0.1-cosign | `cs-11-empty-evidence-object` | cosign_invalid_response | cosign_invalid_response | cosign_invalid_response | n/a |
| 0.1-cosign | `cs-12-counterpart-link-with-chain-link-spelling` | pair_accept | pair_accept | pair_accept | n/a |
| 0.1-cosign | `cs-13-response-with-chain-link-spelling` | cosign_attached | cosign_attached | cosign_attached | n/a |
| 0.2-cosign | `cg-01-request-carries-its-grant` | accepted | accepted | accepted | receipt: verify_pass |
| 0.2-cosign | `cg-02-carried-grant-signed-by-the-agent` | invalid_receipt | invalid_receipt | invalid_receipt | receipt: authority_fail |
| 0.2-cosign | `cg-03-held-grant-wins` | invalid_receipt | invalid_receipt | invalid_receipt | receipt: authority_fail |
| 0.2-cosign | `cg-04-two-grants-one-receipt-id` | malformed_request | malformed_request | malformed_request | n/a |
| 0.2-cosign | `cg-05-nine-grants` | malformed_request | malformed_request | malformed_request | n/a |
| 0.2-cosign | `cg-06-revocation-is-the-receivers` | invalid_receipt | invalid_receipt | invalid_receipt | receipt: authority_fail |
| 0.2-cosign | `cg-07-empty-grants-member` | accepted | accepted | accepted | receipt: verify_pass |
| 0.2-cosign | `cg-08-grants-is-not-an-array` | malformed_request | malformed_request | malformed_request | n/a |
| 0.1-json | `01-duplicate-member-name` | parse_fail (duplicate_json_key) | parse_fail (duplicate_json_key) | n/a | parse_fail (duplicate_json_key) |
| 0.1-json | `02-integer-beyond-safe-range` | parse_fail (unsafe_integer) | parse_fail (unsafe_integer) | n/a | parse_fail (unsafe_integer) |
| 0.1-json | `03-integer-at-safe-limit` | verify_pass | verify_pass | n/a | parses |
