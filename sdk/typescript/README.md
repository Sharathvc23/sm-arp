# @stellarminds/sm-arp

Node SDK for the Agency Receipt Protocol (`arp/0.2`): Ed25519 `did:key` identities,
RFC 8785 canonical JSON, and issuing, verifying, chaining and witnessing receipts.
Node ≥22.

Task acceptance, evaluator attestations and task status live in the separate
package [`@stellarminds/sm-arp-task`](../typescript-task), which depends on this one.

## Verifying a receipt

```js
import { parseJson, verifyAsRelyingParty, verifyReceipt } from "@stellarminds/sm-arp";

const receipt = parseJson(text, true); // refuses duplicate members and unsafe integers

// Is it a valid arp/0.2 receipt, as far as what I hold shows?
verifyReceipt(receipt, { grants, revocations });

// May I act on it now? Refuses when anything it needs is missing.
const result = verifyAsRelyingParty(receipt, {
  now: new Date(),
  expected_categories: ["purchase"],
  grants, // Map of receipt_id to authority_granted receipt
  revocations, // the authority_revoked receipts you hold; [] says "none"
  revocations_complete_as_of: askedTheFeedAt, // your statement: no earlier one is missing
  prior, // the issuer's previous receipt, or expect_genesis: true
});
result; // { ok, stage, reason }
```

Both return a verdict for any receipt and throw `TypeError` for a mistake in the options,
an unknown option name included. The options and the reasons of a refusal at stage
`policy` are those of [`policy.md`](../../spec/arp/0.2/policy.md).

- **`stage: "unsupported"` is a refusal.** This SDK implements `arp/0.2` only: no
  `arp/0.1`, no reversals, no post-quantum signatures, no DATs. A receipt that needs one
  of them is refused with a reason such as `unsupported_version`. The Python library can
  verify it.
- **`checkReceipt` is not a verification.** It throws on a malformed or wrongly signed
  receipt and returns nothing. It does not look at grants, so it accepts a purchase whose
  grant is missing, expired or revoked. Use `verifyReceipt`.
- **Replays, amounts.** Nothing here detects a receipt you have seen before or limits an
  amount.

Version `0.9.2`; npm publication is a separate step from the PyPI release. See
[PUBLISHING.md](../../PUBLISHING.md).
