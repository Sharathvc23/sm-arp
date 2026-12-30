# ARP v0.2 Changelog

The wire identifier is `arp/0.2`. Like `arp/0.1` it is a working draft: changes
accumulate here against the latest `main`.

## Unreleased — local policy, documented

No rule changes and every existing vector keeps its outcome.

- New informative document `policy.md`: opt-in checks for a relying party (expected
  version and category, grant dated before the action, evidence about revocation, a
  strict preset), with 22 vectors in `vectors/arp/0.2-policy/`. `spec.md` §2, §4, §6, §7
  and §8 point to it.
- §7: the vector table lists `33` to `35`, which were in the corpus and not in the table.
  New vector `36-issued-at-hour-24` (schema_fail): spec 0.1 §3.3 already refused the
  value, and one date parser accepts it. The corpus is 36 vectors.
- §9: "deferred and unknown outcomes" is an open question. §9.1 suggests an amount limit
  for a later version. It is not normative.

## Initial draft

- `arp/0.2` is `arp/0.1` plus two rules a verifier applies to receipts of this version
  (`spec.md` §3, §4). The envelope does not change.
- §3: an `authority_granted` or `authority_revoked` receipt is issued by its principal.
  The delegate exception of `arp/0.1` §4.5 step 3a does not exist in this version.
- §4: a receipt in a high-stakes category (`purchase`, `payment_sent`,
  `payment_received`, `commitment_entered`) names its grant, and a verifier that does
  not hold a valid one rejects the receipt.
- §2: a verifier rejects a version it does not implement, and keeps verifying
  `arp/0.1` receipts by the `arp/0.1` rules. The issuer chooses the version, so a
  relying party that needs these rules accepts only `arp/0.2` where it needs them.
- §5: the co-sign request and response of `../0.1/cosign.md` may carry the grants a
  receipt relies on, in an optional `grants` member.
- §4 item 2: the grant is itself a valid receipt of a version the verifier implements,
  and its outcome is `completed`.
- §2 item 4, §6: the issuer chooses the category as well as the version. What the rules
  do not establish is listed in §6.
- Schema: `schema/arp/0.2/receipt.schema.json`. Vectors: `vectors/arp/0.2/` (32 at the time) and
  `vectors/arp/0.2-cosign/` (8, for §5), run by `conformance/arp/test_arp_v02.py`.
