# Task status registration acknowledgment 0.1

Status: experimental Python reference. This detached object does not change
`task-status/0.1` proofs or monitor attestations.

An acknowledgment has exactly `format`, `log_id`, `agreement`, `bundle_digest`,
`event_index`, `accepted_at`, `inclusion_deadline`, and `signature`. Its format
is `arp.task-status-registration/0.1`. The two digests are lowercase `sha256:`
values, the index is a nonnegative integer, and both times are strict RFC 3339
instants with deadline at or after acceptance. The Ed25519 signature covers
`"ARP task status registration 0.1\0"` followed by RFC 8785 canonical JSON
of the object without `signature`. The relying party pins `log_id` separately.

The SQLite producer inserts the event and signed acknowledgment in one
transaction. Retrying the same bundle returns the first acknowledgment and
preserves its original deadline. Registration order, not the producer's
asserted time, determines the promised index.

For a challenge, verify the acknowledgment, a trusted signed checkpoint with
`tree_size > event_index`, and an inclusion proof for that exact index. A
matching agreement and bundle digest means `included`; a different valid
included event means `conflict`. Invalid input means `invalid`. A checkpoint
below the index whose `observed_at` is later than `inclusion_deadline` means
`deadline_missed`: the operator signed both the promise and a later-dated tree
that does not reach the promised index, so the two signatures alone show the
breach. Any other checkpoint below the index means `unresolved`. Both times are
the operator's own assertions; an operator that stops publishing, or dates its
checkpoints early, produces no such evidence. Feed silence needs independent
time and availability evidence; this profile does not make silence a
cryptographic omission proof.
