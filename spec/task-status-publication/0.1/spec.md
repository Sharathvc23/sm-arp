# Task status monitor publication 0.1

Status: experimental Python export envelope. It does not change the signed
`task-status/0.1` checkpoint or monitor attestation.

A publication is an RFC 8785 canonical JSON object with exactly `format`,
`checkpoint`, and `attestation`. Its format is
`arp.task-status-publication/0.1`. The checkpoint is a signed
`arp.task-status-checkpoint/0.1`; the attestation is a signed
`arp.task-status-monitor/0.1`. The attestation's `checkpoint_digest` must equal
SHA-256 of the complete canonical signed checkpoint. A verifier must receive
the expected log DID and monitor DID independently and verify both signatures.
The wrapper has no separate signature or observation-time claim.

The reference worker stores its signed attestation before exporting this
envelope. An operator can reconcile all stored attestations to immutable files
after a crash. Files are named by checkpoint digest and are created without
overwriting an existing file; a different existing value is an error. The
reference export directory is private. Its operator decides whether and how
to distribute verified publications to relying parties. Conflict evidence is
exported privately under `conflicts/` for review. Publishing an older
attestation does not establish that its branch remains current after a fork.
