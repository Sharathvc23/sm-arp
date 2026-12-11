# Task status checkpoint conflict 0.1

Status: experimental Python reference. This evidence object is separate from
the `task-status/0.1` monitor attestation.

Every object has `format=arp.task-status-conflict/0.1`, `log_id`, `kind`,
`first_checkpoint`, and `second_checkpoint`. Both checkpoints must have valid
operator signatures under the same independently trusted `log_id`.

For `kind=same_size`, these are the only fields. Equal `tree_size` with a
different `log_root` or `map_root` is a conflict; different signatures or
timestamps alone are not.

For `kind=prefix_conflict`, sizes differ and the object also has `event_index`,
`first_event`, `first_path`, `second_event`, and `second_path`. The events
differ at an index below both tree sizes, and each RFC 9162 Merkle inclusion
path binds its event to the corresponding signed `log_root`. The artifact
proves two signed histories disagree at a shared position. A larger checkpoint
without matching-prefix evidence is `unresolved`, not a fork. This format
carries no independent timestamp or assertion about unregistered records.
