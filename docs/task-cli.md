# Offline task acceptance command

The Python `sm-arp-task 0.1.0rc1` source/build candidate installs `arp-task`. The
command verifies a `task-acceptance/0.1` exchange without fetching evidence.
Registry publication is a separate release step. For the SDK context and record
builders, see the [task API](task-api.md) and [profile](../spec/task-acceptance/0.1/spec.md).
From a checkout, install it with `python -m pip install -e . -e ./packages/sm-arp-task`.

```sh
arp-task verify exchange.json \
  --agreement 'sha256:<64 lowercase hex digits>' \
  --delivery 'sha256:<64 lowercase hex digits>' \
  --artifact 'sha256:<artifact digest>=./artifact.bin'
```

Replace the example digests with actual values. The agreement and delivery
chain-link hashes must come from a source the verifier already trusts, such as
its own log or an independently authenticated counterparty message. The artifact
file must contain the bytes being accepted; repeat `--artifact DIGEST=PATH` for
every selected artifact. The command checks declared size and SHA-256 digest.
It never downloads an artifact from a receipt's `ref` locator.

Supply any additional evidence the verification depends on:

| Option | Input |
|---|---|
| `--grant PATH` | Independently held signed ARP grant; repeat for each grant. Bundled grants are also verified. |
| `--revocation PATH` | Held signed ARP withdrawal; repeat for every known withdrawal. |
| `--foreign-key ISSUER METHOD BASE64` | Caller-trusted 32-byte Ed25519 public key binding for Agent Receipts evidence. Repeat as needed. |
| `--foreign-grant REF=PATH` | Caller-resolved Agent Receipts grant for a foreign authority reference. Repeat as needed. |
| `--now RFC3339` | Apply the profile's live ±300-second freshness window at this instant. Omit for historical audit. |

Foreign evidence triggers the strict foreign-authority check. The caller must
establish the foreign key binding and grant source independently; a key or grant
in an incoming exchange is not enrolled as trusted by this command. See the
[foreign adapter](agent-receipts-interop.md) for its supported evidence. The
command verifies Ed25519 signatures under a fixed `classical` policy, stated as
`signature_policy` in its JSON output. For a trusted post-quantum policy, use the
Python SDK with `pq_policy="pq-required"` and issuer-bound key inputs.

The command prints the SDK's `ok`, `accepted`, `state`, `reason`, `checks`,
`agreement` and `delivery` fields as JSON, plus `signature_policy`. Exit status
is `0` only when `accepted=true` with matching supplied artifact bytes. Status
`1` means the exchange is valid but is not accepted, for example because a
decision or artifact file is missing. Status `2` means invalid or untrusted
evidence, or an input error; input errors go to stderr. Inspect the JSON fields
to distinguish states. `ok=true` alone does not mean acceptance.

Verification covers supplied evidence only. It does not execute criterion
verifiers, establish real-world completion, discover disputes or revocations,
prove the selected delivery is latest, or provide independent timestamp proof.
The command limits each JSON input to 1 MiB, each artifact file to 64 MiB, and
all artifact files together to 256 MiB. The SDK parser also applies the
profile's depth and node bounds and rejects duplicate JSON members.
