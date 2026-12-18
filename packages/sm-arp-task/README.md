# sm-arp-task

Task acceptance on top of [Agency Receipt Protocol](https://github.com/Sharathvc23/sm-arp)
receipts. Record an agreement, bind delivered artifacts to its criteria, and keep the
recipient's signed acceptance, rejection or dispute. Verification runs offline.

`sm-arp` answers *did it happen?* This package answers *was the agreed work delivered
and accepted?* It depends on `sm-arp`; `sm-arp` does not depend on it.

## Packages and status

| Language | Package | Location | Built on |
|---|---|---|---|
| Python | `sm-arp-task 0.1.0rc1` | [`packages/sm-arp-task`](.) | `sm-arp 0.9.0rc1` |
| Node | `@stellarminds/sm-arp-task 0.1.0-rc.1` | [`sdk/typescript-task`](../../sdk/typescript-task) | `@stellarminds/sm-arp 0.9.0-rc.1` |

Both add `task-acceptance/0.1` over `arp/0.2`. These are source/build candidates;
this page does not announce registry publication. Package and wire versions are
separate, and the package releases from `task-v<version>` tags, apart from `sm-arp`.
The task-status and evaluator profiles are experimental. Specifications live in the
repository root under `spec/task-*`, with shared vectors under `vectors/`.

```python
from sm_arp import Identity
from sm_arp_task import create_agreement, record_delivery, issue_decision, verify_exchange
```

## What it covers

- **Agreement:** bind the task, parties and criteria; obtain the provider's co-signature.
- **Delivery:** bind artifact bytes and delivery revisions to that agreement.
- **Decision:** record the recipient or agreed assessor's acceptance, partial acceptance or rejection.
- **Evidence:** attach original Agent Receipts 0.7.0 evidence through a verified reference.
- **Verification:** supply trusted agreement/delivery hashes, artifact bytes and authority context.

`verify_exchange(...).ok` reports validity of supplied evidence. Check `.accepted`
for acceptance with matching artifact bytes. Criterion results are attestations;
the verifier does not execute the criteria or prove real-world completion.

The Python package also installs an offline verifier command, `arp-task`. Supply agreement
and delivery chain-link hashes from your own trusted record and the artifact bytes:

```sh
arp-task verify exchange.json --agreement "$AGREEMENT_HASH" \
  --delivery "$DELIVERY_HASH" --artifact "$ARTIFACT_DIGEST=./artifact.bin"
```

Exit `0` means accepted with matching artifact bytes; `1` means valid but not
accepted; `2` means invalid, untrusted or an input error. The command checks
Ed25519 signatures under a fixed classical policy. See the
[command reference](../../docs/task-cli.md) for evidence options and assurance limits.

Start with the [runnable Python and Node examples](../../examples/README.md),
[task contract](../../spec/task-acceptance/0.1/spec.md), [API reference](../../docs/task-api.md),
[foreign adapter](../../docs/agent-receipts-interop.md) and [interoperability kit](../../interop/README.md).
The experimental Python and Node [task status proof](../../spec/task-status/0.1/spec.md) adds a
signed checkpoint, latest registered task-bundle view, and monitor replay. It
reports accepted status only as of that checkpoint and within registered bundles;
it does not establish complete submission. Python includes a SQLite-backed
reference producer and a
[durable monitor worker](../../docs/task-status-monitor.md) with a checkpoint-pinned,
authenticated feed, peer comparison and signed registration acknowledgments.
Operators can reconcile signed attestations and fork evidence into private,
immutable files for independent verification. The worker retains verified
history before attesting; an independent operator
must control its key and storage for independent assurance. The
experimental Python and Node [evaluator attestation](../../spec/task-evaluation/0.1/spec.md) separately
authenticates criterion results under caller-pinned evaluator policy and evidence
bytes. The [assurance roadmap](../../docs/task-assurance-roadmap.md) covers privacy,
durable services and cross-language verification.
Python includes atomic `TaskLog` decision retries. Node does not implement SQLite
storage, reversals or post-quantum verification. See the
[capability matrix](../../docs/task-api.md#capability-matrix).

See also this package's [changelog](CHANGELOG.md) and [threat model](THREATMODEL.md).
