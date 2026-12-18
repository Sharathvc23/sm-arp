# sm-arp-task

Task acceptance on top of [Agency Receipt Protocol](https://github.com/Sharathvc23/sm-arp)
receipts. Record an agreement, bind delivered artifacts to its criteria, and keep the
recipient's signed acceptance, rejection or dispute. Verification runs offline.

`sm-arp` answers *did it happen?* This package answers *was the agreed work delivered
and accepted?* It depends on `sm-arp`; `sm-arp` does not depend on it.

```sh
pip install sm-arp-task
arp-task verify exchange.json --agreement "$AGREEMENT_HASH" \
  --delivery "$DELIVERY_HASH" --artifact "$ARTIFACT_DIGEST=./artifact.bin"
```

Status: release candidate `0.1.0rc1`. The task-status and evaluator profiles are
experimental. Specifications live in the repository root under `spec/task-*`, with
shared vectors under `vectors/`.

```python
from sm_arp import Identity
from sm_arp_task import create_agreement, record_delivery, issue_decision, verify_exchange
```

See the [task contract](../../spec/task-acceptance/0.1/spec.md),
[API reference](../../docs/task-api.md) and [command reference](../../docs/task-cli.md).
