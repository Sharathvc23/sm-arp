# Runnable examples

The [live receipts demo](live_receipts/README.md) runs four agents with NANDA
Index discovery, signed acceptance and rejection, and a status monitor across
personal, small-business, and physical-world cases.

The task examples require the Python `0.9.0rc1` / Node `0.9.0-rc.1` source candidates.
Python ≥3.11; Node ≥22. From this checkout:

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install .
python examples/receipts/task.py > python-exchange.json

npm --prefix sdk/typescript ci --ignore-scripts
npm --prefix sdk/typescript run build
node examples/receipts/task.mjs > node-exchange.json
```

Each task example creates fresh identities, an agreement with provider confirmation,
a delivery and an acceptance decision, then verifies the exchange. Output is
`{bundle, context}`; artifact bytes in the exported demonstration context are base64.
The examples use fixed historical timestamps and omit live freshness checking.
Their criterion result is a demonstration attestation, not an executed test.

The examples know their locally created agreement and delivery hashes. A receiver
must obtain its pins independently; copying the incoming example context into
production would trust the sender's choice of task and revision.

[foreign.py](receipts/foreign.py) verifies a foreign receipt using explicitly
supplied issuer, method and base64 public key:

```bash
python examples/receipts/foreign.py receipt.json \
  --issuer did:agent:provider --method 'did:agent:provider#key-1' \
  --key-base64 "$PUBLIC_KEY_BASE64"
```

That command verifies schema/signature only; authority, chain and custody remain
unchecked. See the [adapter contract](../docs/agent-receipts-interop.md).

[full_set_demo.py](full_set_demo.py) covers the existing ARP/VRP library: signing,
chains, corroboration, reputation, Merkle roots and attestations. Run with
`python examples/full_set_demo.py` from an environment containing its dependencies.

For cross-language and adversarial checks, use the [interoperability kit](../interop/README.md).
