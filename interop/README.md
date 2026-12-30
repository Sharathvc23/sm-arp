# Receipt interoperability kit

`arp.interop-runner/0.1` is a test transport, not a receipt wire version.
The harness uses only the Python standard library and can invoke any implementation
that follows the [runner schema](runner.schema.json).

## Run the included implementations

From a checkout with the Python candidate installed:

```bash
npm --prefix sdk ci --ignore-scripts
npm --prefix sdk run build
python interop/check.py -- python -m conformance.task_runner
python interop/check.py -- node interop/node-runner.mjs
python interop/adversarial.py -- python -m conformance.task_runner
python interop/adversarial.py -- node interop/node-runner.mjs
```

The frozen corpus has 110 cases; the mutation corpus has 224 cases per implementation.
Expect zero failures. CI also rebuilds `vectors.json` with `generate_vectors.py`
and checks for drift. Fixture signing seeds are public test data, never production keys.

The experimental [evaluator corpus](../vectors/task-evaluation/0.1/python-signed.json)
is separate from the runner contract. Regenerate it with
`python -m interop.generate_evaluator_vectors`. Python tests check that the
frozen file has not drifted; Node tests verify the Python-signed pass, failure,
missing-evidence, stale, substitution and conflict cases. A deterministic Node
issuance test must reproduce the Python-signed pass statement byte for byte.

## Receipt verdicts across implementations

Two checks compare the receipt cores themselves. They need the `conformance` and `pq`
extras and a built `sdk/typescript`.

```bash
python -m interop.arp_matrix              # every vector under vectors/arp
python -m interop.arp_matrix --markdown   # the same, printed as a table
python -m interop.arp_fuzz                # seeded random receipts, --seed N to vary
```

`arp_matrix` runs each vector through `sm_arp`, the Node SDK and the harness in
`conformance/arp`, and fails unless each gives the documented verdict. Where a vector
needs something the Node SDK does not implement (`arp/0.1`, a reversal, a post-quantum
signature, a DAT), Node must refuse it as `unsupported` with a named reason. `n/a` marks
a message Node has no function for: the co-sign exchange. `arp_fuzz` compares canonical
bytes, `amount.cents`, timestamps and the size limits, and asserts the two known
differences it lists.

## Implement a runner

Read one UTF-8 JSON object per line on stdin and write exactly one JSON object per
line on stdout. Send diagnostics to stderr. A request line is limited to 1,048,576
bytes. Reject duplicate members, invalid Unicode and unsupported numeric values.

```json
{"operation":"canonicalize","input":{"b":2,"a":1},"context":{}}
```

Response:

```json
{"result":{"canonical":"{\"a\":1,\"b\":2}"}}
```

| Operation | Input | Result |
|---|---|---|
| `canonicalize` | Bounded JSON value | `canonical`: RFC 8785 JSON string |
| `receipt.hash` | Signed ARP receipt | `digest`: chain-link hash; no validity claim |
| `task.verify` | Bundle object or JSON string | Exchange result fields |
| `foreign.verify` | Foreign receipt object or JSON string | External signature/authority report |

Invalid transport/configuration returns `{"error":"invalid_request"}`. That
includes a `receipt.hash` input that is not an object and a `now` that is not a
timestamp string. A reply is one line ended by a line feed; it may contain
U+2028, U+2029 or U+0085 unescaped, so split replies on the line feed only.
An over-limit request returns `{"error":"request_limit"}` and ends the runner.
Invalid receipt evidence normally returns a failing verification result.

For `task.verify`, context uses the [API fields](../docs/task-api.md), encoded as:

- `artifacts`: object mapping digests to standard-base64 bytes.
- `grants`: object mapping receipt IDs to signed grants; `revocations`: receipt array.
- `now`: RFC 3339 timestamp with an offset.
- `foreign_keys`: array of `{issuer, method, key}`, where `key` is standard-base64
  raw Ed25519 public-key bytes.
- `foreign_grants`: array of `{reference, principal, grant}`. The adapter treats
  this caller context as its trusted resolver data, never as receipt-supplied trust.

For `foreign.verify`, use `foreign_keys`, optional `expected`, `foreign_grants`,
`require_authority` and `clock_skew_ms`. Context is supplied by the test harness;
production applications must establish its trust independently.

Run another implementation with:

```bash
python interop/check.py -- /absolute/path/to/your-runner
python interop/adversarial.py -- /absolute/path/to/your-runner
```

Record the implementation revision, runtime, corpus revision and resulting report.
The harness compares specified expected fields and preserves Boolean types.
A pass covers those cases; it does not prove full protocol conformance or award
a badge. Python and Node are maintained in the same project. The upstream-signed
foreign fixture demonstrates format interoperability, not an independently
maintained implementation of this task profile.
