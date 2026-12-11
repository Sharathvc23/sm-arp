# Receipts: four agents, one visible outcome

At `receipts.stellarminds.ai`, a requester, supplier, inspector and monitor
work through a parts delivery. Visitors can run the same exchange for a home
repair, a café refrigerator or a warehouse robot. A matching part is accepted;
a wrong part is rejected. Every run offers the full portable JSON record.

Each role runs as a separate Railway service with its own Ed25519 key. Each
service registers a key-anchored agent card in NANDA Index v3. The requester
resolves the other agents on every run and verifies the pinned Index signature,
subject registration intent, inclusion path, expected address, and agent card
before contacting them. The requester and monitor each keep their own SQLite
volume. The requester publishes a signed task-status checkpoint; the monitor
replays its read-only feed and signs an attestation.

Each registered card is an A2A v1.0 Agent Card at
`/.well-known/agent-card.json`. It advertises the role's skill, bearer-token
security, and streaming support over JSON-RPC and HTTP+JSON. The four services
offer A2A Server-Sent Events at `/a2a/v1` (`SendStreamingMessage`) and
`/message:stream`. The requester uses the JSON-RPC stream for each live agent
exchange and waits for a completed task before using its JSON artifact.

The three cases use demonstration part data. The robot case is not connected
to a robot, and the exchange does not prove physical delivery. The monitor
has separate service identity and storage within the same Railway project;
independent operation requires a different operator to control its key and
storage. NANDA Index registration authenticates an address, not agent quality
or a completed task. The current Index client pins one root key and fails
closed on rotation; update the pinned root only after checking the Index's
signed rotation chain out of band.

## Run locally

Install the repository and web dependencies:

```sh
python -m pip install -e . 'fastapi>=0.115,<1' 'uvicorn>=0.34,<1' 'httpx>=0.28,<1' 'a2a-sdk[http-server]==1.4.1'
pytest -q tests/test_live_receipts_demo.py
```

`Dockerfile.receipts` runs one role per service. Set `RECEIPTS_ROLE` to
`requester`, `supplier`, `inspector`, or `monitor`. Each role needs its own
base64 32-byte `RECEIPTS_SEED`, its public `RECEIPTS_URL`, and the shared
`RECEIPTS_PEERS` JSON map of `{role: {id, did, url}}`. Set
`NANDA_INDEX_URL`, `NANDA_INDEX_ROOT_KEY`, and separate random values for
`RECEIPTS_AGENT_TOKEN`, `RECEIPTS_ADMIN_TOKEN`, and `RECEIPTS_FEED_TOKEN`.
`RECEIPTS_NAMES` is an optional JSON map for the four display names.
Mount `/data` for the requester and monitor; set `RECEIPTS_DATA_DIR=/data`.
Set `RAILWAY_DOCKERFILE_PATH=Dockerfile.receipts` on each Railway service.

After the four HTTPS endpoints are healthy, register each agent with an
authenticated `POST /admin/register`. The public `GET /api/discovery` then
shows whether each registered pointer verifies. Registration IDs are
`urn:ai:key:<subject_key>/receipts-<role>`; no DNS ownership claim is implied.

The requester offers `POST /api/run` with `{"case_id":"home|cafe|robot",
"wrong_part":false|true}`. `GET /api/runs/<id>` returns the receipts, evaluator
statement, status proof, and monitor attestation. The UI's "View full JSON"
expands the same record.
