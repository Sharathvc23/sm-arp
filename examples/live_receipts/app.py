"""Live four-agent parts-delivery demo. One image runs one role per service."""

from __future__ import annotations

import base64
import hmac
import json
import os
import sqlite3
import threading
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from google.protobuf.json_format import MessageToDict
from pydantic import BaseModel
from starlette.requests import Request

from sm_arp import (
    Identity,
    artifact,
    attach_witness,
    build_action,
    chain_link,
    create_agreement,
    issue_receipt,
    witness_receipt,
)
from sm_arp.task_acceptance import (
    digest,
    export_bundle,
    issue_decision,
    record_delivery,
    verify_exchange,
)
from sm_arp.task_evaluator import evaluator_policy_digest, issue_evaluation, verify_evaluations
from sm_arp.task_status import verify_task_status
from sm_arp.task_status_feed import SqliteTaskStatusFeed, StatusFeedClient
from sm_arp.task_status_monitor import TaskStatusMonitor
from sm_arp.task_status_store import SqliteTaskStatusLog

from .a2a_service import add_routes, agent_card, stream_call, validate_card
from .index import agent_id, register, resolve

CASES = {
    "home": {
        "label": "Personal · home appliance",
        "task": "Replace a washing machine pump",
        "sku": "PUMP-42",
        "unit": "pump",
    },
    "cafe": {
        "label": "Small business · café",
        "task": "Restore the café refrigerator",
        "sku": "COOL-17",
        "unit": "compressor",
    },
    "robot": {
        "label": "Enterprise · warehouse robot",
        "task": "Return a warehouse robot to service",
        "sku": "RBAT-88",
        "unit": "battery",
    },
}
ROLES = ("requester", "supplier", "inspector", "monitor")
NAMES = {
    **{"requester": "Ari", "supplier": "Bela", "inspector": "Cora", "monitor": "Dax"},
    **json.loads(os.getenv("RECEIPTS_NAMES", "{}")),
}
INDEX_URL = os.getenv(
    "NANDA_INDEX_URL", "https://nanda-index-v3-production-63f1285f.up.railway.app"
)
ROOT_KEY = os.getenv("NANDA_INDEX_ROOT_KEY", "")
ROLE = os.getenv("RECEIPTS_ROLE", "requester")
SELF_URL = os.getenv("RECEIPTS_URL", "").rstrip("/")
SEED = base64.b64decode(os.getenv("RECEIPTS_SEED", "")) if os.getenv("RECEIPTS_SEED") else b""
TOKEN = os.getenv("RECEIPTS_AGENT_TOKEN", "")
ADMIN_TOKEN = os.getenv("RECEIPTS_ADMIN_TOKEN", "")
FEED_TOKEN = os.getenv("RECEIPTS_FEED_TOKEN", "")
DATA_DIR = Path(os.getenv("RECEIPTS_DATA_DIR", "/data"))
PEERS = json.loads(os.getenv("RECEIPTS_PEERS", "{}"))

if ROLE not in ROLES:
    raise ValueError("invalid_role")
if SEED and len(SEED) != 32:
    raise ValueError("invalid_seed")

identity = Identity.from_seed(SEED) if SEED else None
app = FastAPI(title="Receipts · Stellarminds", docs_url=None, redoc_url=None)
write_lock = threading.Lock()


@app.middleware("http")
async def protect_a2a(request: Request, call_next):
    path = request.url.path
    a2a_path = (
        path == "/a2a/v1"
        or path.startswith(("/message:", "/tasks"))
        or path == "/extendedAgentCard"
    )
    if a2a_path:
        supplied = request.headers.get("authorization")
        if not TOKEN or not supplied or not hmac.compare_digest(supplied, "Bearer " + TOKEN):
            return JSONResponse({"detail": "unauthorized"}, status_code=401)
        length = request.headers.get("content-length")
        if length and int(length) > 1_000_000:
            return JSONResponse({"detail": "request_too_large"}, status_code=413)
    return await call_next(request)


def _identity() -> Identity:
    if identity is None:
        raise HTTPException(503, "agent_identity_unconfigured")
    return identity


def _auth(supplied: str | None, expected: str) -> None:
    if not expected or not supplied or not hmac.compare_digest(supplied, "Bearer " + expected):
        raise HTTPException(401, "unauthorized")


def _role(required: str) -> None:
    if required != ROLE:
        raise HTTPException(404, "unknown_endpoint")


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _peer(role: str) -> str:
    config = PEERS.get(role)
    if (
        not isinstance(config, dict)
        or not config.get("id")
        or not config.get("url")
        or not ROOT_KEY
    ):
        raise HTTPException(503, "discovery_unconfigured")
    card_url = resolve(
        INDEX_URL,
        config["id"],
        ROOT_KEY,
        expected_url=config["url"].rstrip("/") + "/.well-known/agent-card.json",
    )
    base = card_url.removesuffix("/.well-known/agent-card.json")
    with httpx.Client(timeout=10) as client:
        card_response = client.get(card_url)
        card_response.raise_for_status()
        card = card_response.json()
    validate_card(card, role=role, name=NAMES[role], base_url=base)
    return base


def _post(role: str, operation: str, payload: dict) -> dict:
    base = _peer(role)
    return stream_call(base, TOKEN, operation, payload)


def _store() -> SqliteTaskStatusLog:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    return SqliteTaskStatusLog(DATA_DIR / "status.sqlite", _identity())


def _feed() -> SqliteTaskStatusFeed:
    return SqliteTaskStatusFeed(DATA_DIR / "status.sqlite", trusted_log_did=_identity().did)


def _monitor() -> TaskStatusMonitor:
    requester = PEERS.get("requester", {})
    trusted = requester.get("did")
    if not trusted:
        raise HTTPException(503, "requester_identity_unconfigured")
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    return TaskStatusMonitor(
        DATA_DIR / "monitor.sqlite", signer=_identity(), trusted_log_did=trusted
    )


def _db() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DATA_DIR / "runs.sqlite", timeout=20)
    connection.execute(
        "CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, "
        "case_id TEXT NOT NULL, result TEXT NOT NULL, story BLOB NOT NULL)"
    )
    connection.execute(
        "CREATE TABLE IF NOT EXISTS quota (window TEXT PRIMARY KEY, count INTEGER NOT NULL)"
    )
    return connection


def _quota(connection: sqlite3.Connection) -> None:
    window = datetime.now(UTC).strftime("%Y%m%d%H")
    connection.execute(
        "INSERT INTO quota(window,count) VALUES (?,1) "
        "ON CONFLICT(window) DO UPDATE SET count=count+1",
        (window,),
    )
    count = connection.execute("SELECT count FROM quota WHERE window=?", (window,)).fetchone()[0]
    if count > 60:
        raise HTTPException(429, "demo_hourly_limit")


@app.get("/health")
def health() -> dict:
    return {
        "ok": bool(identity),
        "role": ROLE,
        "agent_id": agent_id(SEED, ROLE) if identity else None,
    }


@app.get("/.well-known/agent-card.json")
def card() -> dict:
    _identity()
    return MessageToDict(agent_card(ROLE, NAMES[ROLE], SELF_URL))


@app.post("/admin/register")
def register_agent(authorization: str | None = Header(default=None)) -> dict:
    _auth(authorization, ADMIN_TOKEN)
    if not SELF_URL:
        raise HTTPException(503, "agent_url_unconfigured")
    result = register(INDEX_URL, SEED, ROLE, SELF_URL + "/.well-known/agent-card.json")
    return {
        "id": agent_id(SEED, ROLE),
        "seq": result["record"]["seq"],
        "leaf_index": result["leaf_index"],
    }


@app.get("/api/discovery")
def discovery() -> dict:
    found = {}
    for role in ROLES:
        try:
            found[role] = {"id": PEERS[role]["id"], "url": _peer(role), "verified": True}
        except Exception as exc:
            found[role] = {"verified": False, "reason": str(exc)[:100]}
    return found


class SupplyRequest(BaseModel):
    agreement: dict
    grant: dict
    sku: str
    wrong_part: bool
    case_id: str


@app.post("/api/supply")
def supply(body: SupplyRequest, authorization: str | None = Header(default=None)) -> dict:
    _role("supplier")
    _auth(authorization, TOKEN)
    if body.case_id not in CASES or body.sku != CASES[body.case_id]["sku"]:
        raise HTTPException(400, "invalid_case")
    checked = witness_receipt(
        body.agreement,
        _identity(),
        confirm=lambda _: True,
        grants={body.grant["receipt_id"]: body.grant},
    )
    if not checked.ok or not checked.witness:
        raise HTTPException(400, "agreement_not_authorized")
    agreement = body.agreement
    if not attach_witness(agreement, checked.witness):
        raise HTTPException(400, "witness_attach_failed")
    actual = "WRONG-99" if body.wrong_part else body.sku
    data = json.dumps(
        {
            "ordered_sku": body.sku,
            "delivered_sku": actual,
            "case_id": body.case_id,
            "handling": "simulated delivery evidence",
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    delivery = record_delivery(
        _identity(),
        agreement,
        artifacts=[artifact("part", data, "application/json")],
        issued_at=_now(),
    )
    return {
        "agreement": agreement,
        "delivery": delivery,
        "artifact": base64.b64encode(data).decode(),
    }


class InspectRequest(BaseModel):
    agreement: dict
    delivery: dict
    artifact: str
    policy: dict
    expected_sku: str


@app.post("/api/inspect")
def inspect(body: InspectRequest, authorization: str | None = Header(default=None)) -> dict:
    _role("inspector")
    _auth(authorization, TOKEN)
    raw = base64.b64decode(body.artifact, validate=True)
    if len(raw) > 4096 or digest(raw) not in {
        item["digest"]
        for item in body.delivery["extensions"]["agencyreceipts.ai.task_acceptance"]["artifacts"]
    }:
        raise HTTPException(400, "artifact_mismatch")
    part = json.loads(raw)
    passed = (
        part.get("ordered_sku") == body.expected_sku
        and part.get("delivered_sku") == body.expected_sku
    )
    evaluation = issue_evaluation(
        _identity(),
        body.agreement,
        body.delivery,
        body.policy,
        criterion_id="correct_part",
        result="pass" if passed else "fail",
        evidence_digests=[digest(raw)],
        observed_at=_now(),
    )
    return {"evaluation": evaluation, "result": "pass" if passed else "fail"}


class RunRequest(BaseModel):
    case_id: str
    wrong_part: bool = False


@app.post("/api/run")
def run(body: RunRequest) -> dict:
    _role("requester")
    if body.case_id not in CASES:
        raise HTTPException(400, "invalid_case")
    with write_lock:
        with _db() as connection:
            _quota(connection)
        case = CASES[body.case_id]
        signer = _identity()
        supplier = PEERS["supplier"]["did"]
        inspector = PEERS["inspector"]["did"]
        task_id = "parts-" + uuid.uuid4().hex
        grant = issue_receipt(
            signer,
            principal_did=signer.did,
            version="arp/0.2",
            issued_at=_now(),
            action=build_action(
                category="authority_granted",
                human_summary="Authorize this parts request.",
                machine_payload={
                    "granted_to_did": signer.did,
                    "granted_scope": ["commitment_entered"],
                    "grant_expires_at": (datetime.now(UTC) + timedelta(hours=1)).strftime(
                        "%Y-%m-%dT%H:%M:%SZ"
                    ),
                },
            ),
        )
        criterion = {
            "id": "correct_part",
            "description_digest": digest(("Match ordered part " + case["sku"]).encode()),
            "verifier": "sku-match",
            "verifier_version": "1",
            "required": True,
        }
        agreement = create_agreement(
            signer,
            principal_did=signer.did,
            provider_did=supplier,
            provider_principal_did=supplier,
            task_id=task_id,
            task_digest=digest(
                json.dumps({"case": body.case_id, "sku": case["sku"]}, sort_keys=True).encode()
            ),
            criteria=[criterion],
            grant_id=grant["receipt_id"],
            issued_at=_now(),
        )
        supplied = _post(
            "supplier",
            "supply",
            {
                "agreement": agreement,
                "grant": grant,
                "sku": case["sku"],
                "wrong_part": body.wrong_part,
                "case_id": body.case_id,
            },
        )
        agreement, delivery = supplied["agreement"], supplied["delivery"]
        raw = base64.b64decode(supplied["artifact"], validate=True)
        policy = {
            "format": "arp.task-evaluator-policy/0.1",
            "rules": {
                "correct_part": {
                    "evaluators": [inspector],
                    "implementation_digest": digest(b"sku-match/1"),
                    "input_digest": digest(case["sku"].encode()),
                    "environment_digest": digest(b"receipts-demo/1"),
                }
            },
        }
        inspected = _post(
            "inspector",
            "inspect",
            {
                "agreement": agreement,
                "delivery": delivery,
                "artifact": supplied["artifact"],
                "policy": policy,
                "expected_sku": case["sku"],
            },
        )
        evaluation = inspected["evaluation"]
        accepted = inspected["result"] == "pass"
        decision = issue_decision(
            signer,
            agreement,
            delivery,
            decision="accepted" if accepted else "rejected",
            accepted_artifacts=["part"] if accepted else [],
            results=[
                {
                    "criterion_id": "correct_part",
                    "status": "pass" if accepted else "fail",
                    "evidence_digests": [digest(raw)],
                }
            ],
            issued_at=_now(),
        )
        bundle = export_bundle(
            agreement, deliveries=[delivery], decisions=[decision], grants=[grant]
        )
        expected_agreement, expected_delivery = chain_link(agreement), chain_link(delivery)
        exchange = verify_exchange(
            bundle,
            expected_agreement=expected_agreement,
            expected_delivery=expected_delivery,
            artifacts={digest(raw): raw},
        )
        assurance = verify_evaluations(
            bundle,
            [evaluation],
            policy,
            trusted_policy_digest=evaluator_policy_digest(policy, agreement),
            expected_agreement=expected_agreement,
            expected_delivery=expected_delivery,
            artifacts={digest(raw): raw},
        )
        if (
            not exchange.ok
            or not assurance.ok
            or assurance.assurance != ("attested_pass" if accepted else "attested_fail")
        ):
            raise HTTPException(500, "verification_failed")
        log = _store()
        ack = log.register_with_ack(
            bundle,
            inclusion_deadline=(datetime.now(UTC) + timedelta(minutes=5)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
        )
        proof = log.prove(expected_agreement)
        monitor_result = _post("monitor", "monitor_sync", {})
        proof["monitors"] = [monitor_result["attestation"]]
        verified_status = verify_task_status(
            bundle,
            proof,
            trusted_log_did=signer.did,
            trusted_monitors=[PEERS["monitor"]["did"]],
            expected_agreement=expected_agreement,
            expected_delivery=expected_delivery,
            artifacts={digest(raw): raw},
        )
        if not verified_status.proof_valid or verified_status.accepted_as_of != accepted:
            raise HTTPException(500, "status_proof_failed")
        story = {
            "id": task_id,
            "case": body.case_id,
            "case_label": case["label"],
            "task": case["task"],
            "ordered_part": case["sku"],
            "outcome": "accepted" if accepted else "rejected",
            "artifact": json.loads(raw),
            "bundle": bundle,
            "evaluation": evaluation,
            "policy": policy,
            "acknowledgment": ack,
            "status_proof": proof,
            "monitor": monitor_result,
            "checks": {
                "exchange": exchange.state,
                "inspection": assurance.assurance,
                "status": "verified",
            },
        }
        with _db() as connection:
            connection.execute(
                "INSERT INTO runs VALUES (?,?,?,?,?)",
                (task_id, _now(), body.case_id, story["outcome"], json.dumps(story).encode()),
            )
        return {"id": task_id, "url": "/api/runs/" + task_id, "outcome": story["outcome"]}


@app.get("/api/runs/{task_id}")
def get_run(task_id: str) -> dict:
    _role("requester")
    if len(task_id) > 80:
        raise HTTPException(404, "run_not_found")
    with _db() as connection:
        row = connection.execute("SELECT story FROM runs WHERE id=?", (task_id,)).fetchone()
    if not row:
        raise HTTPException(404, "run_not_found")
    return json.loads(row[0])


@app.get("/api/runs")
def list_runs() -> dict:
    _role("requester")
    with _db() as connection:
        rows = connection.execute(
            "SELECT id, created_at, case_id, result FROM runs ORDER BY created_at DESC LIMIT 20"
        ).fetchall()
    return {
        "runs": [
            dict(zip(("id", "created_at", "case_id", "outcome"), row, strict=True)) for row in rows
        ]
    }


@app.get("/v1/status/checkpoints/latest")
def feed_latest(authorization: str | None = Header(default=None)) -> dict:
    _role("requester")
    _auth(authorization, FEED_TOKEN)
    result = _feed().latest_checkpoint()
    if result is None:
        raise HTTPException(404, "checkpoint_unavailable")
    return result


@app.get("/v1/status/checkpoints/{checkpoint_digest}")
def feed_checkpoint(
    checkpoint_digest: str, authorization: str | None = Header(default=None)
) -> dict:
    _role("requester")
    _auth(authorization, FEED_TOKEN)
    result = _feed().checkpoint_by_digest(checkpoint_digest)
    if result is None:
        raise HTTPException(404, "checkpoint_unavailable")
    return result


@app.get("/v1/status/events")
def feed_events(
    checkpoint_digest: str, start: int, limit: int, authorization: str | None = Header(default=None)
) -> dict:
    _role("requester")
    _auth(authorization, FEED_TOKEN)
    return _feed().event_page(checkpoint_digest, start, limit)


@app.post("/api/monitor/sync")
def monitor_sync(authorization: str | None = Header(default=None)) -> dict:
    _role("monitor")
    _auth(authorization, TOKEN)
    base = _peer("requester")
    monitor = _monitor()
    attestation = monitor.sync(
        StatusFeedClient(base, token=FEED_TOKEN), max_checkpoint_age_seconds=300
    )
    return {
        "status": monitor.status(),
        "attestation": attestation,
        "publications": monitor.publications()[-1:],
    }


@app.get("/api/monitor/status")
def monitor_status() -> dict:
    _role("monitor")
    monitor = _monitor()
    return {
        "status": monitor.status(),
        "publications": monitor.publications()[-10:],
        "conflicts": monitor.conflicts(),
    }


@app.get("/", response_class=HTMLResponse)
def home() -> str:
    _role("requester")
    from html import escape

    page = (Path(__file__).parent / "index.html").read_text()
    for role in ROLES:
        page = page.replace("{{" + role + "_name}}", escape(NAMES[role]))
    return page


@app.get("/workbench.css")
def workbench_css() -> FileResponse:
    return FileResponse(Path(__file__).parent / "workbench.css", media_type="text/css")


@app.get("/workbench.js")
def workbench_js() -> FileResponse:
    return FileResponse(Path(__file__).parent / "workbench.js", media_type="text/javascript")


@app.get("/brand/stellarminds-mark.png")
def brand_mark() -> FileResponse:
    return FileResponse(
        Path(__file__).parent / "brand/stellarminds-mark.png", media_type="image/png"
    )


def _dispatch_a2a(role: str, payload: dict) -> dict:
    authorization = "Bearer " + TOKEN
    if role == "requester":
        return run(RunRequest(**payload))
    if role == "supplier":
        return supply(SupplyRequest(**payload), authorization)
    if role == "inspector":
        return inspect(InspectRequest(**payload), authorization)
    return monitor_sync(authorization)


add_routes(app, ROLE, NAMES[ROLE], SELF_URL or "http://localhost", _dispatch_a2a)
