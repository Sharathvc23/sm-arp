"""A2A v1.0 cards, streaming task execution, and exact-byte JSON transport."""

from __future__ import annotations

import asyncio
import json
import uuid
from collections.abc import Callable

import httpx
from a2a.helpers import new_raw_part, new_task_from_user_message, new_text_message
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes import create_jsonrpc_routes, create_rest_routes
from a2a.server.tasks import InMemoryTaskStore, TaskUpdater
from a2a.types import (
    AgentCapabilities,
    AgentCard,
    AgentInterface,
    AgentSkill,
    HTTPAuthSecurityScheme,
    Message,
    Role,
    SecurityRequirement,
    SecurityScheme,
    SendMessageRequest,
    StreamResponse,
    StringList,
    TaskState,
)
from fastapi import FastAPI
from google.protobuf.json_format import MessageToDict, ParseDict
from starlette.routing import Route

JSON_MEDIA_TYPE = "application/json"
OPERATIONS = {
    "requester": "run",
    "supplier": "supply",
    "inspector": "inspect",
    "monitor": "monitor_sync",
}


def agent_card(role: str, name: str, base_url: str) -> AgentCard:
    """Publish both standard A2A bindings and the role's actual skill."""
    scheme = SecurityScheme(
        http_auth_security_scheme=HTTPAuthSecurityScheme(
            scheme="bearer", description="Agent service token"
        )
    )
    requirement = SecurityRequirement(schemes={"agentToken": StringList()})
    operation = OPERATIONS[role]
    return AgentCard(
        name=name,
        description={
            "requester": "Coordinates a parts request and publishes its verified outcome.",
            "supplier": "Records a parts delivery against an authorized request.",
            "inspector": "Checks the delivered part and signs the evaluation.",
            "monitor": "Checks the independent task status feed and signs an attestation.",
        }[role],
        version="1.0.0",
        supported_interfaces=[
            AgentInterface(
                url=base_url + "/a2a/v1", protocol_binding="JSONRPC", protocol_version="1.0"
            ),
            AgentInterface(
                url=base_url, protocol_binding="HTTP+JSON", protocol_version="1.0"
            ),
        ],
        capabilities=AgentCapabilities(streaming=True),
        security_schemes={"agentToken": scheme},
        security_requirements=[requirement],
        default_input_modes=[JSON_MEDIA_TYPE],
        default_output_modes=[JSON_MEDIA_TYPE],
        skills=[
            AgentSkill(
                id="receipts-" + role,
                name=operation.replace("_", " ").title(),
                description=f"Stream the {operation.replace('_', ' ')} result as an A2A task.",
                tags=["receipts", role],
                input_modes=[JSON_MEDIA_TYPE],
                output_modes=[JSON_MEDIA_TYPE],
            )
        ],
    )


def validate_card(card: dict, *, role: str, name: str, base_url: str) -> None:
    """Check that the resolved card really advertises the service we will call."""
    expected = agent_card(role, name, base_url)
    if (
        card.get("name") != expected.name
        or card.get("capabilities", {}).get("streaming") is not True
        or JSON_MEDIA_TYPE not in card.get("defaultInputModes", [])
        or JSON_MEDIA_TYPE not in card.get("defaultOutputModes", [])
        or not any(
            item.get("id") == "receipts-" + role for item in card.get("skills", [])
        )
        or not any(
            item.get("url") == base_url + "/a2a/v1"
            and item.get("protocolBinding") == "JSONRPC"
            and item.get("protocolVersion") == "1.0"
            for item in card.get("supportedInterfaces", [])
        )
        or "agentToken" not in card.get("securitySchemes", {})
        or not any(
            "agentToken" in item.get("schemes", {})
            for item in card.get("securityRequirements", [])
        )
    ):
        raise ValueError("agent_card_mismatch")


class ReceiptsExecutor(AgentExecutor):
    def __init__(self, role: str, dispatch: Callable[[str, dict], dict]):
        self.role = role
        self.dispatch = dispatch

    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        task = context.current_task or new_task_from_user_message(context.message)
        if not context.current_task:
            await event_queue.enqueue_event(task)
        updater = TaskUpdater(event_queue, task.id, task.context_id)
        await updater.start_work(new_text_message("Working on the request."))
        try:
            parts = context.message.parts
            if len(parts) != 1 or not parts[0].HasField("raw"):
                raise ValueError("expected_one_json_part")
            part = parts[0]
            if part.media_type != JSON_MEDIA_TYPE or len(part.raw) > 1_000_000:
                raise ValueError("invalid_json_part")
            request = json.loads(part.raw)
            if not isinstance(request, dict) or request.get("operation") != OPERATIONS[self.role]:
                raise ValueError("operation_mismatch")
            payload = request.get("payload")
            if not isinstance(payload, dict):
                raise ValueError("invalid_payload")
            result = await asyncio.to_thread(self.dispatch, self.role, payload)
            raw = json.dumps(result, separators=(",", ":"), ensure_ascii=False).encode()
            await updater.add_artifact([new_raw_part(raw, media_type=JSON_MEDIA_TYPE)])
            await updater.complete(new_text_message("Request complete."))
        except Exception as exc:
            # A2A errors are terminal task states; details stay within the authenticated stream.
            await updater.failed(new_text_message(str(exc)[:200]))

    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        updater = TaskUpdater(event_queue, context.task_id, context.context_id)
        await updater.cancel(new_text_message("Request canceled."))


def add_routes(
    app: FastAPI, role: str, name: str, base_url: str, dispatch: Callable[[str, dict], dict]
) -> None:
    card = agent_card(role, name, base_url)
    handler = DefaultRequestHandler(
        agent_executor=ReceiptsExecutor(role, dispatch),
        task_store=InMemoryTaskStore(),
        agent_card=card,
        validate_input_modes=True,
    )
    app.router.routes.extend(create_jsonrpc_routes(handler, rpc_url="/a2a/v1"))
    app.router.routes.extend(
        route for route in create_rest_routes(handler) if isinstance(route, Route)
    )


def stream_call(base_url: str, token: str, operation: str, payload: dict) -> dict:
    """Consume an A2A JSON-RPC SSE stream, including its terminal status."""
    body = {"operation": operation, "payload": payload}
    message = Message(
        message_id=str(uuid.uuid4()),
        role=Role.ROLE_USER,
        parts=[new_raw_part(json.dumps(body, separators=(",", ":")).encode(), JSON_MEDIA_TYPE)],
    )
    request = SendMessageRequest(message=message)
    envelope = {
        "jsonrpc": "2.0",
        "id": str(uuid.uuid4()),
        "method": "SendStreamingMessage",
        "params": MessageToDict(request),
    }
    artifact: dict | None = None
    terminal: str | None = None
    task_id: str | None = None
    context_id: str | None = None
    events = 0
    with httpx.Client(timeout=httpx.Timeout(30, connect=10)) as client, client.stream(
        "POST",
        base_url + "/a2a/v1",
        json=envelope,
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "text/event-stream",
            "A2A-Version": "1.0",
        },
    ) as response:
        response.raise_for_status()
        if "text/event-stream" not in response.headers.get("content-type", ""):
            raise ValueError("a2a_stream_required")
        for line in response.iter_lines():
            if not line.startswith("data:"):
                continue
            events += 1
            if events > 20:
                raise ValueError("a2a_event_limit")
            envelope = json.loads(line[5:].strip())
            if "error" in envelope:
                raise ValueError("a2a_rpc_error")
            parsed = ParseDict(envelope["result"], StreamResponse())
            kind = parsed.WhichOneof("payload")
            if terminal is not None or kind is None:
                raise ValueError("a2a_event_after_terminal")
            if events == 1:
                if kind != "task":
                    raise ValueError("a2a_task_required")
                task_id = parsed.task.id
                context_id = parsed.task.context_id
                if not task_id or not context_id:
                    raise ValueError("a2a_task_invalid")
                continue
            if kind == "task":
                raise ValueError("a2a_task_duplicate")
            if kind not in ("artifact_update", "status_update"):
                raise ValueError("a2a_event_invalid")
            update = parsed.artifact_update if kind == "artifact_update" else parsed.status_update
            if update.task_id != task_id or update.context_id != context_id:
                raise ValueError("a2a_task_mismatch")
            if kind == "artifact_update":
                parts = parsed.artifact_update.artifact.parts
                if len(parts) != 1 or not parts[0].HasField("raw"):
                    raise ValueError("a2a_artifact_invalid")
                if artifact is not None:
                    raise ValueError("a2a_artifact_duplicate")
                if len(parts[0].raw) > 1_000_000 or parts[0].media_type != JSON_MEDIA_TYPE:
                    raise ValueError("a2a_artifact_invalid")
                artifact = json.loads(parts[0].raw)
            elif kind == "status_update":
                state = parsed.status_update.status.state
                if state in (
                    TaskState.TASK_STATE_COMPLETED,
                    TaskState.TASK_STATE_FAILED,
                    TaskState.TASK_STATE_REJECTED,
                    TaskState.TASK_STATE_CANCELED,
                ):
                    terminal = TaskState.Name(state)
    if terminal != "TASK_STATE_COMPLETED" or not isinstance(artifact, dict):
        raise ValueError("a2a_task_failed")
    return artifact
