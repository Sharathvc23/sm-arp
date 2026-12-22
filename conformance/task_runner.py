"""NDJSON adapter for the portable receipt interoperability contract."""

from __future__ import annotations

import base64
import json
import sys
from dataclasses import asdict
from datetime import datetime
from typing import Any

import jcs
from sm_arp_task import verify_exchange
from sm_arp_task.bounded_json import MAX_BYTES, loads, snapshot
from sm_arp_task.interop.agent_receipts import verify_external

from sm_arp import chain_link


def execute(request: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(request, dict) or set(request) - {"operation", "input", "context"}:
        raise ValueError("invalid_request")
    if "context" in request and not isinstance(request["context"], dict):
        raise ValueError("invalid_request")
    operation, value = request["operation"], request["input"]
    context = dict(request.get("context", {}))
    if operation == "canonicalize":
        return {"canonical": jcs.canonicalize(snapshot(value, allow_floats=True)).decode()}
    if operation == "receipt.hash":
        if not isinstance(value, dict):
            raise ValueError("invalid_request")
        return {"digest": chain_link(value)}
    if "foreign_keys" in context:
        context["foreign_keys"] = {
            (entry["issuer"], entry["method"]): base64.b64decode(entry["key"], validate=True)
            for entry in context["foreign_keys"]
        }
    if "foreign_grants" in context:
        grants = context.pop("foreign_grants")
        context["foreign_grant_resolver"] = lambda ref, principal: next(
            (x["grant"] for x in grants if x["reference"] == ref and x["principal"] == principal),
            None,
        )
    if operation == "foreign.verify":
        keys = context.pop("foreign_keys", {})
        resolver = context.pop("foreign_grant_resolver", None)
        return asdict(verify_external(value, keys=keys, grant_resolver=resolver, **context))
    if operation != "task.verify":
        raise ValueError("unsupported_operation")
    if "artifacts" in context:
        context["artifacts"] = {
            k: base64.b64decode(v, validate=True) for k, v in context["artifacts"].items()
        }
    if "now" in context:
        context["now"] = datetime.fromisoformat(context["now"].replace("Z", "+00:00"))
    return asdict(verify_exchange(value, **context))


def main() -> None:
    while raw := sys.stdin.buffer.readline(MAX_BYTES + 2):
        if len(raw) > MAX_BYTES:
            print('{"error":"request_limit"}', flush=True)
            return
        try:
            result = {"result": execute(loads(raw, allow_floats=True))}
        except Exception:
            result = {"error": "invalid_request"}
        print(json.dumps(result, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    main()
