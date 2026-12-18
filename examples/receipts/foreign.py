"""Verify a foreign receipt using an issuer/method/key binding supplied by the caller."""

import argparse
import base64
import json
from dataclasses import asdict
from pathlib import Path

from sm_arp_task.interop.agent_receipts import verify_external

parser = argparse.ArgumentParser()
parser.add_argument("receipt", type=Path)
parser.add_argument("--issuer", required=True)
parser.add_argument("--method", required=True)
parser.add_argument("--key-base64", required=True)
args = parser.parse_args()
result = verify_external(
    args.receipt.read_bytes(),
    keys={(args.issuer, args.method): base64.b64decode(args.key_base64, validate=True)},
)
print(json.dumps(asdict(result)))
raise SystemExit(0 if result.ok else 1)
