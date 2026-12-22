"""Offline, caller-pinned verification of a task exchange bundle."""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import re
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from sm_arp.bounded_json import loads

from .task_acceptance import verify_exchange
from .task_support import rfc3339

_JSON_LIMIT = 1_048_576
_ARTIFACT_LIMIT = 64 * 1_048_576
_ARTIFACT_TOTAL_LIMIT = 256 * 1_048_576
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


class _InputError(ValueError):
    pass


def _read(path: Path, limit: int) -> bytes:
    try:
        with path.open("rb") as source:
            data = source.read(limit + 1)
    except OSError as exc:
        raise _InputError(f"cannot read {path}") from exc
    if len(data) > limit:
        raise _InputError(f"{path} exceeds the {limit}-byte CLI limit")
    return data


def _json(path: Path) -> Any:
    try:
        return loads(_read(path, _JSON_LIMIT), allow_floats=True)
    except _InputError:
        raise
    except (TypeError, ValueError) as exc:
        raise _InputError(f"{path} is not bounded, valid JSON") from exc


def _receipt(path: Path) -> dict[str, Any]:
    value = _json(path)
    if not isinstance(value, dict):
        raise _InputError(f"{path} must contain one receipt object")
    return value


def _digest(value: str, flag: str) -> str:
    if _DIGEST.fullmatch(value) is None:
        raise _InputError(f"{flag} requires a lowercase sha256: digest")
    return value


def _named_file(value: str, flag: str) -> tuple[str, Path]:
    name, separator, path = value.partition("=")
    if not separator or not name or not path:
        raise _InputError(f"{flag} expects KEY=PATH")
    return name, Path(path)


def _artifacts(specs: list[str]) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    total = 0
    for spec in specs:
        key, path = _named_file(spec, "--artifact")
        key = _digest(key, "--artifact")
        if key in result:
            raise _InputError(f"duplicate --artifact digest {key}")
        try:
            size = path.stat().st_size
        except OSError as exc:
            raise _InputError(f"cannot stat {path}") from exc
        if size > _ARTIFACT_LIMIT or total + size > _ARTIFACT_TOTAL_LIMIT:
            raise _InputError("artifact files exceed the CLI memory limit")
        data = _read(path, _ARTIFACT_LIMIT)
        total += len(data)
        if total > _ARTIFACT_TOTAL_LIMIT:
            raise _InputError("artifact files exceed the CLI memory limit")
        result[key] = data
    return result


def _grants(paths: list[Path]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for path in paths:
        receipt = _receipt(path)
        rid = receipt.get("receipt_id")
        if not isinstance(rid, str) or rid in result:
            raise _InputError(f"{path} has no unique receipt_id")
        result[rid] = receipt
    return result


def _foreign_keys(specs: list[list[str]]) -> dict[tuple[str, str], bytes]:
    result: dict[tuple[str, str], bytes] = {}
    for issuer, method, encoded in specs:
        binding = (issuer, method)
        if binding in result:
            raise _InputError("duplicate --foreign-key issuer and method")
        try:
            key = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise _InputError("--foreign-key requires standard base64 public-key bytes") from exc
        if len(key) != 32:
            raise _InputError("--foreign-key requires a 32-byte Ed25519 public key")
        result[binding] = key
    return result


def _foreign_grants(specs: list[str]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for spec in specs:
        ref, path = _named_file(spec, "--foreign-grant")
        if ref in result:
            raise _InputError(f"duplicate --foreign-grant reference {ref}")
        result[ref] = _receipt(path)
    return result


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="arp-task",
        description="Verify a task exchange using independently held pins and artifact files.",
        epilog=(
            "Ed25519 signatures only. Exit 0: accepted; 1: valid but not accepted; "
            "2: invalid, untrusted or input error."
        ),
    )
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser("verify", help="Verify one offline task exchange bundle")
    verify.add_argument("bundle", type=Path, help="Task exchange JSON bundle")
    verify.add_argument("--agreement", required=True, help="Trusted agreement chain-link hash")
    verify.add_argument("--delivery", required=True, help="Trusted delivery chain-link hash")
    verify.add_argument(
        "--artifact",
        action="append",
        default=[],
        metavar="DIGEST=PATH",
        help="Artifact bytes held by the verifier; repeat for each selected artifact",
    )
    verify.add_argument(
        "--grant",
        action="append",
        default=[],
        type=Path,
        metavar="PATH",
        help="Independently held ARP grant receipt; repeat as needed",
    )
    verify.add_argument(
        "--revocation",
        action="append",
        default=[],
        type=Path,
        metavar="PATH",
        help="Independently held ARP revocation receipt; repeat as needed",
    )
    verify.add_argument(
        "--foreign-key",
        action="append",
        default=[],
        nargs=3,
        metavar=("ISSUER", "METHOD", "BASE64"),
        help="Trusted Agent Receipts Ed25519 key binding; repeat as needed",
    )
    verify.add_argument(
        "--foreign-grant",
        action="append",
        default=[],
        metavar="REF=PATH",
        help="Trusted Agent Receipts grant returned for REF; repeat as needed",
    )
    verify.add_argument(
        "--now",
        metavar="RFC3339",
        help="Apply the live freshness window at this instant",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        agreement = _digest(args.agreement, "--agreement")
        delivery = _digest(args.delivery, "--delivery")
        raw_bundle = _read(args.bundle, _JSON_LIMIT)
        bundle = loads(raw_bundle, allow_floats=True)
        foreign = isinstance(bundle, dict) and bool(bundle.get("foreign_receipts"))
        artifacts = _artifacts(args.artifact)
        grants = _grants(args.grant)
        revocations = [_receipt(path) for path in args.revocation]
        foreign_keys = _foreign_keys(args.foreign_key)
        foreign_grants = _foreign_grants(args.foreign_grant)
        now = rfc3339(args.now) if args.now is not None else None
    except (TypeError, ValueError, OverflowError) as exc:
        print(f"input error: {exc}", file=sys.stderr)
        return 2

    def resolve_foreign_grant(ref: str, _principal: str) -> dict[str, Any] | None:
        return foreign_grants.get(ref)

    verdict = verify_exchange(
        raw_bundle,
        expected_agreement=agreement,
        expected_delivery=delivery,
        artifacts=artifacts,
        grants=grants,
        revocations=revocations,
        now=now,
        foreign_keys=foreign_keys,
        foreign_grant_resolver=resolve_foreign_grant if foreign_grants else None,
        require_foreign_authority=foreign,
        pq_policy="classical",
    )
    result = asdict(verdict)
    result["signature_policy"] = "classical"
    print(json.dumps(result, indent=2, sort_keys=True))
    if verdict.accepted:
        return 0
    return 1 if verdict.ok and verdict.state != "untrusted" else 2


if __name__ == "__main__":
    raise SystemExit(main())
