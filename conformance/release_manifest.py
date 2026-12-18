"""Reproducible machine-readable inventory for a receipt SDK candidate."""

from __future__ import annotations

import argparse
import hashlib
import json
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
TASK = ROOT / "packages/sm-arp-task"
TASK_SRC = "packages/sm-arp-task/sm_arp_task"
MANIFEST = ROOT / "release/manifest.json"


def inventory() -> dict[str, Any]:
    capabilities = json.loads((TASK / "sm_arp_task/schemas/capabilities.json").read_text())
    core = tomllib.loads((ROOT / "pyproject.toml").read_text())
    pyproject = tomllib.loads((TASK / "pyproject.toml").read_text())
    assert capabilities["packages"]["python"]["name"] == pyproject["project"]["name"]
    requires = capabilities["packages"]["python"]["requires"]
    assert requires in pyproject["project"]["dependencies"]
    assert requires.startswith("sm-arp>=" + core["project"]["version"] + ",")
    npm_core = json.loads((ROOT / "sdk/typescript/package.json").read_text())
    npm = json.loads((ROOT / "sdk/typescript-task/package.json").read_text())
    lock = json.loads((ROOT / "sdk/package-lock.json").read_text())
    assert capabilities["packages"]["python"]["version"] == pyproject["project"]["version"]
    node = capabilities["packages"]["typescript"]
    assert node["name"] == npm["name"] and node["version"] == npm["version"]
    core_range = npm["dependencies"][npm_core["name"]]
    assert node["requires"] == npm_core["name"] + "@" + core_range
    assert core_range.startswith(">=" + npm_core["version"] + " ")
    for path, package in [("typescript", npm_core), ("typescript-task", npm)]:
        assert lock["packages"][path]["version"] == package["version"]
    provenance = json.loads(
        (TASK / "sm_arp_task/schemas/agent-receipts-provenance.json").read_text()
    )
    foreign = (TASK / "sm_arp_task/schemas/agent-receipts-upstream.json").read_bytes()
    git_blob = hashlib.sha1(b"blob " + str(len(foreign)).encode() + b"\0" + foreign).hexdigest()
    assert git_blob == provenance["schema_blob"]
    paths: set[Path] = set()
    for pattern in [
        "schema/**/*.json",
        f"{TASK_SRC}/schemas/*.json",
        "vectors/task-acceptance/**/*.json",
        "vectors/task-evaluation/**/*.json",
        "vectors/task-status/**/*.json",
        "vectors/agent-receipts/**/*.json",
        "sdk/typescript/src/*.ts",
        "sdk/typescript-task/src/*.ts",
        "sm_arp/*.py",
        f"{TASK_SRC}/*.py",
        f"{TASK_SRC}/interop/*.py",
        "interop/*.json",
        "interop/*.py",
        "interop/*.mjs",
    ]:
        paths.update(ROOT.glob(pattern))
    paths.update(
        ROOT / p
        for p in [
            "pyproject.toml",
            "packages/sm-arp-task/pyproject.toml",
            "sdk/package.json",
            "sdk/package-lock.json",
            "sdk/typescript/package.json",
            "sdk/typescript-task/package.json",
            "conformance/task_runner.py",
            "conformance/release_manifest.py",
            "conformance/package_check.py",
            "conformance/artifact_manifest.py",
            ".github/workflows/receipt-packages.yml",
            ".github/workflows/conformance.yml",
        ]
    )
    hashes = {
        p.relative_to(ROOT).as_posix(): "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(paths)
    }
    return {
        "format": "arp.release-manifest/0.1",
        "packages": {
            **capabilities["packages"],
            "python_core": {"name": core["project"]["name"], "version": core["project"]["version"]},
            "typescript_core": {"name": npm_core["name"], "version": npm_core["version"]},
        },
        "profiles": capabilities["profiles"],
        "runner": capabilities["runner"],
        "files": hashes,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    encoded = json.dumps(inventory(), indent=2, sort_keys=True) + "\n"
    if args.write:
        MANIFEST.write_text(encoded)
    elif not MANIFEST.exists() or MANIFEST.read_text() != encoded:
        raise SystemExit(
            "release manifest is stale; run python -m conformance.release_manifest --write"
        )
    else:
        print("Release versions, upstream schema provenance and file digests verified.")


if __name__ == "__main__":
    main()
