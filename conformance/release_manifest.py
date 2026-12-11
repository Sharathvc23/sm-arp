"""Reproducible machine-readable inventory for a receipt SDK candidate."""

from __future__ import annotations

import argparse
import hashlib
import json
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "release/manifest.json"


def inventory() -> dict[str, Any]:
    capabilities = json.loads((ROOT / "sm_arp/schemas/capabilities.json").read_text())
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text())
    npm = json.loads((ROOT / "sdk/typescript/package.json").read_text())
    lock = json.loads((ROOT / "sdk/typescript/package-lock.json").read_text())
    assert capabilities["packages"]["python"]["version"] == pyproject["project"]["version"]
    assert capabilities["packages"]["typescript"]["version"] == npm["version"]
    assert lock["version"] == lock["packages"][""]["version"] == npm["version"]
    provenance = json.loads((ROOT / "sm_arp/schemas/agent-receipts-provenance.json").read_text())
    foreign = (ROOT / "sm_arp/schemas/agent-receipts-upstream.json").read_bytes()
    git_blob = hashlib.sha1(b"blob " + str(len(foreign)).encode() + b"\0" + foreign).hexdigest()
    assert git_blob == provenance["schema_blob"]
    paths: set[Path] = set()
    for pattern in [
        "schema/**/*.json",
        "sm_arp/schemas/*.json",
        "vectors/task-acceptance/**/*.json",
        "vectors/task-evaluation/**/*.json",
        "vectors/task-status/**/*.json",
        "vectors/agent-receipts/**/*.json",
        "sdk/typescript/src/*.ts",
        "sm_arp/*.py",
        "sm_arp/interop/*.py",
        "interop/*.json",
        "interop/*.py",
        "interop/*.mjs",
    ]:
        paths.update(ROOT.glob(pattern))
    paths.update(
        ROOT / p
        for p in [
            "pyproject.toml",
            "sdk/typescript/package.json",
            "sdk/typescript/package-lock.json",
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
        "packages": capabilities["packages"],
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
