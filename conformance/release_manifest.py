"""Reproducible machine-readable inventories, one per released package.

``sm-arp`` (the receipt core, Python and Node) and ``sm-arp-task`` (the task
profiles, Python and Node) are versioned, tagged and published separately, so
each has its own manifest under ``release/``. A manifest checks that the
package's versions agree across Python, Node, the lockfile and the capability
metadata, names the tag its release uses, and hashes every source file it
inventories.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
TASK = ROOT / "packages/sm-arp-task"
TASK_SRC = "packages/sm-arp-task/sm_arp_task"
CORE_NAME = "sm-arp"
TASK_NAME = "sm-arp-task"
MANIFESTS = {
    CORE_NAME: ROOT / "release/sm-arp.json",
    TASK_NAME: ROOT / "release/sm-arp-task.json",
}
TAG_PREFIX = {CORE_NAME: "v", TASK_NAME: "task-v"}

# Files every package's release depends on: the gates that build and check it.
SHARED = [
    "conformance/release_manifest.py",
    "conformance/package_check.py",
    "conformance/artifact_manifest.py",
    ".github/workflows/conformance.yml",
    ".github/workflows/receipt-packages.yml",
    "sdk/package.json",
    "sdk/package-lock.json",
]


def _json(path: str) -> Any:
    return json.loads((ROOT / path).read_text())


def _toml(path: str) -> Any:
    return tomllib.loads((ROOT / path).read_text())


def npm_to_pep440(version: str) -> str:
    """``0.9.0-rc.1`` -> ``0.9.0rc1``: the same release spelled for PyPI."""
    match = re.fullmatch(r"(\d+\.\d+\.\d+)(?:-(a|b|rc)\.(\d+))?", version)
    assert match, f"unsupported npm version {version}"
    core, pre, number = match.groups()
    return core + (pre + number if pre else "")


def _node_pair(lock: dict[str, Any], path: str) -> dict[str, Any]:
    package = _json(f"sdk/{path}/package.json")
    assert lock["packages"][path]["version"] == package["version"], path
    assert lock["packages"][path].get("dependencies", {}) == package.get("dependencies", {}), path
    return package


def _hashes(patterns: list[str], files: list[str]) -> dict[str, str]:
    paths: set[Path] = set()
    for pattern in patterns:
        paths.update(ROOT.glob(pattern))
    paths.update(ROOT / p for p in files)
    missing = sorted(p.relative_to(ROOT).as_posix() for p in paths if not p.is_file())
    assert not missing, f"inventoried files missing: {missing}"
    return {
        p.relative_to(ROOT).as_posix(): "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(paths)
    }


def core_inventory() -> dict[str, Any]:
    python = _toml("pyproject.toml")["project"]
    lock = _json("sdk/package-lock.json")
    node = _node_pair(lock, "typescript")
    assert python["name"] == CORE_NAME
    assert npm_to_pep440(node["version"]) == python["version"], "core versions differ"
    assert not any(d.startswith(("jsonschema", TASK_NAME)) for d in python["dependencies"])
    assert set(node.get("dependencies", {})) == {"ajv"}
    return {
        "format": "arp.release-manifest/0.2",
        "package": CORE_NAME,
        "tag": TAG_PREFIX[CORE_NAME] + python["version"],
        "packages": {
            "python": {"name": python["name"], "version": python["version"]},
            "typescript": {"name": node["name"], "version": node["version"]},
        },
        "files": _hashes(
            [
                "sm_arp/*.py",
                "schema/**/*.json",
                "vectors/arp/**/*.json",
                "sdk/typescript/src/*.ts",
            ],
            [
                "pyproject.toml",
                "sdk/typescript/package.json",
                ".github/workflows/release.yml",
                *SHARED,
            ],
        ),
    }


def task_inventory() -> dict[str, Any]:
    capabilities = _json(f"{TASK_SRC}/schemas/capabilities.json")
    core = _toml("pyproject.toml")["project"]
    python = _toml("packages/sm-arp-task/pyproject.toml")["project"]
    lock = _json("sdk/package-lock.json")
    node_core = _node_pair(lock, "typescript")
    node = _node_pair(lock, "typescript-task")
    assert python["name"] == TASK_NAME
    assert npm_to_pep440(node["version"]) == python["version"], "task versions differ"
    cap_python = capabilities["packages"]["python"]
    cap_node = capabilities["packages"]["typescript"]
    assert cap_python["name"] == python["name"] and cap_python["version"] == python["version"]
    assert cap_python["requires"] in python["dependencies"]
    assert cap_python["requires"].startswith(CORE_NAME + ">=" + core["version"] + ",")
    assert cap_node["name"] == node["name"] and cap_node["version"] == node["version"]
    core_range = node["dependencies"][node_core["name"]]
    assert cap_node["requires"] == node_core["name"] + "@" + core_range
    assert core_range.startswith(">=" + node_core["version"] + " ")
    provenance = _json(f"{TASK_SRC}/schemas/agent-receipts-provenance.json")
    foreign = (ROOT / f"{TASK_SRC}/schemas/agent-receipts-upstream.json").read_bytes()
    git_blob = hashlib.sha1(b"blob " + str(len(foreign)).encode() + b"\0" + foreign).hexdigest()
    assert git_blob == provenance["schema_blob"]
    return {
        "format": "arp.release-manifest/0.2",
        "package": TASK_NAME,
        "tag": TAG_PREFIX[TASK_NAME] + python["version"],
        "packages": capabilities["packages"],
        "requires": {
            "python": {"name": core["name"], "version": core["version"]},
            "typescript": {"name": node_core["name"], "version": node_core["version"]},
        },
        "profiles": capabilities["profiles"],
        "runner": capabilities["runner"],
        "files": _hashes(
            [
                f"{TASK_SRC}/schemas/*.json",
                f"{TASK_SRC}/*.py",
                f"{TASK_SRC}/interop/*.py",
                "vectors/task-acceptance/**/*.json",
                "vectors/task-evaluation/**/*.json",
                "vectors/task-status/**/*.json",
                "vectors/agent-receipts/**/*.json",
                "sdk/typescript-task/src/*.ts",
                "interop/*.json",
                "interop/*.py",
                "interop/*.mjs",
            ],
            [
                "packages/sm-arp-task/pyproject.toml",
                "sdk/typescript-task/package.json",
                "conformance/task_runner.py",
                ".github/workflows/release-task.yml",
                *SHARED,
            ],
        ),
    }


INVENTORIES: dict[str, Callable[[], dict[str, Any]]] = {
    CORE_NAME: core_inventory,
    TASK_NAME: task_inventory,
}


def inventory(package: str) -> dict[str, Any]:
    return INVENTORIES[package]()


def encoded(package: str) -> str:
    return json.dumps(inventory(package), indent=2, sort_keys=True) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--package", choices=sorted(MANIFESTS), action="append")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for package in args.package or sorted(MANIFESTS):
        path, text = MANIFESTS[package], encoded(package)
        if args.write:
            path.write_text(text)
        elif not path.exists() or path.read_text() != text:
            raise SystemExit(
                f"{path.relative_to(ROOT)} is stale; "
                f"run python -m conformance.release_manifest --package {package} --write"
            )
        else:
            tag = inventory(package)["tag"]
            print(f"{package}: versions, tag {tag} and file digests verified.")


if __name__ == "__main__":
    main()
