"""Bind CI package hashes to their exact source revision; does not publish packages."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from pathlib import Path

from conformance.release_manifest import MANIFESTS, ROOT


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--package", choices=sorted(MANIFESTS), required=True)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    manifest = MANIFESTS[args.package]
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    inventory = json.loads(manifest.read_text())
    artifacts = {
        p.name: "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(args.directory.iterdir())
        if p.is_file() and p.suffix in (".whl", ".gz", ".tgz")
    }
    if not artifacts:
        raise SystemExit("no package artifacts")
    (args.directory / "source-manifest.json").write_text(manifest.read_text())
    (args.directory / "artifact-manifest.json").write_text(
        json.dumps(
            {
                "format": "arp.candidate-artifacts/0.1",
                "source_commit": commit,
                "release_manifest_digest": "sha256:"
                + hashlib.sha256(manifest.read_bytes()).hexdigest(),
                "package": inventory["package"],
                "tag": inventory["tag"],
                "packages": inventory["packages"],
                "artifacts": artifacts,
                "registry_publication": False,
            },
            indent=2,
        )
        + "\n"
    )


if __name__ == "__main__":
    main()
