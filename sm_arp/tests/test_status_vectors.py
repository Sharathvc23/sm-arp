"""Freeze the Python-signed status corpus consumed by the Node SDK."""

from __future__ import annotations

import json
import runpy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "vectors/task-status/0.1/python-signed.json"


def test_status_vectors_are_current() -> None:
    generator = runpy.run_path(str(ROOT / "interop/generate_status_vectors.py"))["generate"]
    assert json.loads(OUTPUT.read_text()) == generator()
