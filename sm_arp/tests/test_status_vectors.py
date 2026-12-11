"""Freeze the Python-signed status corpus consumed by the Node SDK."""

from __future__ import annotations

import json

from interop.generate_status_vectors import OUTPUT, generate


def test_status_vectors_are_current() -> None:
    assert json.loads(OUTPUT.read_text()) == generate()
