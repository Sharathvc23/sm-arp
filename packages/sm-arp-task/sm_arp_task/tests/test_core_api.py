"""sm-arp-task may use only the public API of sm-arp.

A task module that reaches for a private sm_arp name (``_something``) would
break whenever the receipt core changes its internals, and would tie the two
packages' releases together again.
"""

from __future__ import annotations

import ast
import importlib
from pathlib import Path

import sm_arp_task

PACKAGE = Path(sm_arp_task.__file__).parent


def _sources() -> list[Path]:
    return [p for p in PACKAGE.rglob("*.py") if "tests" not in p.relative_to(PACKAGE).parts]


def _core_imports() -> list[tuple[str, str, str]]:
    found = []
    for path in _sources():
        for node in ast.walk(ast.parse(path.read_text(), filename=str(path))):
            if (
                isinstance(node, ast.ImportFrom)
                and node.level == 0
                and node.module
                and (node.module == "sm_arp" or node.module.startswith("sm_arp."))
            ):
                found += [(path.name, node.module, alias.name) for alias in node.names]
    return found


def test_task_code_uses_sm_arp() -> None:
    assert _core_imports()


def test_task_code_imports_no_private_sm_arp_names() -> None:
    private = [
        f"{file}: from {module} import {name}"
        for file, module, name in _core_imports()
        if name.startswith("_") or any(part.startswith("_") for part in module.split("."))
    ]
    assert not private, private


def test_every_imported_sm_arp_name_exists() -> None:
    for _, module, name in _core_imports():
        assert hasattr(importlib.import_module(module), name), f"{module}.{name}"
