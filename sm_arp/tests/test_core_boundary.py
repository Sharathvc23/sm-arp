"""The receipt core must not depend on the task profiles.

The task-acceptance profiles are moving to their own package (``sm-arp-task``),
which depends on ``sm-arp`` and never the other way round. These tests hold that
line: every module is classified, and no core module imports a task-side one.
"""

from __future__ import annotations

import ast
from pathlib import Path

import sm_arp
from sm_arp import receipts

PACKAGE = Path(sm_arp.__file__).parent

# What stays in sm-arp: receipts, identity, co-signing, post-quantum
# signatures, logs and reputation.
CORE = {"receipts", "identity", "cosign", "pq", "store", "vrp", "_shape", "timestamps"}

# Still re-exports task names; that ends when the task code moves out.
EXEMPT = {"__init__"}


def _task_side(module: str) -> bool:
    return module.startswith("task_") or module in {"bounded_json", "interop"}


def _modules() -> dict[str, Path]:
    found = {path.stem: path for path in PACKAGE.glob("*.py")}
    found.update(
        {path.name: path for path in PACKAGE.iterdir() if (path / "__init__.py").is_file()}
    )
    found.pop("tests", None)
    return found


def _imported(path: Path) -> set[str]:
    """First component under ``sm_arp`` of every module a file imports."""
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(), filename=str(path))):
        if isinstance(node, ast.Import):
            for alias in node.names:
                parts = alias.name.split(".")
                if parts[0] == "sm_arp" and len(parts) > 1:
                    names.add(parts[1])
        elif isinstance(node, ast.ImportFrom):
            if node.level == 1:
                if node.module:
                    names.add(node.module.split(".")[0])
                else:
                    names.update(alias.name for alias in node.names)
            elif node.level == 0 and node.module and node.module.startswith("sm_arp."):
                names.add(node.module.split(".")[1])
    return names


def test_every_module_is_classified() -> None:
    unclassified = {
        name
        for name in _modules()
        if name not in CORE and name not in EXEMPT and not _task_side(name)
    }
    assert not unclassified, f"classify as core or task-side: {sorted(unclassified)}"


def test_core_imports_nothing_task_side() -> None:
    modules = _modules()
    assert modules.keys() >= CORE, sorted(CORE - modules.keys())
    crossing = {
        name: sorted(target for target in _imported(modules[name]) if _task_side(target))
        for name in sorted(CORE)
    }
    assert not any(crossing.values()), {k: v for k, v in crossing.items() if v}


def test_old_base64_helper_name_still_works() -> None:
    assert receipts._b64decode_canonical is receipts.b64decode_canonical
    assert sm_arp.b64decode_canonical is receipts.b64decode_canonical
