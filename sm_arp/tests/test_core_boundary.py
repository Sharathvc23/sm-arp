"""The receipt core must not depend on the task profiles.

The task-acceptance profiles live in their own package, ``sm-arp-task``
(``packages/sm-arp-task``), which depends on ``sm-arp`` and never the other way
round. These tests hold that line.
"""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

import sm_arp
from sm_arp import receipts

PACKAGE = Path(sm_arp.__file__).parent

# Everything sm-arp contains: receipts, identity, co-signing, post-quantum
# signatures, logs and reputation. A new module must be added here on purpose.
CORE = {
    "__init__",
    "receipts",
    "identity",
    "cosign",
    "pq",
    "store",
    "vrp",
    "_shape",
    "timestamps",
    "bounded_json",
    "currencies",
}

# Imported only by the task profiles. sm-arp must never need them.
TASK_ONLY = ("sm_arp_task", "jsonschema")


def _modules() -> dict[str, Path]:
    found = {path.stem: path for path in PACKAGE.glob("*.py")}
    found.update(
        {path.name: path for path in PACKAGE.iterdir() if (path / "__init__.py").is_file()}
    )
    return found


def _imported(path: Path) -> set[str]:
    """Every absolute module name a file imports."""
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(), filename=str(path))):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module)
    return names


def test_sm_arp_contains_only_core_modules() -> None:
    assert set(_modules()) == CORE, sorted(set(_modules()) ^ CORE)


def test_no_core_module_imports_task_code() -> None:
    crossing = {
        name: sorted(n for n in _imported(path) if n.split(".")[0] in TASK_ONLY)
        for name, path in _modules().items()
    }
    assert not any(crossing.values()), {k: v for k, v in crossing.items() if v}


def test_importing_sm_arp_loads_no_task_code() -> None:
    script = (
        "import sys, sm_arp; "
        f"bad = sorted(m for m in sys.modules if m.split('.')[0] in {TASK_ONLY!r}); "
        "assert not bad, bad"
    )
    subprocess.run([sys.executable, "-c", script], check=True)


def test_old_base64_helper_name_still_works() -> None:
    assert receipts._b64decode_canonical is receipts.b64decode_canonical
    assert sm_arp.b64decode_canonical is receipts.b64decode_canonical
