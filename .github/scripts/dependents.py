"""Run one dependent package's tests against this checkout of sm-arp.

Used by .github/workflows/dependents.yml. For the dependent at --dependent it:

  1. installs this sm-arp (--arp) with its dependencies, then the dependent's
     own requirements (the --extras and --groups asked for) without sm-arp, and
     the dependent itself without dependencies, so this sm-arp is the one tested
     whatever range the dependent declares;
  2. checks the dependent's declared sm-arp range against this version;
  3. runs the dependent's tests; if they fail and --base is given, reinstalls
     that sm-arp and runs them again, to tell a break this change makes from
     one that was already there.

Outcomes:
  ok              the tests pass and the range admits this version
  needs update    the tests pass, but the range shuts this version out
  breaks          the tests fail here and pass against --base (exit status 1)
  already failing the tests fail against --base too
  not compared    the tests fail and there is no --base to compare with

Only "breaks" fails the job. The outcome is appended to $GITHUB_STEP_SUMMARY
and reported as a workflow annotation.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

ARP = "sm-arp"


def run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    print("+", " ".join(cmd), flush=True)
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)


def must(cmd: list[str], cwd: Path | None = None) -> None:
    r = run(cmd, cwd)
    if r.returncode:
        sys.exit(f"{' '.join(cmd)} failed:\n{r.stdout[-3000:]}\n{r.stderr[-3000:]}")


def requirements(dep: Path, extras: list[str], groups: list[str]) -> tuple[list[str], str | None]:
    """The dependent's requirements other than sm-arp, and its sm-arp specifier."""
    data = tomllib.loads((dep / "pyproject.toml").read_text())
    project = data["project"]
    own = canonicalize_name(project["name"])
    reqs = list(project.get("dependencies", []))
    for extra in extras:
        reqs += project.get("optional-dependencies", {}).get(extra, [])
    for group in groups:
        reqs += [r for r in data.get("dependency-groups", {}).get(group, []) if isinstance(r, str)]
    arp = [Requirement(r) for r in project.get("dependencies", [])]
    arp = [r for r in arp if canonicalize_name(r.name) == ARP]
    others = [r for r in reqs if canonicalize_name(Requirement(r).name) not in {ARP, own}]
    return others, str(arp[0].specifier) if arp else None


def pytest(py: Path, dep: Path) -> tuple[bool, str]:
    r = run([str(py), "-m", "pytest", "-q", "-p", "no:cacheprovider"], cwd=dep)
    lines = [ln for ln in r.stdout.splitlines() if ln.strip()]
    failing = [ln for ln in lines if ln.startswith(("FAILED ", "ERROR "))]
    tail = lines[-1] if lines else r.stderr.strip()[-300:]
    return r.returncode == 0, "\n".join([*failing[:15], tail])


def installed_version(py: Path) -> str:
    r = run([str(py), "-c", f"from importlib.metadata import version; print(version('{ARP}'))"])
    return r.stdout.strip()


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--dependent", required=True, type=Path)
    ap.add_argument("--arp", required=True, type=Path)
    ap.add_argument("--base", type=Path)
    ap.add_argument("--extras", default="")
    ap.add_argument("--groups", default="")
    a = ap.parse_args()
    dep = a.dependent.resolve()
    extras = [x for x in a.extras.split(",") if x]
    groups = [x for x in a.groups.split(",") if x]
    name = tomllib.loads((dep / "pyproject.toml").read_text())["project"]["name"]
    others, spec = requirements(dep, extras, groups)

    os.environ["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    venv = Path(tempfile.mkdtemp()) / "venv"
    must([sys.executable, "-m", "venv", str(venv)])
    py = venv / "bin" / "python"
    must([str(py), "-m", "pip", "install", "-q", "pytest", str(a.arp.resolve()), *others])
    must([str(py), "-m", "pip", "install", "-q", "--no-deps", "-e", str(dep)])
    version = installed_version(py)
    admits = spec is None or Requirement(f"{ARP}{spec}").specifier.contains(
        Version(version), prereleases=True
    )

    passed, detail = pytest(py, dep)
    base_version, base_passed = None, None
    if not passed and a.base:
        must(
            [
                str(py),
                "-m",
                "pip",
                "install",
                "-q",
                "--no-deps",
                "--force-reinstall",
                str(a.base.resolve()),
            ]
        )
        base_version = installed_version(py)
        base_passed, _ = pytest(py, dep)

    if passed:
        outcome = "ok" if admits else "needs update"
    elif base_passed is None:
        outcome = "not compared"
    else:
        outcome = "breaks" if base_passed else "already failing"

    range_text = f"`{ARP}{spec}`" if spec else "no range"
    note = {
        "ok": f"tests pass against {ARP} {version}",
        "needs update": (
            f"tests pass against {ARP} {version}, but its requirement {range_text} shuts it out"
        ),
        "breaks": f"tests fail against {ARP} {version} and pass against {base_version}",
        "already failing": f"tests fail against {ARP} {version} and against {base_version} too",
        "not compared": f"tests fail against {ARP} {version}",
    }[outcome]
    level = {"ok": "notice", "needs update": "warning", "breaks": "error"}.get(outcome, "warning")
    print(f"::{level} title={name}: {outcome}::{note}")
    print(
        json.dumps(
            {
                "dependent": name,
                "outcome": outcome,
                "sm_arp": version,
                "requires": spec,
                "admits": admits,
                "base": base_version,
                "detail": detail,
            }
        )
    )
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(f"### {name}: {outcome}\n\n{note}. Requirement: {range_text}.\n\n")
            if not passed:
                f.write(f"```\n{detail}\n```\n\n")
    return 1 if outcome == "breaks" else 0


if __name__ == "__main__":
    sys.exit(main())
