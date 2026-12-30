"""The number of vectors a document gives is the number of files there are.

Changelogs are left out: what they say was true when it was written."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
VECTORS = ROOT / "vectors" / "arp"
COUNT = {d.name: len(list(d.glob("*.json"))) for d in VECTORS.iterdir() if d.is_dir()}

#: (document, pattern whose group is the count, corpus)
STATED = [
    ("README.md", r"canonical (\d+)-vector corpus", "0.1"),
    ("README.md", r"and the (\d+)\n`arp/0\.2` vectors", "0.2"),
    *(("README.md", rf"`vectors/arp/{re.escape(name)}/` — (\d+) ", name) for name in COUNT),
    *(
        ("spec/arp/0.1/README.md", rf"vectors/arp/{re.escape(name)}/` \| (\d+) ", name)
        for name in COUNT
    ),
    ("spec/arp/0.1/README.md", r"\*\*Vectors:\*\* (\d+) vectors", "0.1"),
    ("spec/arp/0.1/governance.md", r"(\d+) receipt vectors", "0.1"),
    ("spec/arp/0.2/spec.md", r"`vectors/arp/0\.2/` holds (\d+) vectors", "0.2"),
    ("spec/arp/0.2/spec.md", r"`vectors/arp/0\.2-cosign/` holds (\d+) ", "0.2-cosign"),
    ("spec/arp/0.2/policy.md", r"`vectors/arp/0\.2-policy/` holds (\d+) ", "0.2-policy"),
    ("conformance/arp/_vector_gen.py", r"Done\. (\d+) vectors", "0.1"),
    ("conformance/arp/_cosign_vector_gen.py", r"Done\. (\d+) vectors", "0.1-cosign"),
    ("conformance/arp/_pq_vector_gen.py", r"Done\. (\d+) vectors", "0.1-pq-signatures"),
    ("conformance/arp/_json_vector_gen.py", r"Done\. (\d+) vectors", "0.1-json"),
]


@pytest.mark.parametrize(("document", "pattern", "corpus"), STATED)
def test_a_stated_count_is_the_number_of_files(document: str, pattern: str, corpus: str) -> None:
    found = re.findall(pattern, (ROOT / document).read_text())
    assert found, f"{document} no longer says how many vectors {corpus} has"
    assert {int(n) for n in found} == {COUNT[corpus]}


@pytest.mark.parametrize(
    ("document", "corpus"),
    [
        ("spec/arp/0.2/spec.md", "0.2"),
        ("spec/arp/0.2/spec.md", "0.2-cosign"),
        ("spec/arp/0.2/policy.md", "0.2-policy"),
    ],
)
def test_a_vector_table_lists_every_vector_once(document: str, corpus: str) -> None:
    rows = re.findall(r"^\| `([a-z0-9.-]+)` \|", (ROOT / document).read_text(), re.MULTILINE)
    names = [p.stem for p in (VECTORS / corpus).glob("*.json")]
    assert sorted(r for r in rows if r in names) == sorted(names)
    if corpus == "0.2-policy":
        assert sorted(r for r in rows if r.startswith("pl-")) == sorted(names)


def test_no_other_document_gives_a_stale_count() -> None:
    """A count next to a corpus path anywhere else has to be right as well."""
    problems = []
    for path in [
        *ROOT.glob("*.md"),
        *(ROOT / "docs").rglob("*.md"),
        *(ROOT / "spec").rglob("*.md"),
    ]:
        if path.name in ("CHANGELOG.md", "REVIEW_NOTES.md"):
            continue
        for name, count in re.findall(
            r"vectors/arp/(0\.[12][a-z-]*)/`[^\n]{0,12}?\b(\d+)\b", path.read_text()
        ):
            if name in COUNT and int(count) != COUNT[name]:
                problems.append((str(path.relative_to(ROOT)), name, count))
    assert problems == []
