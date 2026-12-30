"""One verdict per vector from three implementations, and whether they agree.

Runs every vector under ``vectors/arp/`` through ``sm_arp`` (Python), the Node SDK
and the harness in ``conformance/arp`` (which imports neither), and fails unless
each gives the documented verdict. The Node SDK implements ``arp/0.2`` only, with no
reversals, post-quantum signatures, DATs or co-sign exchange. Where a vector needs
one of those, the expected Node verdict is the refusal ``unsupported`` with a named
reason, never an acceptance.

Usage, from the repository root, with ``sdk/typescript`` built::

    python -m interop.arp_matrix              # check
    python -m interop.arp_matrix --markdown   # check, and print the matrix
"""

from __future__ import annotations

import argparse
import base64
import copy
import json
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import conformance.arp as harness
import conformance.arp.cosign as harness_cosign
import sm_arp
from conformance.arp._vector_gen import sign_receipt
from conformance.arp.policy import verify_with_policy
from sm_arp import bounded_json

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT / "vectors" / "arp"
NODE = ROOT / "interop" / "arp-matrix-node.mjs"
PQ_KEY = "stellarminds.ai.hybrid_signatures"

#: Each implementation's stage names, as one vocabulary: that of the vectors.
OUTCOME = {
    "accepted": "verify_pass",
    "schema": "schema_fail",
    "structure": "schema_fail",
    "signature": "signature_fail",
    "pq_signature": "pq_signature_fail",
    "freshness": "freshness_fail",
    "reversal": "reversal_fail",
    "authority": "authority_fail",
    "authority_chain": "authority_fail",
    "policy": "policy_fail",
    "hash_chain": "hash_chain_fail",
    "unsupported": "unsupported",
}
NOT_APPLICABLE = "n/a"


@dataclass
class Row:
    corpus: str
    vector: str
    expected: str
    python: str
    harness: str
    node: str
    node_expected: str

    @property
    def ok(self) -> bool:
        return (
            self.python == self.expected
            and self.harness in (self.expected, NOT_APPLICABLE)
            and self.node == self.node_expected
        )


@dataclass
class Case:
    """One receipt, what its verifier holds, and what each verdict should be."""

    corpus: str
    vector: str
    receipt: dict[str, Any]
    expected: str
    reason: str | None = None
    #: What Node should say, when that is not ``expected``.
    node_expected: str | None = None
    mode: str = "strict"
    grants: list[dict[str, Any]] | None = None
    revocations: list[Any] | None = None
    originals: dict[str, dict[str, Any]] | None = None
    prior: dict[str, Any] | None = None
    check_chain: bool = False
    now: str | None = None
    policy: Mapping[str, Any] | None = None
    pq: dict[str, Any] = field(default_factory=lambda: {"pq_policy": "classical"})


def load(corpus: str) -> list[dict[str, Any]]:
    return [json.loads(p.read_text()) for p in sorted((VECTORS / corpus).glob("*.json"))]


def ask_node(requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
    run = subprocess.run(
        ["node", str(NODE)],
        input="".join(json.dumps(r) + "\n" for r in requests),
        text=True,
        capture_output=True,
        timeout=120,
        check=True,
    )
    replies = [json.loads(line) for line in run.stdout.split("\n") if line]
    if len(replies) != len(requests):
        raise AssertionError(f"asked Node {len(requests)} questions, got {len(replies)} answers")
    return replies


def _index(grants: list[dict[str, Any]] | None) -> dict[str, dict[str, Any]] | None:
    return None if grants is None else {g["receipt_id"]: g for g in grants}


def _instant(text: str | None) -> datetime | None:
    return None if text is None else datetime.fromisoformat(text)


def _label(stage: str, reason: str | None = None) -> str:
    return OUTCOME[stage] + (f" ({reason})" if reason else "")


def python_verdict(c: Case) -> str:
    held: dict[str, Any] = {
        "now": _instant(c.now),
        "grants": _index(c.grants),
        "revocations": c.revocations,
        "originals": c.originals,
        "prior": c.prior,
        **c.pq,
    }
    policy = dict(c.policy or {})
    if "revocations_complete_as_of" in policy:
        policy["revocations_complete_as_of"] = _instant(policy["revocations_complete_as_of"])
    if policy.pop("preset", None):
        result = sm_arp.verify_as_relying_party(c.receipt, **held, **policy)
    else:
        result = sm_arp.verify_receipt(
            c.receipt, mode=c.mode, check_chain=c.check_chain, **held, **policy
        )
    return _label(result.stage, result.policy_reason)


def harness_verdict(c: Case) -> str:
    if c.policy is not None:
        verdict = verify_with_policy(
            c.receipt,
            c.policy,
            now=_instant(c.now),
            grants=_index(c.grants),
            revocations=c.revocations,
            prior=c.prior,
            originals=c.originals,
        )
        reason = verdict.detail.partition(":")[0] if verdict.stage == "policy" else None
        return _label(verdict.stage, reason)
    priors = {} if c.prior is None else {harness.compute_chain_link(c.prior): c.prior}
    verdict = harness.verify_receipt(
        c.receipt,
        mode=c.mode,
        prior_receipts=priors,
        originals=c.originals,
        now=_instant(c.now),
        grants=_index(c.grants),
        revocations=c.revocations,
        **c.pq,
    )
    return _label(verdict.stage)


def node_request(c: Case) -> dict[str, Any]:
    request = {
        "command": "verify",
        "receipt": c.receipt,
        "grants": c.grants,
        "revocations": c.revocations,
        "prior": c.prior,
        "check_chain": c.check_chain,
        "now": c.now,
        "policy": c.policy,
    }
    return {k: v for k, v in request.items() if v is not None}


def node_verdict(reply: dict[str, Any]) -> str:
    if "threw" in reply:
        return f"threw {reply['threw']}"
    reason = reply["reason"] if reply["stage"] in ("policy", "unsupported") else None
    return _label(reply["stage"], reason)


# ── the corpora ──────────────────────────────────────────────────────────────


def _unsupported(receipt: dict[str, Any], grants: list[dict[str, Any]] | None = None) -> str | None:
    """The refusal Node owes a receipt that needs something it does not implement, or
    ``None`` when it owes the documented verdict."""
    cents = receipt["action"].get("amount", {}).get("cents")
    if isinstance(cents, int) and abs(cents) >= 2**53:
        return None  # vector 42: not portable JSON, refused before the version is read
    if receipt.get("version") == "arp/0.1":
        return "unsupported (unsupported_version)"
    if "reversal_of_receipt_id" in receipt["action"]:
        return "unsupported (unsupported_reversal)"
    named = receipt["action"].get("granted_by_receipt_id")
    if any(g["version"] == "arp/0.1" and g["receipt_id"] == named for g in grants or []):
        return "unsupported (unsupported_grant_version)"
    return None


def v01_cases(vectors: list[dict[str, Any]], corpus: str = "0.1") -> list[Case]:
    passing = [v["receipt"] for v in vectors if v["expected_outcome"] == "verify_pass"]
    links = {harness.compute_chain_link(r): r for r in passing}
    originals = {r["receipt_id"]: r for r in passing}
    return [
        Case(
            corpus,
            v["id"],
            v["receipt"],
            v["expected_outcome"],
            node_expected=_unsupported(v["receipt"]),
            mode=v["verifier_mode"],
            originals=originals,
            prior=links.get(v["receipt"].get("previous_receipt_hash")),
            check_chain="previous_receipt_hash" in v["receipt"],
            now=v.get("verifier_now"),
        )
        for v in vectors
    ]


def relabelled_cases(vectors: list[dict[str, Any]]) -> list[Case]:
    """The ``arp/0.1`` corpus as ``arp/0.2`` receipts, re-signed: the envelope is the
    same, so Node is held to the 0.1 corpus here. The expected verdict is the 0.1 one,
    except that §3 and §4 of spec 0.2 now apply."""
    out = []
    renamed: dict[str, str] = {}  # the link of a 0.1 receipt -> of its 0.2 twin
    for v in copy.deepcopy(vectors):
        r = v["receipt"]
        if r["version"] != "arp/0.1":
            continue  # the version is the fault
        old_link = None
        if v["expected_outcome"] == "verify_pass":
            old_link = harness.compute_chain_link(r)
        r["version"] = "arp/0.2"
        if v["expected_outcome"] != "hash_chain_fail" and "previous_receipt_hash" in r:
            r["previous_receipt_hash"] = renamed[r["previous_receipt_hash"]]
        # A signature vector keeps its fault. A number with no canonical form cannot
        # be signed, and the structure stage refuses it first.
        if v["expected_outcome"] != "signature_fail" and not v["id"].startswith("42-"):
            seed = base64.b64decode(v["private_keys"]["issuer"])
            if v["id"].startswith("29-"):
                seed = base64.b64decode(v["private_keys"]["other_issuer"])
            del r["signature"]
            sign_receipt(Ed25519PrivateKey.from_private_bytes(seed), r)
        if old_link is not None:
            renamed[old_link] = harness.compute_chain_link(r)
        out.append(v)
    cases = v01_cases(out, "0.1 as 0.2")
    for c in cases:
        action = c.receipt["action"]
        passes = c.expected in ("verify_pass", "hash_chain_fail")
        if passes and action["category"] in harness.HIGH_STAKES_CATEGORIES:
            c.expected = "authority_fail"
        if c.expected == "reversal_fail" or c.expected == "authority_fail":
            c.node_expected = _unsupported(c.receipt)
        if c.expected in ("schema_fail", "signature_fail"):
            c.node_expected = None
    return cases


def v02_cases() -> list[Case]:
    return [
        Case(
            "0.2",
            v["id"],
            v["receipt"],
            v["expected_outcome"],
            node_expected=(
                _unsupported(v["receipt"], v.get("grants"))
                if v["expected_outcome"] != "schema_fail"
                else None
            ),
            mode=v["verifier_mode"],
            grants=v.get("grants"),
            revocations=v.get("revocations"),
        )
        for v in load("0.2")
    ]


def policy_cases() -> list[Case]:
    out = []
    for v in load("0.2-policy"):
        wanted = v["expected_policy"]
        outcome = "verify_pass" if wanted["outcome"] == "accepted" else wanted["outcome"]
        expected = outcome + (f" ({wanted['reason']})" if "reason" in wanted else "")
        node = _unsupported(v["receipt"], v.get("grants"))
        if "dat" in v["id"]:
            node = "unsupported (unsupported_dat)"
        out.append(
            Case(
                "0.2-policy",
                v["id"],
                v["receipt"],
                expected,
                node_expected=node,
                grants=v.get("grants"),
                revocations=v.get("revocations"),
                prior=v.get("prior"),
                now=v.get("verifier_now"),
                policy=v["policy"],
            )
        )
        base = _unsupported(v["receipt"], v.get("grants"))
        out.append(
            Case(
                "0.2-policy, no policy",
                v["id"],
                v["receipt"],
                v["expected_outcome"],
                node_expected=base,
                grants=v.get("grants"),
                revocations=v.get("revocations") if "grants" in v else None,
                # The harness resolves every declared predecessor; the SDKs only when asked.
                prior=v.get("prior"),
            )
        )
    return out


def pq_cases() -> list[Case]:
    """The base configuration under each policy; the variants (pins, resolvers) are run
    by the Python and harness suites. Without a trusted key ``pq-required`` refuses."""
    out = []
    vectors = load("0.1-pq-signatures")
    links = {harness.compute_chain_link(v["receipt"]): v["receipt"] for v in vectors}
    for v in vectors:
        if v.get("pq_trusted_keys"):
            policies = {"classical": v["expected_outcome"]}
        else:
            policies = {"classical": v["expected_outcome"]} | {
                name: want["outcome"] for name, want in v["expected_pq"].items()
            }
        for name, expected in policies.items():
            out.append(
                Case(
                    f"0.1-pq-signatures, {name}",
                    v["id"],
                    v["receipt"],
                    expected,
                    node_expected=_unsupported(v["receipt"]),
                    prior=links.get(v["receipt"].get("previous_receipt_hash")),
                    pq={"pq_policy": name},
                )
            )
    return out


def run_cases(cases: list[Case]) -> list[Row]:
    replies = ask_node([node_request(c) for c in cases])
    rows = []
    for c, reply in zip(cases, replies, strict=True):
        rows.append(
            Row(
                c.corpus,
                c.vector,
                c.expected,
                python_verdict(c),
                harness_verdict(c),
                node_verdict(reply),
                c.node_expected or c.expected,
            )
        )
    return rows


def signature_problems(vectors: list[dict[str, Any]]) -> list[str]:
    """Node refuses an ``arp/0.1`` receipt as unsupported, and still reads its
    signature by the same rule (``verifySignature``)."""
    judged = [v for v in vectors if v["expected_outcome"] != "schema_fail"]
    replies = ask_node([{"command": "verify", "receipt": v["receipt"]} for v in judged])
    return [
        f"0.1 {v['id']}: Node verifySignature says {reply.get('signature')}"
        for v, reply in zip(judged, replies, strict=True)
        if reply.get("signature") is not (v["expected_outcome"] != "signature_fail")
    ]


def cosign_rows() -> tuple[list[Row], list[str]]:
    """The two co-sign corpora. Node has no co-sign exchange, so it has no verdict on
    a message; the receipts inside get the receipt verdict."""
    rows: list[Row] = []
    for v in load("0.1-cosign"):
        wanted = v["expected_outcome"]
        if wanted.startswith("pair_"):
            pair = v["counterpart"], v["original"]
            python = "pair_accept" if sm_arp.verify_counterpart(*pair).ok else "pair_reject"
            other = "pair_accept" if harness_cosign.verify_pair(*pair)[0] else "pair_reject"
        else:
            names = {
                "cosigned": "cosign_attached",
                "attach": "cosign_attached",
                "refused": "cosign_refused",
                "invalid_response": "cosign_invalid_response",
            }
            receipt = copy.deepcopy(v["receipt"])
            python = names[sm_arp.apply_cosign_response(receipt, v["response"]).status]
            other = names[harness_cosign.check_cosign_response(v["receipt"], v["response"])[0]]
        rows.append(
            Row("0.1-cosign", v["id"], wanted, python, other, NOT_APPLICABLE, NOT_APPLICABLE)
        )
    requests, wanted_node = [], []
    vectors = load("0.2-cosign")
    for v in vectors:
        grants = _index(v.get("held_grants"))
        held: dict[str, Any] = {"grants": grants, "revocations": v.get("held_revocations")}
        receiver = sm_arp.Identity.from_seed(base64.b64decode(v["private_keys"]["counterparty"]))
        answer = sm_arp.answer_cosign_request(
            v["request"], receiver, confirm=lambda _r: True, **held
        )
        python = "accepted" if answer["status"] == "cosigned" else answer["reason"]
        other = harness_cosign.check_cosign_request(v["request"], **held)[0]
        rows.append(
            Row("0.2-cosign", v["id"], v["expected"], python, other, NOT_APPLICABLE, NOT_APPLICABLE)
        )
        if v["expected"] == "malformed_request":
            continue  # nothing but the message is wrong
        carried = _index(v["request"].get("grants", [])) or {}
        effective = {**carried, **(grants or {})}  # rule 3: a held grant wins
        requests.append(
            {
                "command": "verify",
                "receipt": v["request"]["receipt"],
                "grants": list(effective.values()),
                "revocations": v.get("held_revocations", []),
            }
        )
        wanted_node.append((rows[-1], v["expected"] == "accepted"))
    problems = []
    for (row, accepted), reply in zip(wanted_node, ask_node(requests), strict=True):
        if reply["ok"] is not accepted:
            problems.append(f"0.2-cosign {row.vector}: Node's receipt verdict is {reply}")
        row.node = row.node_expected = (
            "receipt: verify_pass" if reply["ok"] else f"receipt: {OUTCOME[reply['stage']]}"
        )
    names = ask_node([{"command": "exports"}])[0]["names"]
    if any("cosign" in n.lower() or "counterpart" in n.lower() for n in names):
        problems.append("Node now exports a co-sign API: give these corpora a Node verdict")
    return rows, problems


def text_rows() -> list[Row]:
    vectors = load("0.1-json")
    replies = ask_node([{"command": "parse", "text": v["receipt_text"]} for v in vectors])
    rows = []
    for v, reply in zip(vectors, replies, strict=True):
        wanted = v["expected_outcome"] + (f" ({v['reason']})" if "reason" in v else "")
        try:
            parsed = bounded_json.loads(v["receipt_text"], allow_floats=True)
            python = OUTCOME[sm_arp.verify_receipt(parsed).stage]
        except ValueError as error:
            python = f"parse_fail ({error})"
        node = f"parse_fail ({reply.get('reason')})"
        if reply["ok"]:
            node = "parses"  # an arp/0.1 receipt: its verdict is unsupported_version
        expected = "parses" if v["expected_outcome"] == "verify_pass" else wanted
        # The harness reads parsed receipts and has no parser of its own.
        rows.append(Row("0.1-json", v["id"], wanted, python, NOT_APPLICABLE, node, expected))
    return rows


def matrix() -> tuple[list[Row], list[str]]:
    v01 = load("0.1")
    cases = [*v01_cases(v01), *relabelled_cases(v01), *v02_cases(), *policy_cases(), *pq_cases()]
    cosign, problems = cosign_rows()
    rows = [*run_cases(cases), *cosign, *text_rows()]
    problems += signature_problems(v01)
    problems += [f"{r.corpus} {r.vector}: {r}" for r in rows if not r.ok]
    covered = {r.corpus.partition(",")[0] for r in rows}
    missing = {p.name for p in VECTORS.iterdir() if p.is_dir()} - covered
    problems += [f"vectors/arp/{name} is not in the matrix" for name in sorted(missing)]
    return rows, problems


def markdown(rows: list[Row]) -> str:
    lines = [
        "| Corpus | Vector | Expected | Python | Harness | Node |",
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        cells = [r.corpus, f"`{r.vector}`", r.expected, r.python, r.harness, r.node]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").partition("\n")[0])
    parser.add_argument("--markdown", action="store_true")
    args = parser.parse_args()
    rows, problems = matrix()
    if args.markdown:
        print(markdown(rows))
    print(f"{len(rows)} verdict rows, {len(problems)} problems", file=sys.stderr)
    for problem in problems:
        print(f"  {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
