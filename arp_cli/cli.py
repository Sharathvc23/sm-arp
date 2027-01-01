"""arp — ARP v0.1 command-line tool."""

from __future__ import annotations

import base64
import contextlib
import json
from datetime import datetime
from pathlib import Path

import typer

from arp_cli import corpus, narrate
from arp_cli import issue as _issue
from arp_cli import render as _render
from arp_cli.held import held_authority
from conformance.arp import (
    PQ_POLICIES,
    VERIFIER_MODES,
    PQKeyResolver,
    VerificationResult,
    compute_chain_link,
    verify_receipt,
)
from sm_arp import bounded_json
from sm_arp import verify_receipt as library_verify

app = typer.Typer(
    name="arp",
    help="Agency Receipt Protocol CLI — verify receipts, walk delegation chains, demo the format.",
    add_completion=False,
    no_args_is_help=True,
)
vectors_app = typer.Typer(
    name="vectors",
    help="Operate over the in-repo golden vectors.",
    no_args_is_help=True,
)
app.add_typer(vectors_app, name="vectors")


# ── helpers ────────────────────────────────────────────────────────


def _load(path: Path) -> dict | list:
    """Read JSON or fail with a clean error message."""
    if not path.is_file():
        typer.secho(f"error: {path} is not a file", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)
    try:
        # Duplicate member names are refused (spec §6.3 step 1): a dict keeps
        # only one of them, and the signature may cover the other.
        loaded: dict | list = bounded_json.loads_document(path.read_text())
        return loaded
    except (ValueError, UnicodeError, RecursionError) as e:
        typer.secho(f"error: {path}: invalid JSON: {e}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from e


def _verify_one(
    receipt: dict,
    mode: str,
    priors: dict[str, dict] | None = None,
    originals: dict[str, dict] | None = None,
    now: datetime | None = None,
    grants: dict[str, dict] | None = None,
    revocations: list | None = None,
) -> tuple[bool, str, str]:
    """Run verify_receipt and return (ok, stage, detail).

    `priors` is the previous_receipt_hash → prior-receipt map; pass when the
    receipt may declare a previous_receipt_hash and you want the chain check
    to actually resolve. None means "no prior context" (chain step will fail
    for any receipt that declares a hash-chain link, which is the right
    behaviour for verifying a single isolated receipt).

    `originals` (receipt_id → receipt) are the receipts held for the spec §4.2
    reversal-issuer check; `now` is a reference instant for the §3.3 freshness
    window. Both default to "not supplied", which skips those stages.

    `grants` (receipt_id → receipt) and `revocations` are what the verifier holds
    for the authority rules of an arp/0.2 receipt (spec/arp/0.2/spec.md §4).
    """
    result = verify_receipt(
        receipt,
        mode=mode,
        prior_receipts=priors,
        originals=originals,
        now=now,
        grants=grants,
        revocations=revocations,
    )
    return result.ok, result.stage, result.detail


def _pq_line(result: VerificationResult) -> str:
    """What the receipt's post-quantum signature established, in one line.

    Never says "verified" for a signature that was present but not checked
    (pq-signatures.md §5.4).
    """
    if not result.pq_present:
        return "post-quantum: no signature on this receipt (Ed25519 only)"
    if result.pq_status == "verified" and result.pq_key_source == "inline":
        # Only the receipt itself vouches for the key; whoever can forge the
        # Ed25519 signature can put a key of their own there.
        return (
            "post-quantum signature verifies only under the receipt's own key: "
            "key NOT trusted (no --pq-key for this issuer)"
        )
    if result.pq_status == "verified":
        return f"post-quantum: signature verified (key from {result.pq_key_source})"
    if result.pq_status == "not-checked":
        return f"post-quantum signature present, NOT checked: {result.pq_reason}"
    return f"post-quantum: {result.pq_status} ({result.pq_reason})"


def _parse_pq_keys(specs: list[str]) -> dict[str, dict[str, bytes]]:
    """``--pq-key ISSUER_DID=MULTIBASE`` values as ``{issuer_did: {kid: key}}``."""
    if not specs:
        return {}
    try:
        from sm_signing import key_id, multikey_decode
    except ImportError:
        typer.secho(
            "error: --pq-key needs the 'pq' extra: pip install 'sm-arp[pq]'",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=2) from None
    keys: dict[str, dict[str, bytes]] = {}
    for spec in specs:
        issuer, sep, encoded = spec.partition("=")
        if not sep or not issuer.startswith("did:key:") or not encoded:
            typer.secho(
                f"error: --pq-key expects ISSUER_DID=MULTIBASE_PUBLIC_KEY, got {spec[:80]!r}",
                fg=typer.colors.RED,
                err=True,
            )
            raise typer.Exit(code=2)
        try:
            key = bytes(multikey_decode(encoded)[1])
        except Exception as exc:
            typer.secho(f"error: --pq-key for {issuer}: {exc}", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=2) from exc
        keys.setdefault(issuer, {})[key_id(key)] = key
    return keys


def _pq_resolver(trusted: dict[str, dict[str, bytes]]) -> PQKeyResolver | None:
    """The key resolver over the ``--pq-key`` values, or ``None`` when there are none."""
    if not trusted:
        return None

    def resolver(issuer_did: str, alg: str, kid: str) -> bytes | None:
        held = trusted.get(issuer_did)
        if not held:
            return None
        # A key held for this issuer under another kid: answer with it, so the
        # entry fails instead of being left to the receipt's own key.
        return held.get(kid, next(iter(held.values())))

    return resolver


def _check_pq_policy(pq_policy: str) -> None:
    if pq_policy not in PQ_POLICIES:
        typer.secho(
            f"error: unknown --pq-policy {pq_policy!r}; expected one of {', '.join(PQ_POLICIES)}",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=2)


_PQ_POLICY_HELP = (
    "Post-quantum policy: classical (ignore ML-DSA signatures), auto (check them "
    "when possible) or pq-required (require one under a trusted key)."
)
_PQ_KEY_HELP = (
    "A trusted ML-DSA public key, ISSUER_DID=MULTIBASE. Trusted for that issuer "
    "only. Repeat for more keys."
)


# ── verify ─────────────────────────────────────────────────────────


@app.command()
def verify(
    file: Path = typer.Argument(..., help="Path to a receipt JSON file (or an array of receipts)."),
    mode: str = typer.Option("strict", "--mode", "-m", help="Verifier mode: strict or tolerant."),
    pq_policy: str = typer.Option("auto", "--pq-policy", help=_PQ_POLICY_HELP),
    pq_key: list[str] = typer.Option([], "--pq-key", help=_PQ_KEY_HELP),
) -> None:
    """Verify a single receipt or a trace (array of receipts).

    Runs schema validation, Ed25519 signature check, the post-quantum signatures
    under --pq-policy, (if present) the previous_receipt_hash chain check, and,
    for a reversal whose original is in the same file, the spec §4.2 issuer check
    (the original under the same policy). Auto-detects single vs. trace by
    inspecting the JSON root. No freshness window is applied: this verifies
    receipts after the fact (spec §3.3).

    An arp/0.2 receipt for a purchase, a payment or a commitment needs its
    grant (spec/arp/0.2/spec.md §4). The grants and revocations the verifier
    holds are the authority_granted and authority_revoked receipts in the same
    file, so put the grant in the file with the receipt that names it.

    Each accepted receipt gets a line saying what its post-quantum signature
    established. A signature that is present but was not checked (no key, no
    ML-DSA support) is reported as such, never as verified, and so is one that
    verifies only under the key the receipt itself carries (no --pq-key for its
    issuer): that key is not trusted.
    """
    if mode not in VERIFIER_MODES:
        typer.secho(
            f"error: unknown verifier mode {mode!r}; expected one of {', '.join(VERIFIER_MODES)}",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=2)
    _check_pq_policy(pq_policy)
    resolver = _pq_resolver(_parse_pq_keys(pq_key))

    body = _load(file)
    receipts: list[dict] = body if isinstance(body, list) else [body]

    typer.echo()
    plural = "s" if len(receipts) != 1 else ""
    typer.echo(
        f"verifying {file}  (mode={mode}, pq-policy={pq_policy}, {len(receipts)} receipt{plural})"
    )
    typer.echo()

    # Build a priors map from the trace itself so hash-chain links can resolve.
    actuals = [
        (r["receipt"] if isinstance(r, dict) and "receipt" in r and "version" not in r else r)
        for r in receipts
    ]
    priors: dict[str, dict] = {}
    for a in actuals:
        with contextlib.suppress(Exception):
            priors[compute_chain_link(a)] = a
    # The receipts in the file are the originals this verifier holds (spec §4.2).
    originals = {
        a["receipt_id"]: a
        for a in actuals
        if isinstance(a, dict) and isinstance(a.get("receipt_id"), str)
    }

    grants, revocations = held_authority(receipts)

    failures = 0
    unchecked = 0
    untrusted = 0
    pq_verified = 0
    for idx, actual in enumerate(actuals, start=1):
        result = verify_receipt(
            actual,
            mode=mode,
            prior_receipts=priors,
            originals=originals,
            grants=grants,
            revocations=revocations,
            pq_policy=pq_policy,
            pq_key_resolver=resolver,
        )
        rid = actual.get("receipt_id", "<no-id>") if isinstance(actual, dict) else "<not-an-object>"
        if result.ok:
            narrate.ok(f"Receipt {idx} [{rid}] → accepted")
            narrate.note(_pq_line(result), indent=4)
            if result.pq_present and result.pq_status == "not-checked":
                unchecked += 1
            elif result.pq_status == "verified" and result.pq_key_source == "inline":
                untrusted += 1
            elif result.pq_status == "verified":
                pq_verified += 1
        else:
            narrate.fail(f"Receipt {idx} [{rid}] → {result.stage}: {result.detail}")
            failures += 1

    typer.echo()
    if failures:
        typer.secho(f"{failures} of {len(receipts)} failed verification.", fg=typer.colors.RED)
        raise typer.Exit(code=1)
    if unchecked or untrusted:
        notes = []
        if unchecked:
            notes.append(f"{unchecked} carry a post-quantum signature that was NOT checked")
        if untrusted:
            notes.append(
                f"{untrusted} carry a post-quantum signature under a key that is NOT trusted"
            )
        typer.secho(
            f"All {len(receipts)} receipt(s) accepted on their Ed25519 signatures; "
            + "; ".join(notes)
            + ".",
            fg=typer.colors.YELLOW,
        )
        return
    suffix = f"; post-quantum signature verified on {pq_verified}" if pq_verified else ""
    typer.secho(
        f"All {len(receipts)} receipt(s) verified (Ed25519{suffix}).", fg=typer.colors.GREEN
    )


# ── inspect ────────────────────────────────────────────────────────


@app.command()
def inspect(
    file: Path = typer.Argument(..., help="Path to a receipt JSON file."),
) -> None:
    """Pretty-print a receipt for human review.

    Shows who/what/when, the principal/issuer/counterparty triangle, the
    populated optional sub-objects (evidence, jurisdiction, accessibility),
    and the action's machine_payload at a glance.
    """
    body = _load(file)
    receipt = (
        body["receipt"]
        if isinstance(body, dict) and "receipt" in body and "version" not in body
        else body
    )

    if not isinstance(receipt, dict):
        typer.secho(
            "error: inspect operates on a single receipt, not a trace.",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=2)

    narrate.section("Receipt")
    narrate.kv("version", receipt.get("version", "?"))
    narrate.kv("receipt_id", receipt.get("receipt_id", "?"))
    narrate.kv("issued_at", receipt.get("issued_at", "?"))
    narrate.kv("issuer", receipt.get("issuer_did", "?"))
    narrate.kv("principal", receipt.get("principal_did", "?"))

    action = receipt.get("action", {})
    narrate.section("Action")
    narrate.kv("category", action.get("category", "?"))
    narrate.kv("outcome", action.get("outcome", "?"))
    narrate.kv("summary", action.get("human_summary", "?"))
    if "counterparty_label" in action:
        narrate.kv("counterparty", action["counterparty_label"])
    if "counterparty_did" in action:
        narrate.kv("cp_did", action["counterparty_did"])
    if "amount" in action:
        amt = action["amount"]
        narrate.kv("amount", f"{amt.get('cents', 0) / 100:.2f} {amt.get('currency', '')}")
    if "granted_by_receipt_id" in action:
        narrate.kv("granted_by", action["granted_by_receipt_id"])
    if "reversal_of_receipt_id" in action:
        narrate.kv("reverses", action["reversal_of_receipt_id"])
    if "machine_payload" in action:
        narrate.kv("payload", json.dumps(action["machine_payload"], ensure_ascii=False))

    if "authority_chain" in receipt:
        narrate.section("Authority chain (top-level)")
        for entry in receipt["authority_chain"]:
            narrate.kv("•", entry, key_width=1)

    if "previous_receipt_hash" in receipt:
        narrate.section("Hash chain")
        narrate.kv("prev_hash", receipt["previous_receipt_hash"])

    if "jurisdiction" in receipt:
        narrate.section("Jurisdiction")
        for k, v in receipt["jurisdiction"].items():
            narrate.kv(k, json.dumps(v, ensure_ascii=False) if not isinstance(v, str) else v)

    if "accessibility" in receipt:
        narrate.section("Accessibility")
        acc = receipt["accessibility"]
        narrate.kv("language", acc.get("summary_language", "—"))
        if "alt_summaries" in acc:
            narrate.kv("alt_langs", ", ".join(s["lang"] for s in acc["alt_summaries"]))
        if "complexity_level" in acc:
            narrate.kv("complexity", acc["complexity_level"])
        if "requires_review" in acc:
            narrate.kv("review_req", str(acc["requires_review"]))

    if "evidence" in receipt:
        narrate.section("Evidence")
        ev = receipt["evidence"]
        if "external_refs" in ev:
            narrate.kv("refs", ", ".join(ev["external_refs"]))
        if "prompt_lineage_hash" in ev:
            narrate.kv("prompt_h", ev["prompt_lineage_hash"])
        if "decision_trace_hash" in ev:
            narrate.kv("decision_h", ev["decision_trace_hash"])
        if "tool_invocations" in ev:
            narrate.kv("tools", f"{len(ev['tool_invocations'])} invocation(s)")
        if "witness_signatures" in ev:
            narrate.kv("witnesses", f"{len(ev['witness_signatures'])} co-signer(s)")

    typer.echo()


# ── render ─────────────────────────────────────────────────────────


@app.command()
def render(
    file: Path = typer.Argument(..., help="Path to a receipt JSON file (or an array of receipts)."),
    show_crypto: bool = typer.Option(
        False,
        "--show-crypto",
        help=(
            "Include DIDs, UUIDs, hashes, and a signature snippet. "
            "Drops back into the developer view."
        ),
    ),
    lang: str | None = typer.Option(
        None,
        "--lang",
        help=(
            "BCP 47 language tag (e.g. 'de-DE', 'ja-JP', 'es'). If "
            "accessibility.alt_summaries has a match, render that instead of "
            "the primary summary (spec §9.2)."
        ),
    ),
    pq_policy: str = typer.Option("auto", "--pq-policy", help=_PQ_POLICY_HELP),
    pq_key: list[str] = typer.Option([], "--pq-key", help=_PQ_KEY_HELP),
) -> None:
    """Render a receipt or trace as a human-facing diary entry.

    The Agency Log view from spec §10.1 — what the principal sees in their
    diary application. Drops DIDs, UUIDs, hashes, and signatures by default;
    the cryptographic guarantees those provide live BEHIND the rendering,
    not IN it.

    Every receipt is verified before rendering. Forged or malformed receipts
    are rendered with a prominent warning instead of a misleading ✓ — the
    body is still shown for reference but the human is told not to rely on
    it. For arrays of receipts, sorts by issued_at and surfaces both
    authority links and previous_receipt_hash links inline.

    The grants and revocations in the file are what the verifier holds, as for
    `arp verify`. An arp/0.2 action its grant does not authorize is shown as NOT
    AUTHORIZED; one whose grant is not in the file, as UNVERIFIED.

    Receipts are verified under --pq-policy, with the --pq-key keys. A receipt
    rejected for its post-quantum signature is shown with a red warning, never
    with the outcome glyph.
    """
    _check_pq_policy(pq_policy)
    pq = {"pq_policy": pq_policy, "pq_key_resolver": _pq_resolver(_parse_pq_keys(pq_key))}
    body = _load(file)
    if isinstance(body, list):
        text = _render.render_trace(body, show_crypto=show_crypto, lang=lang, **pq)
    else:
        receipt = (
            body["receipt"]
            if isinstance(body, dict) and "receipt" in body and "version" not in body
            else body
        )
        grants, revocations = held_authority([body])
        text = _render.render_receipt(
            receipt,
            show_crypto=show_crypto,
            lang=lang,
            grants=grants,
            revocations=revocations,
            **pq,
        )
    typer.echo(text)


# ── walk-authority ─────────────────────────────────────────────────


def _root_problem(receipt: dict) -> str | None:
    """Why a verified receipt that names no grant is not a root of authority."""
    rid = receipt["receipt_id"]
    if receipt["action"]["category"] != "authority_granted":
        return f"{rid}: names no grant, so there is no authority to walk"
    if receipt["issuer_did"] != receipt["principal_did"]:
        return f"{rid}: root grant was not issued by its principal"
    return None


@app.command(name="walk-authority")
def walk_authority(
    file: Path = typer.Argument(..., help="Path to a trace JSON file (array of receipts)."),
    start: str | None = typer.Option(
        None,
        "--start",
        help="Receipt id to start the walk from. Defaults to the last receipt in the file.",
    ),
) -> None:
    """Walk action.granted_by_receipt_id back to the root grant.

    Every receipt on the way is verified by the library: structure, signature,
    and all of spec §4.5 against the grant it names, with the revocations in the
    file. Each grant is checked as of the receipt that used it. The walk has to
    end at a grant the principal issued.

    An arp/0.1 grant may be issued by a delegate. The walk follows it when the
    delegate's own grant covers `authority_granted`, and says so: spec §4.5 step
    3a leaves it to you whether that delegate may grant for the principal.
    """
    body = _load(file)
    if not isinstance(body, list):
        typer.secho(
            "error: walk-authority requires a trace (array of receipts).",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=2)

    by_id = {
        r["receipt_id"]: r
        for r in body
        if isinstance(r, dict) and isinstance(r.get("receipt_id"), str)
    }
    current = by_id.get(start) if start else (body[-1] if body else None)
    if not isinstance(current, dict):
        what = f"no receipt {start} in the file" if start else "the last entry is not a receipt"
        typer.secho(f"error: {what}.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)
    grants, revocations = held_authority(body)

    narrate.section("Authority chain walk")
    typer.echo()
    chain: list[dict] = []
    seen: set[str] = set()
    errors: list[str] = []
    delegates: list[str] = []

    while True:
        rid = str(current.get("receipt_id"))
        if rid in seen:
            errors.append(f"{rid}: the grants name each other in a circle")
            break
        seen.add(rid)
        action = current.get("action")
        gid = action.get("granted_by_receipt_id") if isinstance(action, dict) else None
        parent = by_id.get(gid) if isinstance(gid, str) else None
        # A grant that itself names a grant came from a delegate. That grant is
        # the next one checked, so trusting the issuer here is settled there.
        delegate = None
        if parent is not None and parent.get("issuer_did") != parent.get("principal_did"):
            parent_action = parent.get("action")
            if isinstance(parent_action, dict) and parent_action.get("granted_by_receipt_id"):
                delegate = parent.get("issuer_did")
        result = library_verify(
            current,
            grants=grants or {},
            revocations=revocations,
            trusted_grant_issuers=[delegate] if isinstance(delegate, str) else None,
        )
        if result.stage == "structure":
            errors.append(f"{rid}: {result.detail}")
            break  # nothing below can be read safely
        chain.append(current)
        if not result.ok:
            errors.append(f"{rid}: {result.detail or result.stage}")
        elif isinstance(delegate, str):
            delegates.append(f"grant {gid} was issued by the delegate {delegate}")
        if gid is None:
            problem = _root_problem(current)
            if problem:
                errors.append(problem)
            break
        if parent is None:
            break  # reported above: the grant is not held
        current = parent

    # Render
    for depth, r in enumerate(chain):
        prefix = "     " if depth == 0 else "  " + ("  " * (depth - 1)) + "└─ "
        category = r["action"]["category"]
        issuer = r["issuer_did"]
        typer.echo(f"{prefix}{r['receipt_id']}")
        typer.secho(
            f"{' ' * (len(prefix))}category: {category}   issuer: {issuer}",
            fg=typer.colors.BRIGHT_BLACK,
        )

    typer.echo()
    if errors:
        for e in errors:
            narrate.fail(e)
        raise typer.Exit(code=1)

    narrate.ok(f"chain length = {len(chain)}; root grant = {chain[-1]['receipt_id']}")
    narrate.note(f"root principal = {chain[-1]['issuer_did']}")
    for d in delegates:
        narrate.note(f"{d}; accept it only if you trust that delegate (spec §4.5 step 3a)")
    if revocations is None:
        narrate.note("no revocations in the file, so none were checked")


# ── walk-chain ─────────────────────────────────────────────────────


@app.command(name="walk-chain")
def walk_chain(
    file: Path = typer.Argument(..., help="Path to a receipt that declares previous_receipt_hash."),
    back_to: Path = typer.Option(
        ...,
        "--back-to",
        help="Path to the prior receipt (we recompute its canonical hash and compare).",
    ),
) -> None:
    """Verify a previous_receipt_hash link between two receipts.

    Loads the prior receipt, JCS-canonicalizes its full body (including
    signature), sha256s the bytes, and compares against the current
    receipt's previous_receipt_hash field.
    """
    cur = _load(file)
    prev = _load(back_to)
    if isinstance(cur, dict) and "receipt" in cur and "version" not in cur:
        cur = cur["receipt"]
    if isinstance(prev, dict) and "receipt" in prev and "version" not in prev:
        prev = prev["receipt"]

    declared = cur.get("previous_receipt_hash")
    if not declared:
        typer.secho(
            "error: current receipt has no previous_receipt_hash.", fg=typer.colors.RED, err=True
        )
        raise typer.Exit(code=2)

    recomputed = compute_chain_link(prev)
    narrate.section("Hash chain link")
    narrate.kv("declared", declared)
    narrate.kv("recomputed", recomputed)

    if declared == recomputed:
        narrate.ok("hash chain link verified")
        return
    narrate.fail("hash chain link MISMATCH — chain broken or wrong prior")
    raise typer.Exit(code=1)


# ── vectors list / vectors run ─────────────────────────────────────


def _corpus_vectors(corpus_name: str) -> list[corpus.VectorMeta]:
    try:
        return corpus.list_vectors(corpus_name)
    except KeyError as e:
        typer.secho(f"error: {e.args[0]}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from e


@vectors_app.command("list")
def vectors_list(
    positive: bool = typer.Option(False, "--positive", help="Show only verify_pass vectors."),
    negative: bool = typer.Option(False, "--negative", help="Show only failure vectors."),
    corpus_name: str = typer.Option("0.1", "--corpus", help="Which corpus: 0.1 (default) or 0.2."),
) -> None:
    """List the in-repo golden vectors with one-line descriptions."""
    metas = _corpus_vectors(corpus_name)
    if positive:
        metas = [m for m in metas if m.expected_outcome == "verify_pass"]
    if negative:
        metas = [m for m in metas if m.expected_outcome != "verify_pass"]

    typer.echo()
    for m in metas:
        badge = (
            typer.style("PASS", fg=typer.colors.GREEN)
            if m.expected_outcome == "verify_pass"
            else typer.style(m.expected_outcome.upper(), fg=typer.colors.YELLOW)
        )
        typer.echo(f"  {m.vector_id:<32} {badge:>20}  {m.description}")
    typer.echo()
    typer.secho(f"{len(metas)} vector(s).", fg=typer.colors.BRIGHT_BLACK)


@vectors_app.command("run")
def vectors_run(
    vector_id: str = typer.Argument(
        ..., help="Vector id (e.g. '01-basic-purchase'). See `arp vectors list`."
    ),
    corpus_name: str = typer.Option("0.1", "--corpus", help="Which corpus: 0.1 (default) or 0.2."),
) -> None:
    """Load a golden vector, verify it, and explain whether the outcome matches expectations."""
    _corpus_vectors(corpus_name)
    try:
        meta = corpus.get_vector(vector_id, corpus_name)
    except KeyError as e:
        typer.secho(f"error: {e.args[0]}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from e
    body = meta.load()
    receipt = body["receipt"]
    expected = meta.expected_outcome
    mode = meta.verifier_mode

    narrate.section(f"Vector {meta.vector_id}")
    narrate.kv("description", meta.description)
    narrate.kv("expected", f"{expected} (mode={mode})")
    narrate.kv("spec_ref", body.get("spec_ref", "—"))
    typer.echo()

    verifier_now = body.get("verifier_now")
    if verifier_now:
        narrate.kv("verifier_now", verifier_now)
    # An arp/0.2 vector says what the verifier holds; an absent member is "none".
    grants, revocations = body.get("grants"), body.get("revocations")
    if grants is not None:
        narrate.kv("grants held", str(len(grants)))
    if revocations is not None:
        narrate.kv("revocations held", str(len(revocations)))
    ok_flag, stage, detail = _verify_one(
        receipt,
        mode,
        priors=corpus.chain_priors(),
        originals=corpus.originals(),
        now=datetime.fromisoformat(verifier_now) if verifier_now else None,
        grants=None if grants is None else {g["receipt_id"]: g for g in grants},
        revocations=revocations,
    )
    if expected == "verify_pass":
        if ok_flag:
            narrate.ok(f"verified — stage={stage}")
        else:
            narrate.fail(f"expected pass but got {stage}: {detail}")
            raise typer.Exit(code=1)
    else:
        # Negative vector — failure at the expected stage is success.
        expected_stage_map = {
            "schema_fail": "schema",
            "signature_fail": "signature",
            "freshness_fail": "freshness",
            "reversal_fail": "reversal",
            "hash_chain_fail": "hash_chain",
            "authority_fail": "authority",
        }
        want_stage = expected_stage_map.get(expected, "?")
        if not ok_flag and stage == want_stage:
            narrate.ok(f"correctly rejected at stage={stage}: {detail}")
        else:
            narrate.fail(
                f"expected fail at {want_stage}, got ok={ok_flag} stage={stage} detail={detail!r}"
            )
            raise typer.Exit(code=1)


# ── demo ───────────────────────────────────────────────────────────


def _demo_step(idx: int, total: int, vector_id: str, blurb: str) -> bool:
    """Run one step of the demo; return True if it matched its expected outcome."""
    if vector_id == "nanda_interaction_trace":
        return _demo_step_nanda(idx, total, blurb)

    meta = corpus.get_vector(vector_id)
    body = meta.load()
    receipt = body["receipt"]
    expected = meta.expected_outcome
    mode = meta.verifier_mode

    title = (
        "A single receipt"
        if vector_id == "01-basic-purchase"
        else "Tampering is detected"
        if vector_id == "16-invalid-signature"
        else "Tamper-evident hash chain over time"
        if vector_id == "12-chain-linked"
        else "Regulatory-grade evidence"
        if vector_id == "04-data-shared-gdpr"
        else "MCP tool integration"
        if vector_id == "15-with-tool-invocations"
        else "Forward compatibility"
        if vector_id == "22-unknown-category-tolerant"
        else meta.vector_id
    )
    narrate.step_header(idx, total, title)
    narrate.kv("vector", meta.vector_id)
    narrate.kv("blurb", blurb)
    typer.echo()

    ok_flag, stage, detail = _verify_one(receipt, mode, priors=corpus.chain_priors())

    if expected == "verify_pass" and ok_flag:
        narrate.ok(f"verified (schema + Ed25519 signature, mode={mode})")
        _demo_key_facts(receipt)
        return True
    if expected != "verify_pass" and not ok_flag:
        narrate.fail(f"REJECTED at stage={stage} — {detail}")
        narrate.note(f"This is the expected outcome for {meta.vector_id}.")
        return True
    narrate.fail(f"UNEXPECTED: ok={ok_flag} stage={stage} {detail}")
    return False


def _demo_key_facts(receipt: dict) -> None:
    """Print 3-5 lines highlighting the field that makes this vector interesting."""
    action = receipt.get("action", {})
    cat = action.get("category", "?")
    narrate.kv("category", cat)
    narrate.kv("summary", action.get("human_summary", "?"))

    if "previous_receipt_hash" in receipt:
        narrate.kv("prev_hash", receipt["previous_receipt_hash"])

    if cat == "data_shared" and "jurisdiction" in receipt:
        j = receipt["jurisdiction"]
        narrate.kv(
            "jurisdiction",
            f"residence={j.get('principal_residence', '?')}, "
            f"regimes={j.get('applicable_regimes', [])}",
        )
        acc = receipt.get("accessibility", {})
        if "alt_summaries" in acc:
            langs = ", ".join(s["lang"] for s in acc["alt_summaries"])
            narrate.kv("alt_langs", langs)
        if acc.get("requires_review"):
            narrate.kv("flag", "requires_review=true (sensitive)")

    if "tool_invocations" in receipt.get("evidence", {}):
        ti = receipt["evidence"]["tool_invocations"]
        narrate.kv("tools", f"{len(ti)} MCP invocation(s) — req+resp hashed")
        narrate.kv("mcp_uri", ti[0].get("mcp_server_uri", "—"))

    if cat == "other":
        mp = action.get("machine_payload", {})
        narrate.kv("custom_label", mp.get("action_type_label", "—"))


def _demo_step_nanda(idx: int, total: int, blurb: str) -> bool:
    """Run the causal trace step — walks the authority chain and reports."""
    narrate.step_header(idx, total, "Cross-principal authority graph")
    narrate.kv("trace", str(corpus.NANDA_TRACE.relative_to(corpus.REPO_ROOT)))
    narrate.kv("blurb", blurb)
    typer.echo()

    if not corpus.NANDA_TRACE.is_file():
        narrate.fail(
            "nanda_interaction_trace.json missing — run `python nanda/nanda_trace_demo.py` first"
        )
        return False

    trace = json.loads(corpus.NANDA_TRACE.read_text())
    by_id = {r["receipt_id"]: r for r in trace}
    errors: list[str] = []
    for r in trace:
        ok_flag, stage, detail = _verify_one(r, "strict")
        if not ok_flag:
            errors.append(f"{r['receipt_id']}: {stage}: {detail}")

    if errors:
        for e in errors:
            narrate.fail(e)
        return False

    narrate.ok("all 3 receipts verified")

    last = trace[-1]
    chain = [last]
    cur = last
    while gid := cur["action"].get("granted_by_receipt_id"):
        cur = by_id[gid]
        chain.append(cur)

    typer.echo()
    for depth, r in enumerate(chain):
        indent = "  " + ("  " * depth)
        arrow = "└─ granted_by → " if depth > 0 else ""
        typer.echo(f"{indent}{arrow}{r['receipt_id']}  ({r['action']['category']})")

    typer.echo()
    narrate.note(f"root principal: {chain[-1]['issuer_did']}")
    return True


@app.command()
def demo() -> None:
    """The 5-step ARP tour. Reads only — no keys, no network. Idempotent."""
    narrate.banner("ARP v0.1 demo — the format in five steps")
    narrate.note(
        f"corpus: {corpus.VECTORS_DIR.relative_to(corpus.REPO_ROOT)} "
        f"({len(corpus.list_vectors())} vectors)"
    )
    narrate.note(f"trace:  {corpus.NANDA_TRACE.relative_to(corpus.REPO_ROOT)} (if present)")

    total = len(corpus.DEMO_SPINE)
    failures = 0
    for idx, (vid, blurb) in enumerate(corpus.DEMO_SPINE, start=1):
        if not _demo_step(idx, total, vid, blurb):
            failures += 1

    typer.echo()
    if failures:
        narrate.closing(f"{failures} of {total} steps failed — see output above")
        raise typer.Exit(code=1)
    narrate.closing("ARP receipts give humans portable, signed, machine-verifiable proof of")
    typer.secho(
        "  what their agents did — and under what authority.",
        bold=True,
    )
    narrate.divider()


# ── write-side: keygen, issue, grant, revoke ──────────────────────


def _emit_receipt(receipt: dict, out: Path | None) -> None:
    """Write the receipt to --out or stdout, then verify it (paranoia)."""
    text = json.dumps(receipt, indent=2, ensure_ascii=False) + "\n"
    if out:
        out.write_text(text)
        typer.secho(f"wrote {out}", fg=typer.colors.GREEN)
    else:
        typer.echo(text, nl=False)

    # Self-check: a receipt we just signed should always verify.
    ok_flag, stage, detail = _verify_one(receipt, mode="strict")
    grant_id = receipt["action"].get("granted_by_receipt_id")
    if not ok_flag and stage == "authority" and grant_id:
        # An arp/0.2 receipt that needs its grant. Its schema and signature are
        # in order, and this command does not hold the grant.
        typer.secho(
            f"note: a verifier needs grant {grant_id} to accept this arp/0.2 receipt "
            "(`arp verify` reads it from the same file)",
            fg=typer.colors.BRIGHT_BLACK,
            err=True,
        )
        return
    if not ok_flag:
        typer.secho(
            f"\nWARNING: emitted receipt failed self-verification at {stage}: {detail}",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=1)


def _resolve_seed(spec: str) -> bytes:
    """Parse --issuer-key and warn if it's a well-known demo seed."""
    try:
        seed = _issue.parse_seed(spec)
    except ValueError as e:
        typer.secho(f"error: --issuer-key: {e}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from e
    if _issue.seed_is_well_known(seed):
        typer.secho(
            "warning: this is a well-known demo seed; do not sign production traffic with it.",
            fg=typer.colors.YELLOW,
            err=True,
        )
    return seed


@app.command()
def keygen(
    seed: str | None = typer.Option(
        None,
        "--seed",
        help="Use a specific 32-byte ASCII seed (demo only). Default: cryptographically random.",
    ),
    out: Path | None = typer.Option(
        None,
        "--out",
        "-o",
        help="Write base64(seed) to this file (mode 0600). If omitted, prints seed to stdout.",
    ),
) -> None:
    """Generate an Ed25519 keypair and emit its did:key.

    Without --out, prints both the did:key and the base64-encoded seed
    (the private key) to stdout — save the seed somewhere safe.

    With --out, writes the seed to a file with mode 0600 and prints
    only the did:key to stdout.
    """
    seed_bytes = _issue.parse_seed(seed) if seed else _issue.random_seed()
    did = _issue.did_key_for_seed(seed_bytes)
    seed_b64 = base64.b64encode(seed_bytes).decode("ascii")

    if out:
        out.write_text(seed_b64 + "\n")
        with contextlib.suppress(OSError):
            out.chmod(0o600)
        typer.secho(f"wrote seed to {out} (mode 0600)", fg=typer.colors.GREEN)
        typer.echo(f"did: {did}")
    else:
        typer.echo(f"did:  {did}")
        typer.echo(f"seed: base64:{seed_b64}")
        typer.secho(
            "\nSAVE THE SEED. It is the private key. Anyone with it can sign as this DID.",
            fg=typer.colors.YELLOW,
            err=True,
        )


@app.command()
def issue(
    category: str = typer.Argument(
        ..., help="Action category — see `arp vectors list` for valid values."
    ),
    issuer_key: str = typer.Option(
        ..., "--issuer-key", help="Ed25519 seed: 32-byte ASCII, base64:..., or @path/to/file."
    ),
    principal: str = typer.Option(
        ...,
        "--principal",
        help="Principal did:key (the human on whose behalf the agent is acting).",
    ),
    summary: str = typer.Option(
        ..., "--summary", "-s", help="One-sentence human_summary (≤ 280 chars)."
    ),
    outcome: str = typer.Option(
        "completed", "--outcome", help="One of: completed, failed, partial, reversed, pending."
    ),
    counterparty: str | None = typer.Option(None, "--counterparty", help="Counterparty did:key."),
    counterparty_label: str | None = typer.Option(
        None, "--counterparty-label", help="Human-readable counterparty name."
    ),
    amount_cents: int | None = typer.Option(
        None, "--amount", help="Amount in the currency's minor unit (negative = outgoing)."
    ),
    currency: str = typer.Option(
        "USD", "--currency", help="ISO 4217 currency code (used only with --amount)."
    ),
    granted_by: str | None = typer.Option(
        None,
        "--granted-by",
        help="receipt_id of the authority_granted receipt that authorizes this action.",
    ),
    reverses: str | None = typer.Option(
        None, "--reverses", help="receipt_id of the receipt this one reverses (issuer must match)."
    ),
    payload: str | None = typer.Option(
        None, "--payload", help="JSON object for action.machine_payload."
    ),
    receipt_id: str | None = typer.Option(
        None, "--id", help="Override the receipt_id (default: random UUIDv4)."
    ),
    issued_at: str | None = typer.Option(
        None, "--issued-at", help="Override issued_at (default: now, UTC second precision)."
    ),
    out: Path | None = typer.Option(
        None, "--out", "-o", help="Write the receipt to this file (default: stdout)."
    ),
    arp_version: str = typer.Option(
        "arp/0.1",
        "--arp-version",
        help="Receipt version: arp/0.1 or arp/0.2 (spec/arp/0.2/spec.md).",
    ),
) -> None:
    """Issue a fresh signed ARP receipt.

    For category=authority_granted or authority_revoked, prefer the
    convenience commands `arp grant` and `arp revoke` — they enforce the
    required machine_payload shape automatically.
    """
    seed = _resolve_seed(issuer_key)
    issuer_did = _issue.did_key_for_seed(seed)

    try:
        mp = _issue.parse_payload(payload)
        action = _issue.build_action(
            category=category,
            human_summary=summary,
            outcome=outcome,
            counterparty_did=counterparty,
            counterparty_label=counterparty_label,
            amount_cents=amount_cents,
            currency=currency,
            granted_by_receipt_id=granted_by,
            reversal_of_receipt_id=reverses,
            machine_payload=mp,
        )
        receipt = _issue.build_receipt(
            issuer_did=issuer_did,
            principal_did=principal,
            action=action,
            receipt_id=receipt_id,
            issued_at=issued_at,
            version=arp_version,
        )
    except ValueError as e:
        typer.secho(f"error: {e}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from e

    _issue.sign(seed, receipt)
    _emit_receipt(receipt, out)


@app.command()
def grant(
    issuer_key: str = typer.Option(
        ..., "--issuer-key", help="Ed25519 seed of the issuer (principal or sub-delegating agent)."
    ),
    principal: str = typer.Option(
        ...,
        "--principal",
        help=(
            "Principal did:key — the human at the root of the chain. Per spec "
            "§4.5 step 2, MUST be the same for every grant in a chain."
        ),
    ),
    to: str = typer.Option(..., "--to", help="did:key of the agent receiving the authority."),
    scope: str = typer.Option(
        ...,
        "--scope",
        help=(
            "Comma-separated action categories (or '*' for any). "
            "Example: 'data_shared,message_sent'."
        ),
    ),
    expires: str = typer.Option(
        ...,
        "--expires",
        help="grant_expires_at — RFC 3339 UTC second-precision (e.g. 2099-12-31T23:59:59Z).",
    ),
    summary: str | None = typer.Option(
        None, "--summary", "-s", help="Override the auto-generated human_summary."
    ),
    granted_by: str | None = typer.Option(
        None,
        "--granted-by",
        help="receipt_id of the parent grant (set for sub-delegation; omit for genesis grants).",
    ),
    receipt_id: str | None = typer.Option(None, "--id", help="Override the receipt_id."),
    issued_at: str | None = typer.Option(None, "--issued-at", help="Override issued_at."),
    out: Path | None = typer.Option(None, "--out", "-o", help="Write the receipt to this file."),
    arp_version: str = typer.Option(
        "arp/0.1",
        "--arp-version",
        help="Receipt version: arp/0.1 or arp/0.2 (spec/arp/0.2/spec.md).",
    ),
) -> None:
    """Emit an authority_granted receipt with the required machine_payload shape.

    Convenience wrapper around `arp issue authority_granted` that fills in
    machine_payload.granted_scope/granted_to_did/grant_expires_at.
    """
    seed = _resolve_seed(issuer_key)
    issuer_did = _issue.did_key_for_seed(seed)
    scope_list = [s.strip() for s in scope.split(",") if s.strip()]
    if not scope_list:
        typer.secho(
            "error: --scope must contain at least one category", fg=typer.colors.RED, err=True
        )
        raise typer.Exit(code=2)

    auto_summary = (
        f"Granted {to} authority over {scope} until {expires}."
        if not granted_by
        else f"Sub-delegated authority over {scope} to {to} until {expires}."
    )

    try:
        action = _issue.build_action(
            category="authority_granted",
            human_summary=summary or auto_summary,
            outcome="completed",
            granted_by_receipt_id=granted_by,
            machine_payload={
                "granted_scope": scope_list,
                "granted_to_did": to,
                "grant_expires_at": expires,
            },
        )
        receipt = _issue.build_receipt(
            issuer_did=issuer_did,
            principal_did=principal,
            action=action,
            receipt_id=receipt_id,
            issued_at=issued_at,
            version=arp_version,
        )
    except ValueError as e:
        typer.secho(f"error: {e}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from e

    _issue.sign(seed, receipt)
    _emit_receipt(receipt, out)


@app.command()
def revoke(
    issuer_key: str = typer.Option(
        ..., "--issuer-key", help="Ed25519 seed of the principal who originally issued the grant."
    ),
    principal: str = typer.Option(
        ...,
        "--principal",
        help="Principal did:key — must equal the original grant's principal_did.",
    ),
    revokes: str = typer.Option(
        ..., "--revokes", help="receipt_id of the authority_granted receipt being revoked."
    ),
    summary: str | None = typer.Option(
        None, "--summary", "-s", help="Override the auto-generated human_summary."
    ),
    receipt_id: str | None = typer.Option(None, "--id", help="Override the receipt_id."),
    issued_at: str | None = typer.Option(None, "--issued-at", help="Override issued_at."),
    out: Path | None = typer.Option(None, "--out", "-o", help="Write the receipt to this file."),
    arp_version: str = typer.Option(
        "arp/0.1",
        "--arp-version",
        help="Receipt version: arp/0.1 or arp/0.2 (spec/arp/0.2/spec.md).",
    ),
) -> None:
    """Emit an authority_revoked receipt that supersedes a prior grant.

    Per spec §4.5 step 6, strict verifiers reject any action receipt
    referencing a grant that has been revoked before the action's issued_at.
    """
    seed = _resolve_seed(issuer_key)
    issuer_did = _issue.did_key_for_seed(seed)

    try:
        action = _issue.build_action(
            category="authority_revoked",
            human_summary=summary or f"Revoked grant {revokes}.",
            outcome="completed",
            machine_payload={"revokes_receipt_id": revokes},
        )
        receipt = _issue.build_receipt(
            issuer_did=issuer_did,
            principal_did=principal,
            action=action,
            receipt_id=receipt_id,
            issued_at=issued_at,
            version=arp_version,
        )
    except ValueError as e:
        typer.secho(f"error: {e}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from e

    _issue.sign(seed, receipt)
    _emit_receipt(receipt, out)


# ── entry point ────────────────────────────────────────────────────


def main() -> None:
    """Entry point: `python -m arp_cli`. The package installs no `arp` script."""
    app()


if __name__ == "__main__":
    main()
