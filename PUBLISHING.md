# Building and publishing receipt packages

Current source candidates: Python `sm-arp 0.9.0rc1` (receipts), Python
`sm-arp-task 0.1.0rc1` (task profiles, in `packages/sm-arp-task`), Node
`@stellarminds/sm-arp 0.9.0-rc.1` (receipts, in `sdk/typescript`) and Node
`@stellarminds/sm-arp-task 0.1.0-rc.1` (task profiles, in `sdk/typescript-task`). Merging code or building a candidate does not
publish any of them to a registry. Confirm registry availability separately.

## Two release units

The repository releases two units, each with its own version, tag, manifest,
candidate build and publish workflow:

| Unit | Contents | Tag | Manifest | Candidate job | PyPI workflow |
|---|---|---|---|---|---|
| `sm-arp` | Python `sm-arp`, Node `@stellarminds/sm-arp` | `v<version>`, e.g. `v0.9.0rc1` | `release/sm-arp.json` | `candidate-core` | `release.yml` |
| `sm-arp-task` | Python `sm-arp-task`, Node `@stellarminds/sm-arp-task` | `task-v<version>`, e.g. `task-v0.1.0rc1` | `release/sm-arp-task.json` | `candidate-task` | `release-task.yml` |

Within a unit the Python and Node versions are the same release spelled for each
registry (`0.9.0rc1` and `0.9.0-rc.1`); the manifest check fails if they drift. A
`task-v*` tag does not match `v*`, so a tag publishes only its own unit. Release
`sm-arp` before an `sm-arp-task` that needs a new `sm-arp`: PyPI and npm accept an
upload whose dependency does not exist yet.

## Candidate gates

Keep the versions in `pyproject.toml`, `packages/sm-arp-task/pyproject.toml`, both
Node packages, the shared `sdk/package-lock.json` and
`packages/sm-arp-task/sm_arp_task/schemas/capabilities.json` aligned. The Python and
TypeScript entries in the capabilities file name the task packages and the receipt
package version each requires. After changing inventoried source, regenerate and
review the machine-readable manifests:

```bash
python -m conformance.release_manifest --write              # both units
python -m conformance.release_manifest --package sm-arp     # check one unit
python -m conformance.release_manifest --package sm-arp-task
```

Require successful `conformance` and `receipt-packages` workflows on the exact
commit selected for release. `conformance` runs the full Python suite on 3.11 and
3.12 with post-quantum tests required (the required `conformance (3.11)` and
`conformance (3.12)` checks), `core-only` runs the receipt core's tests with
`sm-arp-task` not installed, `sdk-core` tests the Node core alone, and `sdk-task`
runs the Node task package, the cross-language interop and adversarial corpora and
the frozen-vector drift checks. Each candidate job uploads its own archives,
`source-manifest.json` and `artifact-manifest.json` with the source commit, the
unit's tag and the archive hashes. These are build provenance records, not a
standards endorsement or independent security audit.

Local packaging of `sm-arp`, from a checkout with Python build tools and Node
dependencies installed:

```bash
python -m build --outdir dist/core
python -m conformance.package_check core dist/core/*.whl
npm --prefix sdk ci --ignore-scripts
node sdk/typescript/scripts/package-smoke.mjs
(cd sdk && npm pack -w typescript --pack-destination ../dist/core)
python -m conformance.artifact_manifest --package sm-arp dist/core
```

And of `sm-arp-task`, checked against an `sm-arp` wheel kept out of its candidate:

```bash
python -m build --wheel --outdir dist/deps
python -m build packages/sm-arp-task --outdir dist/task
python -m conformance.package_check task dist/deps/*.whl dist/task/*.whl
node sdk/typescript-task/scripts/package-smoke.mjs
(cd sdk && npm run build -w typescript && npm pack -w typescript-task --pack-destination ../dist/task)
python -m conformance.artifact_manifest --package sm-arp-task dist/task
```

Review the archive contents, licenses, source/schema hashes, version metadata and
installation instructions before publication. Check that optional extras resolve
from their intended registry, including `sm-signing[pq]>=0.3.1` for Python PQ use.

## Python publication

`.github/workflows/release.yml` publishes `sm-arp` and
`.github/workflows/release-task.yml` publishes `sm-arp-task`, both through PyPI
Trusted Publishing (OIDC). Each PyPI project needs its own publisher, matching owner
`Sharathvc23`, repository `sm-arp` and its workflow file: `release.yml` for `sm-arp`,
`release-task.yml` for `sm-arp-task`. Before the first `sm-arp-task` upload this is a
pending publisher. Do not assume an account or publisher configuration has been
provisioned by the candidate build.

`release.yml` runs on pushed `v*` tags and `release-task.yml` on pushed `task-v*`
tags; both also run by manual dispatch. On a tag push the workflow refuses unless the
tag names exactly the version its `pyproject.toml` declares. Manual dispatch accepts
a PEP 440 version such as `0.9.0rc1`, checks it against `pyproject.toml` and that no
tag for it exists, publishes, then creates the tag at the published commit.

The publishing workflows build archives and run `twine check`; they do not
themselves run the full candidate gates. Verify those on the tagged commit before
triggering them. No release tag or publication is created by the
documentation-update workflow.

## Node publication

No npm publication workflow is configured. Publish `@stellarminds/sm-arp` before
`@stellarminds/sm-arp-task`, which depends on it. Confirm control of the package scope,
registry credentials/provenance configuration, intended version and distribution
tag before a separately authorized publication. A prerelease should use an
explicit candidate distribution tag rather than silently replacing `latest`.
Until publication is confirmed, give users source-build or candidate-archive
instructions, not an install command claiming registry availability.

## Contract versions and conformance claims

SDK versions do not change signed wire versions automatically. Preserve existing
vectors; introduce explicit profile/policy versions when semantics become
incompatible. Record compatibility changes and limitations in the changelog and
capability metadata. Task-kit results cover their tested surface; the
[base ARP conformance process](spec/arp/0.1/conformance.md) remains separate.
