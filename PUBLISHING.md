# Building and publishing receipt packages

Current source candidates: Python `sm-arp 0.9.0rc1` (receipts), Python
`sm-arp-task 0.1.0rc1` (task profiles, in `packages/sm-arp-task`), Node
`@stellarminds/sm-arp 0.9.0-rc.1` (receipts, in `sdk/typescript`) and Node
`@stellarminds/sm-arp-task 0.1.0-rc.1` (task profiles, in `sdk/typescript-task`). Merging code or building a candidate does not
publish any of them to a registry. Confirm registry availability separately.

## Candidate gates

Keep the versions in `pyproject.toml`, `packages/sm-arp-task/pyproject.toml`, both
Node packages, the shared `sdk/package-lock.json` and
`packages/sm-arp-task/sm_arp_task/schemas/capabilities.json` aligned. The Python and
TypeScript entries in the capabilities file name the task packages and the receipt
package version each requires. After changing inventoried source, regenerate and review the machine-readable manifest:

```bash
python -m conformance.release_manifest --write
python -m conformance.release_manifest
```

Require successful `conformance` and `receipt-packages` workflows on the exact
commit selected for release. They cover Python 3.11/3.12, Node 22/24, PQ-enabled
Python tests, interoperability, signed-body mutations and clean package installs.
The package workflow uploads candidate archives, `source-manifest.json` and
`artifact-manifest.json` with the source commit and archive hashes. These are build
provenance records, not a standards endorsement or independent security audit.

Local packaging, from a checkout with Python build tools and Node dependencies installed:

```bash
python -m build --outdir dist
python -m build packages/sm-arp-task --outdir dist
python -m conformance.package_check dist/*.whl
npm --prefix sdk ci --ignore-scripts
node sdk/typescript/scripts/package-smoke.mjs
node sdk/typescript-task/scripts/package-smoke.mjs
(cd sdk && npm pack -w typescript -w typescript-task --pack-destination ../dist)
python -m conformance.artifact_manifest dist
```

Review the archive contents, licenses, source/schema hashes, version metadata and
installation instructions before publication. Check that optional extras resolve
from their intended registry, including `sm-signing[pq]>=0.3.1` for Python PQ use.

## Python publication

`.github/workflows/release.yml` publishes through PyPI Trusted Publishing (OIDC).
The configured publisher must match owner `Sharathvc23`, repository `sm-arp`,
workflow `release.yml` and its environment configuration. Do not assume an account
or publisher configuration has been provisioned by the candidate build.

The workflow runs on pushed `v*` tags and manual dispatch. A release tag must match
`pyproject.toml` and point at the verified commit. Manual dispatch checks the input
version and absence of an existing tag, publishes, then creates the tag.
Its current input regex rejects PEP 440 spellings such as `0.9.0rc1`; the candidate
therefore requires the tag-triggered path if explicitly approved for publication.

The publishing workflow builds archives and runs `twine check`; it does not itself
run the full candidate gates or compare tag text to package metadata. Verify those
conditions before triggering it. No release tag or publication is created by the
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
