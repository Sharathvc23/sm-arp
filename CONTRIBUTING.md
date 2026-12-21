# Contributing to ARP

Contributions are accepted under the Developer Certificate of Origin (DCO)
sign-off model. Add `Signed-off-by: Your Name <you@example.com>` to every
commit (`git commit -s`).

## Change process

1. Open a PR that updates the spec, the JSON Schemas, the vectors, and any
   affected conformance code **together**. Drift between these is a defect.
2. The PR description MUST include a "Why this is a wire-protocol change"
   section explaining the change's impact on existing receipts and badges.
3. CI runs the conformance suite. PRs that break existing vectors must either
   (a) update the affected vectors with rationale or (b) be rejected.
4. Two maintainer reviews required before merge.

## Packages built on sm-arp

The `dependents` workflow runs the tests of the public packages built on
sm-arp (listed in `.github/workflows/dependents.yml`) against every pull
request. Read its result for each of them before merging:

- **ok**: their tests pass and their declared range admits the new version.
- **needs update**: their tests pass, but their declared range shuts the new
  version out. Expected when the version moves past their cap; they need a
  range change, not a code change, before they can take the release.
- **breaks**: their tests fail with this change and pass without it. The job
  fails. Either change this pull request, or say in its description what
  each of them must change, and treat the change as breaking.
- **already failing**: their tests fail without this change too.

A package that starts building on sm-arp is added to the matrix in that
workflow.

## What goes here vs. the reference implementations

- Spec text, schemas, vectors, conformance harness, badge program — here.
- Concrete agent runtimes that implement ARP — in their own repos. They link
  back here for the spec and bundle this package via
  `pip install sm-arp` for the conformance harness.

See `spec/arp/0.1/governance.md` for the full governance model.
