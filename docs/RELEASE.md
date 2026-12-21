# Release runbook

This runbook is the release gate for Clanker Guard server and agent artifacts.

## Governance checks before releasing

1. `master` must be protected with the required CI and Security checks plus
   required pull requests and enforced admin rules. Verify:

   ```
   GH_TOKEN="$(gh auth token)" ./scripts/check-branch-protection.sh derekzacharias/clanker
   ```

2. Every GitHub Action in `.github/workflows/` is pinned to a commit SHA and
   every installed security tool (`govulncheck`, `gosec`, Trivy) is pinned to a
   fixed version. Verify:

   ```
   bash scripts/workflows.test.sh
   ```

3. The release tag must match the tracked `VERSION` file. The Release workflow
   (`.github/workflows/release.yml`) refuses to publish on a mismatch.

4. Documentation, version stamps and links must be consistent. Verify:

   ```
   bash scripts/check-docs-consistency.sh
   ```

   Update `VERSION` (server/CLI/UI/OpenAPI), `AGENT_VERSION` (agent release
   examples), and any ADR or architecture-impacting release note in the same
   change. The automated check rejects obsolete release URLs, broken relative
   links, version drift and unformatted Guard/agent Go files.

5. Architecture-affecting changes should reference or add an ADR under
   `docs/adr/` (derived-state outbox, materialized read model, Windows
   detection precedence are the current set). CODEOWNERS routes every path to
   the maintainer for review.

## Release workflow

Pushing a `v<version>` tag (or dispatching the Release workflow with a tag
input) runs the release smoke tests, builds the static server and UI, builds the
scratch container image, generates source and image SPDX SBOMs with Syft,
signs artifacts and the pushed `ghcr.io` image keyless with cosign/OIDC, attests
build provenance for both artifacts and the image, and publishes a GitHub
release with checksums, bundles and SBOMs.

The workflow refuses to run if `master` protection is missing any required
check. The agent release remains built by `scripts/build-agent-release.sh` from
the `clanker-guard-agent` release repository with the pinned signing key.

## WebKit stability

The Playwright WebKit project previously timed out loading `/reports` on CI.
The apt-install failure on the runner was fixed by removing the stale Microsoft
apt source before `playwright install --with-deps`, and the reports spec waits
for the API-backed row rather than assuming an instant render. Video recording
is disabled (traces and screenshots still retain failures) to reduce renderer
memory pressure. Firefox is the only project with a CI-only single retry: its
headless renderer has crashed ("frame.evaluate: Page crashed") during the heavy
asset-detail axe scan, which is a browser crash rather than an assertion
failure; WebKit and Chromium stay at zero retries. Before a release, run the
reports spec repeatedly for WebKit:

```
cd web && npx playwright test --project=webkit e2e/reports.spec.ts --repeat-each=10
```

## Rollback

If a release fails after deployment, `scripts/deploy-docker4.sh` automatically
restores the verified pre-upgrade backup and restarts the previous immutable
image ID. For a manual rollback, follow the restore drill in
`docs/DEPLOYMENT.md`; never start an older binary against a newer
`schema_migrations` version.
