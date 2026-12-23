# Repository discovery and release setup

These settings live in GitHub rather than the repository, so a maintainer must apply them manually.

## About panel

- Description: `Rune Box: an environment where your AI agent can roam freely but with receipts. Open-source governance harness for AI agents.`
- Website: `https://runeward-labs.github.io/RuneBox/`
- Topics: `ai-agents`, `agent-security`, `sandbox`, `policy-engine`, `human-in-the-loop`,
  `agent-harness`, `multi-agent`, `audit-log`, `mcp`, `docker`, `kubernetes`, `rego`, `cel`, `rust`
- Social preview: upload `docs/assets/rune-box-banner.png` (a still of the animated `rune-box-banner.svg`). Check the crop in GitHub's preview
  editor so the subtitle remains visible.

## Before the next release

- Run `make ci` (or `cargo test --workspace --locked`), the security workflow, and the documented
  quickstart from a clean machine.
- Confirm the release builds with Rust 1.95 (the workspace MSRV), uploads the Linux, macOS and
  Windows `runebox_<os>_<arch>` archives, `checksums.txt` with its cosign signatures and the SBOM, and publishes all six
  container images (control plane, egress, agent, sandbox, ide, ide-agents) for amd64 and arm64.
- Optional: set the `HOMEBREW_TAP_TOKEN` secret (write access to `Runeward-Labs/homebrew-tap`) so the
  release workflow pushes the Homebrew formula; without it the formula is rendered but not pushed.
- Confirm the tagged CLI contains `quickstart`, `doctor`, `evidence`, and `policy learn` before
  removing the `main`/release distinction from the README.
- Confirm the Homebrew tap contains the current formula and `brew install Runeward-Labs/tap/runebox`
  still succeeds before updating public install docs.
- Publish and verify the current Python/npm versions before updating registry install docs.
- Run `scripts/set-release-version.py <version>` to update the SDKs, `dist/mcp/server.json`, the
  MCP crate version, the Codex plugin and the Helm chart together.
- Generate a short terminal recording of `runebox quickstart` for the release notes and docs.

## SDK registry publishing

The `publish SDKs` workflow publishes `runee-box` to PyPI and `@runebox/sdk` to npm from a `v*`
tag. Both packages use the same version as the release tag.

1. Create protected GitHub environments named `pypi` and `npm`. Require a maintainer approval and
   restrict deployment to protected release tags.
2. In PyPI, configure the trusted publisher for project `runee-box` with owner `Runeward-Labs`,
   repository `RuneBox`, workflow `publish-sdks.yml`, and environment `pypi`.
3. Create or confirm the `runebox` npm organization. The first `@runebox/sdk` version must be
   bootstrapped by an authenticated npm owner because npm trusted publishing is configured from an
   existing package's settings.
4. After that bootstrap, configure the npm trusted publisher with owner `Runeward-Labs`, repository
   `RuneBox`, workflow `publish-sdks.yml`, environment `npm`, and permission to `npm publish`.
5. Revoke any bootstrap npm token. Future publications use short-lived GitHub OIDC credentials and
   npm provenance rather than a repository secret.

The owner, repository, workflow filename and environment are case-sensitive. npm trusted publisher
connections cannot be edited: delete a stale connection and add its replacement. After adding an npm
connection, complete its first successful publish within two days so npm can bind it to the repository's
immutable identity.

If the GitHub organization or repository is ever renamed, update both trusted publishers and all
package repository metadata before publishing another version. Run `python scripts/check-sdk-versions.py`
before tagging; it refuses SDK manifests that do not identify `Runeward-Labs/RuneBox`.
