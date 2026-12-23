# Changelog

## v0.4.7

### Changed: images and links use the current organization name

- Images are published under `ghcr.io/runeward-labs/`, and the CLI, starter policy, Helm chart, examples and docs name them there. Homebrew is `brew install Runeward-Labs/tap/runebox`.
- v0.4.6 and older name images under the earlier organization path. Upgrade, or set `RUNEBOX_EGRESS_IMAGE` and the Charter's `host.image` to the `ghcr.io/runeward-labs/` images.
- Release signatures come from `Runeward-Labs/RuneBox`'s `release.yml`. `install.sh` checks each release against the exact identity it was signed under, so older releases still verify.
- Release binaries pin the default egress image by digest.

### Added

- `runebox fix` and stable `doctor` check IDs. Doctor checks the backend (engine, Kubernetes context, Pod Security, CRDs and controller skew), free disk, the signing key, audit sinks, the policy bundle, egress rules, MCP endpoints and image pulls. `fix` repairs what is safe and local; installing CRDs and re-pinning a tag-only image need `--check`.
- `[withhold]`: refuse files and values matching path globs, credential detectors or regexes before they enter a Citadel, in `[[file]]` sources and bodies, literal env values, `copy_from` names and text contents, and tool-call arguments. Declared secrets are exempt.
- `runebox policy learn` proposes exact `[[network.rule]]` allows from strict-egress denials.

### Changed

- TLS uses the aws-lc-rs provider, with hybrid post-quantum key exchange (X25519MLKEM768) by default.
- Validation rejects a `[[network.rule]]` verdict other than `allow` or `deny`, and `[cohort] replicas` below 1 (unset means 1).
- A `pending` tool result keeps its approval in the Conclave inbox; a late decision settles the next identical call once.
- `GET /v1/charters` entries carry `error` for a Charter that does not load. `idle_timeout_secs` is absent while a workspace is not in memory.

### Fixed

- `Ledger::close` releases the writer lock, so an immediate reopen no longer fails.
- Run, workspace and session records name the principal that created the Citadel.

### Dependencies

- ed25519-dalek 3, rsa 0.10, kube 5.2, rustls 0.23.49 and the combined Dependabot updates.

## v0.4.6

### Breaking: Kubernetes enforces Pod Security `restricted` by default

- The managed namespace now enforces the `restricted` Pod Security level by default (`RUNEBOX_K8S_PSA_ENFORCE`; Helm `podSecurityStandard.enforce`, now passed to the server and controller). It was `privileged`.
- Rune Box checks each Citadel pod against the configured level and refuses a Charter that needs more before creating anything. The error names the container, the control and the setting to change.
- Charters with `[network] default = "deny"` need `RUNEBOX_K8S_PSA_ENFORCE=privileged`. Charters with `[filesystem]` or `[process]` (the in-sandbox supervisor), or with `host.user = "root"`, need `baseline`.
- Unsupervised sandboxes run as a non-root `host.user` (uid 1000 when unset), and the workspace is group-owned by its gid. On Kubernetes, `host.user` must be numeric (`uid[:gid]`) or `root`.
- The proxy egress sidecar runs as the egress image's non-root user.
- The Helm chart refuses to render the direct-volume driver unless enforce is `privileged`.

### Added

- `GET /v1/charters` entries report each Charter's effective isolation: `enforce` (`strict`, `l3` or `none`), `dns_resolvers` (pinned resolver IPs, empty when none) and `runtime` (the OCI runtime or microVM monitor, `null` for the engine default). The TypeScript `Profile` type includes them.
- Releases publish `images.json`, the digest of every image built, with a keyless signature (`images.json.sigstore.json`).
- The published Helm chart pins Rune Box's own images (server, egress and CSI driver) by digest. The chart has a new `image.digest` value.
- A test keeps every default image pinned by digest. The binary's built-in egress image stays on the release tag; pin it with `RUNEBOX_EGRESS_IMAGE` from `images.json`.
