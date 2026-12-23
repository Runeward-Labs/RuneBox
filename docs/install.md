# Install

## Choose an installation

| Install with | What it installs | Command |
| --- | --- | --- |
| [Homebrew](https://github.com/Runeward-Labs/homebrew-tap) | Rune Box CLI for macOS or Linux | `brew install Runeward-Labs/tap/runebox` |
| [PyPI](https://pypi.org/project/runee-box/) | Python client and agent-framework adapters | `python -m pip install runee-box` |
| [npm](https://www.npmjs.com/package/@runebox/sdk) | TypeScript client and agent-framework tools | `npm install @runebox/sdk` |

For normal local use, install the CLI with Homebrew. For an agent integration, install the SDK for
its language as well. The pip and npm packages connect to a running Rune Box API; they do not
replace the CLI/runtime.

## Homebrew — CLI

Homebrew installs the current signed CLI release on macOS or Linux:

```bash
brew install Runeward-Labs/tap/runebox
runebox version
runebox quickstart
```

The formula was named `runebox` before v0.4.2. `brew upgrade` moves an existing install to
`runebox`.

The command was called `runeward` before v0.4.4; that name still works for one release.

Local sandboxes also require a running Docker, OrbStack, or Podman engine.

## pip — Python SDK

Requires Python 3.9 or newer. The base client has no third-party runtime dependencies.

```bash
python -m pip install runee-box
python -c "import runebox; print(runebox.__version__)"
```

## npm — TypeScript SDK

Requires Node.js 18 or newer.

```bash
npm install @runebox/sdk
npm ls @runebox/sdk
```

See [Adapters](adapters.md) for optional framework dependencies.

## Signed release installer (macOS/Linux alternative)

The installer requires `curl` or `wget`, `tar`, a SHA-256 utility, and
[`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/). It fails closed: the
signed checksum manifest is verified before the archive checksum and install.

```bash
curl -fsSL https://raw.githubusercontent.com/Runeward-Labs/RuneBox/main/install.sh | sh
```

Pin a release or location:

```bash
RUNEBOX_VERSION=v0.4.4 RUNEBOX_BIN_DIR="$HOME/.local/bin" \
  sh -c "$(curl -fsSL https://raw.githubusercontent.com/Runeward-Labs/RuneBox/main/install.sh)"
```

The shell installer supports macOS and Linux. Windows CLI archives are available from
[GitHub Releases](https://github.com/Runeward-Labs/RuneBox/releases); the in-sandbox helpers are Linux
binaries because they run inside Docker or Kubernetes.

## From source

The documentation follows `main`. Build from source with **Rust 1.95** or newer to use unreleased
changes:

```bash
git clone https://github.com/Runeward-Labs/RuneBox
cd RuneBox
cargo build --release --locked -p runebox-cli --bin runebox
./target/release/runebox version
```

The Linux-only helpers build the same way: `-p runebox-egress`, `-p runebox-supervisor` and
`-p runebox-browser`.

## Container images

Published multi-architecture images:

```bash
docker pull ghcr.io/runeward-labs/runebox:latest
docker pull ghcr.io/runeward-labs/runebox-egress:latest
docker pull ghcr.io/runeward-labs/runebox-agent:latest
docker pull ghcr.io/runeward-labs/runebox-sandbox:latest
docker pull ghcr.io/runeward-labs/runebox-ide:latest
docker pull ghcr.io/runeward-labs/runebox-ide-agents:latest
```

Images and release checksums are signed keylessly by the release workflow, run for the release's
tag. Verify `checksums.txt` from a release, with its tag (for example `v0.4.7`) for `<tag>`:

```bash
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity https://github.com/Runeward-Labs/RuneBox/.github/workflows/release.yml@refs/tags/<tag> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
```

Verify an image:

```bash
cosign verify ghcr.io/runeward-labs/runebox:<tag> \
  --certificate-identity https://github.com/Runeward-Labs/RuneBox/.github/workflows/release.yml@refs/tags/<tag> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Releases up to v0.4.6 were signed under the repository's earlier names. For those, use
`https://github.com/Runeeward/RuneBox/...` (v0.4.2 to v0.4.6) or
`https://github.com/Runeeward/runeward/...` (v0.4.0 and v0.4.1) in the identity, with the same
workflow path and tag.

Each release also publishes `images.json`, the digest of every image it built, with a signature
(`images.json.sigstore.json`; verify it like `checksums.txt`). The release's Helm chart already pins
Rune Box's own images by digest. From v0.4.7, released binaries pin their built-in egress image by
digest too. A binary built from source uses the version tag
(`ghcr.io/runeward-labs/runebox-egress:v<version>`); set `RUNEBOX_EGRESS_IMAGE` to pin it.

See [SECURITY.md](https://github.com/Runeward-Labs/RuneBox/blob/main/SECURITY.md) for more.

## Runtime prerequisites

- Docker, OrbStack, or Podman for local sandboxes.
- Optionally Kubernetes and Helm for cluster deployments.
- Run `runebox doctor <policy>` before launch to check the selected runtime and image.

Next: [Quickstart](quickstart.md).
