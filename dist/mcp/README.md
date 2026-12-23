# Publishing runebox to MCP registries

[`server.json`](./server.json) is the [Model Context Protocol registry][mcp-reg]
manifest for runebox. It declares the server's reverse-DNS name
(`io.github.Runeward-Labs/runebox`), its source repository, and two ways to run
it:

- a **stdio package** — `runebox mcp` shipped as the OCI image
  `ghcr.io/runeward-labs/runebox`, and
- an optional **streamable HTTP remote** at `http://localhost:8080/mcp` (served
  by `runebox serve`).

The MCP tools this server exposes are documented in
[`../skill/SKILL.md`](../skill/SKILL.md):
`runebox_create_citadel`, `runebox_shell`, `runebox_python`,
`runebox_node`, `runebox_read_file`, `runebox_write_file`,
`runebox_list_files`, `runebox_search_files`, `runebox_list_conclave`,
`runebox_kill_citadel`.

## Validate and publish to the registry

The MCP registry is published to with the official [`mcp-publisher`][publisher]
CLI. From this directory:

```bash
# 1. Install the publisher CLI (macOS/Linux). Homebrew:
brew install mcp-publisher
#    …or grab the prebuilt release binary:
#    curl -L "https://github.com/modelcontextprotocol/registry/releases/latest/download/mcp-publisher_$(uname -s | tr '[:upper:]' '[:lower:]')_$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/').tar.gz" | tar xz mcp-publisher && sudo mv mcp-publisher /usr/local/bin/

# 2. Authenticate. GitHub auth proves you own the io.github.Runeward-Labs/* namespace.
mcp-publisher login github

# 3. Validate the manifest against the registry schema, then publish.
mcp-publisher publish ./server.json
```

The `name` namespace (`io.github.Runeward-Labs/...`) must match the GitHub account
you authenticate as — that ownership check is how the registry prevents
namespace squatting. Because this is an **organization** namespace, your
membership in `Runeward-Labs` must be **public** for GitHub auth to grant it
(Org → People → publicize membership), and you must re-run
`mcp-publisher login github` after changing that so the token reflects it.
Bump `version` on every release and keep it in sync with the OCI image tag under
`packages[].version`.

## Configure runebox as an MCP server in a client

The published registry entry is just discovery metadata — clients still need a
local `mcpServers` config to actually launch the server. runebox runs as a
stdio server via `runebox mcp`.

### Claude Desktop

Edit `claude_desktop_config.json`
(macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "runebox": {
      "command": "runebox",
      "args": ["mcp"],
      "env": {
        "RUNEBOX_CONFIG_DIR": "/absolute/path/to/your/profiles"
      }
    }
  }
}
```

### Cursor

Add to `~/.cursor/mcp.json` (global) or `.cursor/mcp.json` (project):

```json
{
  "mcpServers": {
    "runebox": {
      "command": "runebox",
      "args": ["mcp"]
    }
  }
}
```

`command` must be on your `PATH` (install a release, or build it with
`cargo build --release --locked -p runebox-cli --bin runebox` and install
`target/release/runebox`, or point
`command` at the absolute path of the built binary). `env` is optional; set
`RUNEBOX_CONFIG_DIR` to pin profile resolution and `RUNEBOX_STATE_DIR` to pin
where the audit ledger is written.

### Streamable HTTP remote (alternative)

If you'd rather run the control plane once and connect clients to it over HTTP,
start `runebox serve` and point a streamable-HTTP-capable client at
`http://localhost:8080/mcp` (the `remotes` entry in `server.json`).

[mcp-reg]: https://github.com/modelcontextprotocol/registry
[publisher]: https://github.com/modelcontextprotocol/registry/blob/main/docs/guides/publishing/publish-server.md
