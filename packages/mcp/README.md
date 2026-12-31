# ondelan-scan-mcp

Vendor-neutral [Model Context Protocol](https://modelcontextprotocol.io) stdio server for [Ondelan Scan](https://ondelan.com/scan/).

Apache-2.0. No telemetry. Read-only local scan. **Only scan projects you own.**

A quiet report means: no issues found by these checks. It does not mean the app is secure.

Requires Node 20+.

## Quickstart

```bash
npx -y ondelan-scan-mcp
```

The process speaks JSON-RPC 2.0 over stdio. Point an MCP client at that command. Do not pass `--db`, `--active`, `--online`, or `--fix`: the server refuses them. Optional `scan_project` arguments `jwks` and `supabaseUrl` are the same opt-in public JWKS GET as the CLI (HTTPS only, no credentials).

## Cursor

Project file: `.cursor/mcp.json`. User file: `~/.cursor/mcp.json`.

```json
{
  "mcpServers": {
    "ondelan-scan": {
      "command": "npx",
      "args": ["-y", "ondelan-scan-mcp"]
    }
  }
}
```

## Claude Code

```bash
claude mcp add --transport stdio ondelan-scan -- npx -y ondelan-scan-mcp
```

Or `.mcp.json` at the project root:

```json
{
  "mcpServers": {
    "ondelan-scan": {
      "command": "npx",
      "args": ["-y", "ondelan-scan-mcp"]
    }
  }
}
```

Other editors: [install snippets](https://github.com/Ondelan-consulting/ondelan-scan/blob/main/docs/integrations.md).

## Tools

| Tool | What it does |
| --- | --- |
| `scan_project` | Scan a local path you own. No `--db` / `--active` / `--online`. Optional `jwks` / `supabaseUrl` public JWKS GET. |
| `explain_finding` | Explain a `checkId` or a `findingId` from the last scan in this session. |
| `get_fix_prompt` | Return a paste-ready, model-agnostic fix prompt (secrets redacted). |

Output is structured (`outputSchema` / `structuredContent`) and redacted (vendor prefix plus the last 4 characters of secrets).

This server does **not** auto-apply patches. `--fix` is a CLI flag you pass yourself.

## Security model

Offline by default. The MCP server is a local, read-only wrapper around `ondelan-scan`:

- Scans only files on disk at the path you pass
- Refuses `--online`, `--active`, `--db`, and `--fix` (and the same keys as tool inputs)
- Optional `jwks` / `supabaseUrl`: HTTPS GET of a public JWKS you name (no credentials, no telemetry)
- Writes nothing to the project (`--no-write`)
- Sends no telemetry
- Redacts secrets and connection strings in tool output

A quiet report is not a security guarantee. For a human-signed review: [ondelan.com/security-review](https://ondelan.com/security-review/).

## Built by Ondelan Conseil

Ondelan Conseil builds production web and AI apps, runs security and architecture audits, and provides technical consulting. [ondelan.com](https://ondelan.com) · [hello@ondelan.com](mailto:hello@ondelan.com)
