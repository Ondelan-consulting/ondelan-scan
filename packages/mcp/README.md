# ondelan-scan-mcp

Vendor-neutral [Model Context Protocol](https://modelcontextprotocol.io) stdio server for [Ondelan Scan](https://ondelan.com/scan/).

Apache-2.0. No telemetry. Read-only local scan. **Only scan projects you own.**

A quiet report means: no issues found by these checks. It does not mean the app is secure.

## Tools

| Tool | What it does |
| --- | --- |
| `scan_project` | Scan a local path you own. No network. No `--db` / `--active` / `--online`. |
| `explain_finding` | Explain a `checkId` or a `findingId` from the last scan in this session. |
| `get_fix_prompt` | Return a paste-ready, model-agnostic fix prompt (secrets redacted). |

Output is structured (`outputSchema` / `structuredContent`) and redacted (vendor prefix plus the last 4 characters of secrets).

This server does **not** auto-apply patches. `--fix` is a CLI flag the user must pass themselves.

## Run

```bash
npx ondelan-scan-mcp
```

Until npm publish, from source: `node packages/mcp/dist/index.js` (see [docs/integrations.md](../../docs/integrations.md)).

Client install snippets (Cursor, Claude Code, VS Code, Copilot, Codex, Gemini CLI, Zed, Cline, Continue, Windsurf): [docs/integrations.md](../../docs/integrations.md).

Prepared (not submitted) registry entries: [distribution/README.md](../../distribution/README.md).

Human-signed review: https://ondelan.com/security-review/
