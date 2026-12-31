# Use Ondelan Scan in your AI editor

Vendor-neutral [MCP](https://modelcontextprotocol.io) stdio server: `npx ondelan-scan-mcp`.

Only scan projects you own. The server is read-only: it does not enable `--db`, `--active`, `--online`, or `--fix`. Optional `scan_project` arguments `jwks` and `supabaseUrl` fetch a public JWKS (HTTPS GET, no credentials). A quiet report means: no issues found by these checks. It does not mean the app is secure.

Tools: `scan_project`, `explain_finding`, `get_fix_prompt`. Secrets are redacted to a vendor prefix plus the last 4 characters.

Until `ondelan-scan-mcp` is on npm, clone and run the built server:

```bash
git clone https://github.com/Ondelan-consulting/ondelan-scan
cd ondelan-scan
npm ci
npm run build
node packages/mcp/dist/index.js
```

After npm publish, `npx ondelan-scan-mcp` is the install. Until then, every client snippet below: from source, use `node packages/mcp/dist/index.js` in place of `npx -y ondelan-scan-mcp`.

Project-level files (never overwrite existing files): `npx ondelan-scan init --agent <cursor|claude|copilot|codex|gemini|all>`. `cursor`, `claude`, and `all` also install the canonical `SKILL.md` library (same bodies under `.cursor/skills` and `.claude/skills`). `--dry-run` prints paths only.

Paste-ready prompt for any chat AI (no MCP required): `npx ondelan-scan --format prompt --no-write`.

Human-signed review: https://ondelan.com/security-review/

Each snippet below cites the client’s current official docs. Formats that could not be verified are marked **unverified**.

## Cursor

Docs: [MCP](https://cursor.com/docs/context/mcp) · [Install links](https://cursor.com/docs/mcp/install-links)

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

From source (until npm): `node packages/mcp/dist/index.js` in place of `npx -y ondelan-scan-mcp`.

One-click (deeplink; config is base64 of `{ "command": "npx", "args": ["-y", "ondelan-scan-mcp"] }`):

[Add to Cursor](cursor://anysphere.cursor-deeplink/mcp/install?name=ondelan-scan&config=eyJjb21tYW5kIjoibnB4IiwiYXJncyI6WyIteSIsIm9uZGVsYW4tc2Nhbi1tY3AiXX0%3D)

```
cursor://anysphere.cursor-deeplink/mcp/install?name=ondelan-scan&config=eyJjb21tYW5kIjoibnB4IiwiYXJncyI6WyIteSIsIm9uZGVsYW4tc2Nhbi1tY3AiXX0%3D
```

Cursor’s docs also describe a `type` field (`stdio`) for STDIO servers. The examples on the same page omit it. Clients accept the `command` / `args` shape above.

## Claude Code

Docs: [Connect Claude Code to tools via MCP](https://code.claude.com/docs/en/mcp)

```bash
claude mcp add --transport stdio ondelan-scan -- npx -y ondelan-scan-mcp
```

From source (until npm): `node packages/mcp/dist/index.js` in place of `npx -y ondelan-scan-mcp`.

Project scope (writes `.mcp.json`; team-shareable):

```bash
claude mcp add --transport stdio --scope project ondelan-scan -- npx -y ondelan-scan-mcp
```

From source (until npm): `node packages/mcp/dist/index.js` in place of `npx -y ondelan-scan-mcp`.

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

From source (until npm): `node packages/mcp/dist/index.js` in place of `npx -y ondelan-scan-mcp`.

Plugin marketplace JSON (for a Claude Code marketplace you host; not submitted): see [distribution/claude-code/](../distribution/claude-code/). Docs: [Marketplace reference](https://code.claude.com/docs/en/plugins/marketplace-reference). Install after you publish a marketplace:

```bash
claude plugin marketplace add Ondelan-consulting/ondelan-scan
claude plugin install ondelan-scan@ondelan-scan
```

(`claude plugin marketplace add` with a GitHub repo is documented; this repo’s marketplace file lives under `distribution/claude-code/` until Jean copies it to `.claude-plugin/marketplace.json` at the repo root. Until then, use `claude mcp add`.)

## Claude Desktop

Docs: [Connect to local MCP servers](https://modelcontextprotocol.io/docs/develop/connect-local-servers)

Config file:

- macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`
- Windows: `%APPDATA%\Claude\claude_desktop_config.json`
- Linux: `~/.config/Claude/claude_desktop_config.json`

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

From source (until npm): `node packages/mcp/dist/index.js` in place of `npx -y ondelan-scan-mcp`.

Restart Claude Desktop after saving.

## VS Code + GitHub Copilot

Two files, because the Copilot harness and the older editor-managed path differ.

### Copilot harness (preferred): workspace-root `.mcp.json`

Docs: [MCP configuration reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration) (portable `mcpServers`; workspace-root `.mcp.json`). Also [Integrate MCP servers with Copilot](https://code.visualstudio.com/api/extension-guides/ai/mcp).

The Local harness that reads `.vscode/mcp.json` is **deprecated and scheduled for removal in February 2027**. New Copilot configs should use native destinations: workspace-root `.mcp.json` or `~/.copilot/mcp-config.json`.

```json
{
  "mcpServers": {
    "ondelan-scan": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "ondelan-scan-mcp"],
      "tools": ["*"]
    }
  }
}
```

From source (until npm): `node packages/mcp/dist/index.js` in place of `npx -y ondelan-scan-mcp`.

Install link (editor-managed install URL; docs: [Create an MCP installation or lookup URL](https://code.visualstudio.com/api/extension-guides/ai/mcp)):

```
vscode:mcp/install?%7B%22name%22%3A%22ondelan-scan%22%2C%22command%22%3A%22npx%22%2C%22args%22%3A%5B%22-y%22%2C%22ondelan-scan-mcp%22%5D%7D
```

VS Code’s own docs note that `code --add-mcp` and this install URL target editor-managed configuration, not the portable Copilot files. Still useful for the editor UI.

### `.vscode/mcp.json` (GitHub docs; Local harness)

Docs: [Extending GitHub Copilot Chat with MCP servers](https://docs.github.com/en/copilot/how-tos/copilot-in-your-ide/customize-copilot/extend-copilot-with-tools-and-context/extend-copilot-chat-with-mcp) still tell you to create `.vscode/mcp.json` with a top-level `servers` object. Eligible definitions can be forwarded to Copilot, but this is the deprecated Local path.

```json
{
  "servers": {
    "ondelan-scan": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "ondelan-scan-mcp"]
    }
  }
}
```

From source (until npm): `node packages/mcp/dist/index.js` in place of `npx -y ondelan-scan-mcp`.

`ondelan-scan init --agent copilot` writes **both** `.mcp.json` and `.vscode/mcp.json` so either harness can find the server.

## Windsurf (Cascade)

Docs: [Windsurf Cascade MCP configuration](https://docs.devin.ai/windsurf/plugins/cascade/mcp)

User-level files (verified):

- Cortex / Cascade: `~/.config/devin/mcp_config.json` (or `$XDG_CONFIG_HOME/devin/mcp_config.json`)
- Windows: `%AppData%/devin/mcp_config.json`
- Editor discovery (stable): `~/.codeium/windsurf/mcp_config.json`
- Editor discovery (Next): `~/.codeium/windsurf-next/mcp_config.json`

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

From source (until npm): `node packages/mcp/dist/index.js` in place of `npx -y ondelan-scan-mcp`.

**Unverified:** a workspace-level `mcp_config.json` next to the project. Official docs describe user-level files only. Do not assume a repo-root `mcp_config.json` is read.

## OpenAI Codex CLI / ChatGPT desktop

Docs: [Model Context Protocol](https://learn.chatgpt.com/docs/extend/mcp)

CLI:

```bash
codex mcp add ondelan-scan -- npx -y ondelan-scan-mcp
```

From source (until npm): `node packages/mcp/dist/index.js` in place of `npx -y ondelan-scan-mcp`.

Or `~/.codex/config.toml` (user) / `.codex/config.toml` (trusted project):

```toml
[mcp_servers.ondelan-scan]
command = "npx"
args = ["-y", "ondelan-scan-mcp"]
```

From source (until npm): `node packages/mcp/dist/index.js` in place of `npx -y ondelan-scan-mcp`.

## Gemini CLI

Docs: [Configuration](https://google-gemini.github.io/gemini-cli/docs/get-started/configuration.html) (`mcpServers` in `settings.json`) · [MCP servers](https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/mcp-server.md)

User file: `~/.gemini/settings.json`. Project file: `.gemini/settings.json`.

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

From source (until npm): `node packages/mcp/dist/index.js` in place of `npx -y ondelan-scan-mcp`.

## Zed

Docs: [Model Context Protocol](https://zed.dev/docs/ai/mcp)

Settings → AI → MCP Servers → Add Local Server, or `zed: open settings file`:

```json
{
  "context_servers": {
    "ondelan-scan": {
      "command": "npx",
      "args": ["-y", "ondelan-scan-mcp"],
      "env": {}
    }
  }
}
```

From source (until npm): `node packages/mcp/dist/index.js` in place of `npx -y ondelan-scan-mcp`.

## Cline

Docs: [MCP](https://docs.cline.bot/mcp/mcp-overview)

CLI: `cline mcp add ondelan-scan --yes -- npx -y ondelan-scan-mcp`

From source (until npm): `node packages/mcp/dist/index.js` in place of `npx -y ondelan-scan-mcp`.

IDE: MCP Servers → Configure MCP Servers. CLI settings file: `~/.cline/data/settings/cline_mcp_settings.json` (override with `CLINE_MCP_SETTINGS_PATH`).

```json
{
  "mcpServers": {
    "ondelan-scan": {
      "command": "npx",
      "args": ["-y", "ondelan-scan-mcp"],
      "disabled": false,
      "autoApprove": []
    }
  }
}
```

From source (until npm): `node packages/mcp/dist/index.js` in place of `npx -y ondelan-scan-mcp`.

Leave `autoApprove` empty so tool calls stay confirmed.

## Continue

Docs: [How to Set Up MCP in Continue](https://docs.continue.dev/customize/deep-dives/mcp)

YAML block in `.continue/mcpServers/` (for example `.continue/mcpServers/ondelan-scan.yaml`):

```yaml
name: Ondelan Scan
version: 0.0.1
schema: v1
mcpServers:
  - name: ondelan-scan
    command: npx
    args:
      - "-y"
      - ondelan-scan-mcp
```

From source (until npm): `node packages/mcp/dist/index.js` in place of `npx -y ondelan-scan-mcp`.

Continue also accepts a JSON `mcpServers` file in `.continue/mcpServers/` (same shape as Cursor / Claude Desktop).

## Unverified client formats

| Client | What is unverified |
| --- | --- |
| Windsurf | Workspace-level `mcp_config.json` (project root). Official docs only document user-level `~/.config/devin/mcp_config.json` and `~/.codeium/windsurf/mcp_config.json`. |

Do not guess other files (`mcp.json` at the Windsurf workspace root, JetBrains-only paths, and so on). Prefer the snippets above.

## Agent instruction files

`npx ondelan-scan init --agent …` writes thin pointers (never overwrites):

| `--agent` | Files |
| --- | --- |
| `cursor` | `AGENTS.md`, `.cursor/rules/ondelan-scan.mdc`, `.cursor/mcp.json` |
| `claude` | `AGENTS.md`, `CLAUDE.md`, `.mcp.json` |
| `copilot` | `AGENTS.md`, `.github/copilot-instructions.md`, `.vscode/mcp.json`, `.mcp.json` |
| `codex` | `AGENTS.md`, `.codex/config.toml` |
| `gemini` | `AGENTS.md`, `GEMINI.md`, `.gemini/settings.json` |
| `all` | union of the above, each path once |

Existing files: the command prints the snippet to add by hand.

## Hosted remote MCP / GPT Action

Not in this package. Design note only: [docs/design/hosted-tier.md](design/hosted-tier.md). Local CLI stays no-network by default.
