# Distribution (prepared, not submitted)

These files are ready for Jean to submit **after** review. This repository’s agents and CI must not:

- open PRs on other repos
- publish to npm, the MCP Registry, Smithery, Cursor Directory, Docker MCP Catalog, or awesome-mcp-servers
- create marketplace listings
- change GitHub repo settings, tags, or DNS

Local CLI: `npx ondelan-scan`. MCP: `npx ondelan-scan-mcp`. Brochure: https://ondelan.com/scan/. Paid review: https://ondelan.com/security-review/.

GitHub: https://github.com/Ondelan-consulting/ondelan-scan

## Targets

| Target | Files here | Exact submit step | Jean must approve |
| --- | --- | --- | --- |
| Official MCP Registry | [`mcp-registry/server.json`](mcp-registry/server.json) | After npm publish of `ondelan-scan-mcp`, set `mcpName` (already in `packages/mcp/package.json`) to `io.github.Ondelan-consulting/ondelan-scan`. Authenticate the `io.github.Ondelan-consulting` namespace (GitHub). Publish with the MCP publisher CLI per https://github.com/modelcontextprotocol/registry (current schema `2025-12-11`). | npm package exists; namespace auth; no secrets in server.json |
| Smithery | [`smithery.yaml`](smithery.yaml) | Copy `smithery.yaml` to the **repository root** (Smithery reads the root). Connect GitHub at https://smithery.ai and deploy. Do not copy until you intend to deploy. | Root file placement; no auto-deploy from this PR |
| Cursor Directory (community) | [`cursor-directory.md`](cursor-directory.md), [`cursor/.mcp.json`](cursor/.mcp.json) | Sign in at https://cursor.directory/plugins/new, paste `https://github.com/Ondelan-consulting/ondelan-scan`. Optional: copy `cursor/.mcp.json` to repo-root `.mcp.json` so auto-detect works. Official Cursor Marketplace is separate (Cursor account). | Listing text; whether to add root `.mcp.json` |
| Docker MCP Catalog | [`docker/Dockerfile`](docker/Dockerfile), [`docker/server.yaml`](docker/server.yaml) | Fork https://github.com/docker/mcp-registry, add a Dockerfile-backed local server (`task wizard` or `task create`). Point `source.project` at this GitHub repo. Open a PR **only as Jean**. Docs: https://github.com/docker/mcp-registry/blob/main/CONTRIBUTING.md and https://docs.docker.com/ai/mcp-catalog-and-toolkit/catalog/ | Image name `mcp/ondelan-scan`; Dockerfile path; no network in the image by default |
| awesome-mcp-servers | [`awesome-mcp-servers.md`](awesome-mcp-servers.md) | One-line PR to https://github.com/punkpeye/awesome-mcp-servers (Security / code-analysis section if present). Jean opens that PR, not an agent. | Line text; section placement |
| Claude Code plugin marketplace | [`claude-code/`](claude-code/) | Copy `claude-code/.claude-plugin/marketplace.json` to **repo-root** `.claude-plugin/marketplace.json` if you want `claude plugin marketplace add Ondelan-consulting/ondelan-scan`. Plugin skills under `claude-code/plugin/skills/` are generated from canonical `skills/<slug>/SKILL.md`. Docs: https://code.claude.com/docs/en/plugins/marketplace-reference. Do not submit to anthropics/claude-plugins-official from this agent. | Root marketplace file; plugin source path |

## npm (related, still Jean)

Trusted publishing and `npm publish --provenance` for `ondelan-scan` and `ondelan-scan-mcp` are in [docs/LAUNCH.md](../docs/LAUNCH.md). Do not run them from this change.

## What this folder is not

Not a second product. Not a hosted MCP. Not a GPT Action. See [docs/design/hosted-tier.md](../docs/design/hosted-tier.md).
