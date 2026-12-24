# Cursor Directory listing (not submitted)

Community directory: https://cursor.directory/plugins/new

Cursor docs also point at the community directory from https://cursor.com/docs/context/mcp.

## Submit (Jean only)

1. Sign in with GitHub at https://cursor.directory/plugins/new
2. Paste `https://github.com/Ondelan-consulting/ondelan-scan`
3. If auto-detect needs a root `.mcp.json`, copy [`cursor/.mcp.json`](cursor/.mcp.json) to the repo root. Do not do that from this PR unless you want every clone to ship that file.
4. Suggested listing copy:

**Name:** Ondelan Scan

**Description:** Local, read-only MCP server that scans a project you own for common vibe-coded-app failures (Supabase RLS, Stripe webhooks, LLM spend, secrets in the client). No telemetry. Findings are never paywalled. A quiet report is not a security guarantee.

**Homepage:** https://ondelan.com/scan/

**Review CTA:** https://ondelan.com/security-review/

Official Cursor Marketplace (in-app) is a separate submit in the Cursor account. Do not submit from an agent.
