# Ondelan Scan (repo map)

Free local scanner for vibe-coded apps built on Supabase, Stripe, and an LLM API. Lead magnet for Ondelan Conseil (https://ondelan.com). Apache-2.0. No license key. No paid tier in the tool. Findings are never paywalled.

| Path | What it is |
| --- | --- |
| `packages/cli` | npm package `ondelan-scan` (`npx ondelan-scan`) |
| `packages/mcp` | npm package `ondelan-scan-mcp` (vendor-neutral stdio MCP) |
| `docs/integrations.md` | Install snippets for Cursor, Claude, VS Code, Copilot, Codex, Gemini, Zed, Cline, Continue, Windsurf |
| `distribution/` | Prepared (not submitted) MCP Registry / Smithery / Cursor Directory / Docker catalog / awesome-mcp / Claude plugin marketplace |
| `packages/cli/src/checks/<id>/` | Code detectors |
| `skills/*.yaml` | Declarative rules (auto-loaded, including `skills/<id>/*.yaml`) |
| `skills/<id>/SKILL.md` | Canonical Agent Skills (Cursor and Claude Code; one source of truth) |
| `.cursor/skills`, `.claude/skills` | Generated copies of every canonical SKILL.md (do not edit) |
| `packages/cli/src/reporters/` | Report plugins. Seam for a future hosted reporter |
| `packages/cli/src/integrations/` | Integration plugins (none shipped). Seam for a future hosted product |
| `packages/cli/tests/fixtures/` | Vulnerable / safe fake apps per check (`FAKE` keys only) |
| `apps/web` | Static landing source (Vite). Still built in CI. Not published: GitHub Pages deploys `.github/pages-stub/` (meta-refresh to https://ondelan.com/scan/). Do not attach a CNAME. `firebase.json` kept for later Functions |
| `docs/LAUNCH.md` | Steps only Jean can do (npm trusted publishing, DNS, deploy) |
| `docs/intrusion-skills.md` | S1–S21 free vs paid catalog |
| `.github/workflows/ci.yml` | Lint, typecheck, test, build, Gitleaks, packed CLI smoke |
| `.github/workflows/release.yml` | Tag `vX.Y.Z` (not floating `v0`) → `npm publish --provenance` for `ondelan-scan` (OIDC). Do not run until Jean enables trusted publishing |
| `.github/workflows/release-mcp.yml` | Tag `mcp-vX.Y.Z` → `npm publish --workspace=ondelan-scan-mcp --access public --provenance` (OIDC). Do not run until Jean enables trusted publishing for `ondelan-scan-mcp` |
| `.github/workflows/pages.yml` | Push to `main` (`.github/pages-stub/`) → GitHub Pages redirect stub. Does **not** publish `apps/web`. Jean enables Pages in settings. No CNAME |
| `.github/workflows/scorecard.yml` | OpenSSF Scorecard on `main` (publish results; SARIF upload is best-effort) |

## Rules of the road

- Scan only projects you own (CLI banner, README, Terms)
- No network except `--db` (read-only), proven-owned `--active`, optional `--online` registry GETs, and opt-in public JWKS GETs (`--jwks` / `--supabase-url`)
- No telemetry
- Redact secrets and connection strings to a prefix plus the last 4 characters
- Never write "secure" / "safe" as a verdict; say "no issues found by these checks"
- `--fix` prints **suggested, unreviewed** patches (git unchanged). `--fix-commit` writes them on a new local git branch after a printed NOTICE; never push; never apply SQL
- MCP (`packages/mcp`) is read-only local scan; no `--db` / `--active` / `--online` / auto-fix. Optional `jwks` / `supabaseUrl` on `scan_project` is the same public JWKS GET as the CLI (off by default)
- `ondelan-scan init --agent` writes missing agent/MCP files only (never overwrites)
- `--format prompt` is a paste-ready, vendor-neutral fix prompt (redacted)
- Paid work (cross-user IDOR, Jean-reviewed fixes, hosted feed, signed reports) stays out of this repo. CTA links only.
- Fixture keys contain `FAKE`. Real secrets must never enter git
- Nothing health-related in examples
- Marketing copy: no em dashes

## Commands

```bash
npm test
npm run build
npx ondelan-scan --list-checks
npx ondelan-scan --path packages/cli/tests/fixtures/supabase-policy-too-broad/vulnerable
npx ondelan-scan --format prompt --no-write
npx ondelan-scan init --agent all --dry-run
npx ondelan-scan-mcp
```
