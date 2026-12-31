# Contributing to Ondelan Scan

Scan only projects you own. Do not send us third-party source, production dumps, or real secrets.

Please read [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md). Vulnerability reports go to security@ondelan.com ([SECURITY.md](./SECURITY.md)), not public issues.

## Setup

```bash
git clone https://github.com/Ondelan-consulting/ondelan-scan.git
cd ondelan-scan
npm install
npm test
npm run build
```

Node 20 or newer.

## How to add a check from a public breach report

Checks are plugins. Prefer a **YAML rule** in `skills/<id>.yaml` when a glob + regex is enough. Use `packages/cli/src/checks/<id>/` for git history, TOML, npm, or SQL.

1. Pick a **public** source: CVE, GHSA, vendor advisory, or incident write-up. Example: [CVE-2025-48757](https://nvd.nist.gov/vuln/detail/CVE-2025-48757) (Lovable-generated apps with missing or weak Supabase RLS). Map it to an S-number in [docs/intrusion-skills.md](docs/intrusion-skills.md) when it fits.
2. YAML: add `skills/<id>.yaml` or co-located `skills/<id>/check.yaml` (see existing files). Code: create `packages/cli/src/checks/<id>/index.ts`. Add `skills/<id>/SKILL.md` (YAML frontmatter `name` + `description`, detect, remediation, examples). That file is the **only** skill body: `init --agent cursor|claude` copies it to `.cursor/skills` and `.claude/skills`. Do not edit the generated copies.
3. Fill in metadata:
   - `id`, `title`, `severity`, `category`
   - `modes`: `static` (repo files), `live-db` (read-only `--db`), or `active` (opt-in live HTTP, ownership required)
   - `references`: the advisory URL plus any vendor docs
4. Implement `detect(ctx)` so it returns findings with **evidence** (`file:line` or `schema.table / policy`) and a **fix** string. Never put secrets or connection strings in findings; use `redactSecret()`.
5. Add `suggestFix()` when a deterministic patch exists: SQL plus matching rollback SQL, and/or a TypeScript snippet. `--fix` **prints** suggested, unreviewed patches and does not change git. `--fix-commit` writes them onto a **new local git branch** after a printed notice. Neither flag pushes or applies SQL. Do not add AI-written or Jean-reviewed patches here (paid).
6. Add fixtures:
   - `packages/cli/tests/fixtures/<id>/vulnerable/` must produce at least one finding for this check
   - `packages/cli/tests/fixtures/<id>/safe/` must produce **zero** findings for this check (false-positive guard)
7. Keys in fixtures must be obviously fake: `sk_test_FAKE...`, `sk-proj-FAKE...`, JWT signatures `FAKESIGNATURE`.
8. Open a PR. CI runs lint, typecheck, tests, build, Gitleaks, and packed-tarball smokes (CLI + MCP).

The vendor-neutral MCP server is `packages/mcp` (`npx ondelan-scan-mcp`). Do not add editor-specific (Cursor-only, Claude-only) strings to MCP tool output. `--fix` remains an explicit CLI flag; MCP tools are read-only aside from optional public JWKS GET (`jwks` / `supabaseUrl`).

### Check skeleton

```ts
import type { Check } from "../types.js";

const check: Check = {
  meta: {
    id: "example-from-advisory",
    title: "Short title",
    severity: "high",
    category: "rls-leaks",
    description: "What this catches, in one or two sentences.",
    modes: ["static"],
    references: [
      { title: "CVE-2025-48757", url: "https://nvd.nist.gov/vuln/detail/CVE-2025-48757" },
    ],
  },
  async detect(ctx) {
    return [];
  },
  suggestFix() {
    return [];
  },
};

export default check;
```

List every check with `npx ondelan-scan --list-checks`.

## Categories

| Category | Typical mode |
| --- | --- |
| `exposed-keys` | static |
| `rls-leaks` | static, live-db, active |
| `stripe` | static |
| `llm-spend` | static |
| `prompt-injection` | static |
| `mcp-agent` | static |
| `unauthenticated-routes` | static |
| `cors` | static |
| `live-db` | live-db |
| `active` | active |
| `crypto` | static |

Active checks must refuse unless the user passed `--i-own-this` **and** ownership proof (`--db` for the same Supabase project, or a token at `/.well-known/ondelan-scan.txt`). Probes are GET/HEAD only, rate-limited, and never write or brute-force.

## Tests

- Vitest, under `packages/cli/tests/`
- Every check: vulnerable fixture flags, safe fixture stays quiet
- Redaction: reports do not contain raw secrets or connection strings
- `--fix` prints patches and does not change the git branch or working tree
- `--fix-commit` creates a local branch after a notice and does not push
- `--active` without proof exits non-zero
- `--format json` stdout is parseable JSON (banner on stderr)
- `--fail-on none` exits 0 even when findings exist

## Repo map

See [AGENTS.md](./AGENTS.md). The landing page is `apps/web`. Do not add telemetry, license keys, or paid-tier gates to the CLI.
