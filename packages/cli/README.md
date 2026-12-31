# ondelan-scan

Free local security scanner for vibe-coded apps (Lovable, Bolt, Cursor, Replit) built on **Supabase + Stripe + an LLM API**.

Published by [Ondelan Conseil](https://ondelan.com) (Quebec). Apache-2.0 (patent grant). No license key. No paid tier inside the tool. Findings are never paywalled. No telemetry.

**Only scan projects you own.**

```bash
npx ondelan-scan
```

Requires Node 20+.

## What it catches

| Check | Why it exists |
| --- | --- |
| Secret keys in client code, bundles, or git history | `sk_` / `service_role` / OpenAI / Anthropic |
| Secrets in `.env`, `.claude/`, `.cursor/` | committed agent config (S4) |
| Stripe webhook signature | `constructEvent` on the **raw** body |
| Stripe webhook idempotency | `event.id` dedupe |
| LLM rate limit and spend cap | unbounded consumption |
| Supabase migrations without RLS, or `USING (true)` | [CVE-2025-48757](https://nvd.nist.gov/vuln/detail/CVE-2025-48757) class |
| `pg_catalog` SQL keywords, nullable role deny lists, nullable boolean auth gates, unbounded definer payloads | latest migration body / GRANT state |
| `verify_jwt = false` + service key; roles from `user_metadata` | S6, S8 |
| Service-role Storage before authz; swallowed secret RPCs | JWT / cron / webhook vs empty secret fallback |
| Deprecated / quantum-vulnerable cryptography (NIST 30 Dec 2026) | DSA, weak DH, pairing ECC, RSA under 2048; P-256/Ed25519 for new signatures/keys; RSA 2048-3071. Optional `--jwks` / `--supabase-url` |
| Prompt injection gadgets, MCP tool abuse, malicious SKILL.md, native binaries and covert skill scripts | OWASP LLM01/02, TrojanPony, Snyk skill ecosystem research |
| Typosquat packages (offline edit distance; `--online` registry 404s) | S18 |
| `--db` live RLS / storage audit (read-only) | policies that are enabled but too broad |
| `--active` anon reads | opt-in, ownership required |

List every check:

```bash
npx ondelan-scan --list-checks
```

A quiet report means: **no issues found by these checks**. It does not mean the app is secure.

YAML rules and Agent Skills live in the repo `skills/` folder. `skills/<slug>/SKILL.md` is canonical; `init --agent cursor|claude` writes the same files to `.cursor/skills` and `.claude/skills`.

## Install

```bash
npx ondelan-scan --path .
npx ondelan-scan --db "$DATABASE_URL"     # optional, SET default_transaction_read_only = on
npx ondelan-scan --json --out ./reports
npx ondelan-scan --fix                    # print suggested, unreviewed patches (git unchanged)
npx ondelan-scan --fix-commit             # NEW local git branch after a printed notice
npx ondelan-scan --online                 # optional npm registry lookups
npx ondelan-scan --jwks https://idp.example/.well-known/jwks.json
npx ondelan-scan --supabase-url https://YOUR_PROJECT.supabase.co
```

`--fix` **prints** deterministic templates labelled **suggested, unreviewed**. It does not change git. `--fix-commit` writes them on a new local branch. Neither flag pushes or applies SQL.

Optional active probes (GET/HEAD only, your origin only):

```bash
npx ondelan-scan --prove-ownership --url https://YOUR_PROJECT.supabase.co
# publish the token at /.well-known/ondelan-scan.txt, then:
npx ondelan-scan --active --url https://YOUR_PROJECT.supabase.co --i-own-this --anon-key "$SUPABASE_ANON_KEY"
# or pass --db for the same Supabase project instead of the well-known file
```

## Reports

Default writes `ondelan-scan-report.md` and `.html` into `<project>/.ondelan/` (and `.json` with `--json`). `--html` / `--md` override those paths. Piped `--format json|sarif` skips files unless you pass `--out`, `--html`, or `--md`. `--no-write` / `--no-report` skip files. The CLI prints `Report saved: <path>` for the HTML file. HTML reports are self-contained (no CDN). Secrets and connection strings are redacted to a vendor prefix plus the last 4 characters. Every report lists what was **not** checked, including paid human work that is not in this package.

## Built by Ondelan Conseil

Ondelan Conseil builds production web and AI apps, runs security and architecture audits, and provides technical consulting. [ondelan.com](https://ondelan.com) · [hello@ondelan.com](mailto:hello@ondelan.com)

## Contribute a check

See [CONTRIBUTING.md](../../CONTRIBUTING.md) in the repo. Prefer YAML under `skills/` when a regex is enough; otherwise `src/checks/<id>/`. Fixtures use `sk_test_FAKE...` keys only.
