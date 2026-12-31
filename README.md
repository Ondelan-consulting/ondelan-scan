# Ondelan Scan

[![CI](https://github.com/Ondelan-consulting/ondelan-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/Ondelan-consulting/ondelan-scan/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Ondelan-consulting/ondelan-scan/badge)](https://scorecard.dev/viewer/?uri=github.com/Ondelan-consulting/ondelan-scan)

Free, public, local security scanner for vibe-coded apps (Lovable, Bolt, Cursor, Replit) built on **Supabase + Stripe + an LLM API**.

By [Ondelan Conseil](https://ondelan.com) (Quebec). Apache-2.0. **No license key. No paid tier inside the tool.** Findings are never paywalled. Brochure: [https://ondelan.com/scan/](https://ondelan.com/scan/).

**Only scan projects you own.**

A quiet report means: **no issues found by these checks**. It does not mean the app is secure.

## 60-second quickstart

Node 20+. Nothing is uploaded. There is no telemetry.

```bash
npx ondelan-scan --path ./your-app --no-write
```

That prints a terminal report and exits `1` if any **critical** or **high** finding exists (`--fail-on high` is the default). `--no-write` keeps the working tree clean.

`npx ondelan-scan` is the published CLI. To build from source instead:

## From source

```bash
git clone https://github.com/Ondelan-consulting/ondelan-scan
cd ondelan-scan
npm ci
npm run build
node packages/cli/dist/cli.js --path ./your-app --no-write
```

```bash
npx ondelan-scan --path ./your-app                  # writes reports into ./your-app/.ondelan/
npx ondelan-scan --format json --no-write | jq .summary
npx ondelan-scan --format sarif --no-write > ondelan-scan.sarif
npx ondelan-scan --format prompt --no-write
npx ondelan-scan --list-checks
```

CI:

```yaml
- uses: Ondelan-consulting/ondelan-scan@v0
  with:
    path: .
    fail-on: high
    format: sarif
```

Or: `npx ondelan-scan --path . --format sarif --no-write --fail-on high`.

## Demo

Reproducible recording: [docs/demo.svg](docs/demo.svg). HTML report: [docs/report-sample.svg](docs/report-sample.svg). Full transcript: [docs/demo-transcript.txt](docs/demo-transcript.txt). Regenerate with `scripts/record-demo.sh`.

```text
$ npx ondelan-scan --path ./packages/cli/tests/fixtures/supabase-policy-too-broad/vulnerable --no-write --fail-on none
Ondelan Scan v0.1.0  ·  ondelan.com
ONLY SCAN PROJECTS YOU OWN.

── Ondelan Scan ────────────────────────
  target     ./packages/cli/tests/fixtures/supabase-policy-too-broad/vulnerable
  scanned    1 file · 40ms
  findings   2
    CRITICAL 2   HIGH 0   MEDIUM 0   LOW 0
Findings: 2  (critical 2, high 0, medium 0, low 0)

CRITICAL  [supabase-policy-too-broad] Policy open_read on public.profiles is always true
    supabase/migrations/001.sql:3
    Why it matters: Policy "open_read" on public.profiles (roles: anon) uses USING (true).
      Fix: Replace true with a predicate tied to (SELECT auth.uid()).
CRITICAL  [supabase-policy-too-broad] Policy open_write on public.profiles is always true
    supabase/migrations/001.sql:6
    Why it matters: Policy "open_write" on public.profiles (roles: public) uses WITH CHECK (true).
      Fix: Replace true with a predicate tied to (SELECT auth.uid()).

## Built by Ondelan Conseil

Ondelan Conseil builds production web and AI apps, runs security and architecture audits, and provides technical consulting.

https://ondelan.com · hello@ondelan.com
```

A test runs this fixture and asserts the README listing count matches a real scan.

## What it catches (free)

| Area | Examples |
| --- | --- |
| Exposed keys | Stripe `sk_`, Google `AIza`, `postgres://` URLs with a password, Supabase `service_role` **key material**, OpenAI/Anthropic keys in client code, `dist/` / `.next/static`, **git history**, `.env` |
| RLS leaks | Tables without RLS in PostgREST-exposed schemas (`public` by default), `USING (true)`, authenticated policies with no `auth.uid()`, [CVE-2025-48757](https://nvd.nist.gov/vuln/detail/CVE-2025-48757), nullable role deny lists, unbounded definer payloads |
| Stripe | Webhook skips `constructEvent` on the raw body, or has no `event.id` dedupe |
| LLM spend | Provider calls with no auth, rate limit, or daily token cap |
| Agents | Prompt injection concat/sinks, MCP shell/filesystem, SKILL.md that pipes a download to a shell, native binaries and covert scripts inside skill folders |
| Config | `verify_jwt = false` + service key, roles from `user_metadata`, open Firebase rules, typosquat packages, service-role Storage before authz, swallowed secret-read errors, `pg_catalog` SQL-keyword calls, nullable boolean auth gates |
| Crypto | DSA, weak/finite-field DH, pairing ECC, RSA under 2048 (mitigate now); P-256/Ed25519/X25519 for new signatures or keys (disallowed after 2027-12-31); RSA 2048-3071 and P-384/P-521 for new signing (deprecated after 2028). Optional `--jwks` / `--supabase-url` live public JWKS |
| Live DB | `--db` read-only: RLS off, too-broad policies, SECURITY DEFINER, public/listable storage |

List every check:

```bash
npx ondelan-scan --list-checks
```

Declarative YAML and Agent Skills live in [`skills/`](skills/). `skills/<slug>/SKILL.md` is the single source of truth: `npx ondelan-scan init --agent cursor|claude|all` installs the same files under `.cursor/skills` and `.claude/skills`. Catalog: [docs/intrusion-skills.md](docs/intrusion-skills.md).

## Install

```bash
npx ondelan-scan
npx ondelan-scan --path ./my-app
npx ondelan-scan --db-env DATABASE_URL          # read-only; never implicit
npx ondelan-scan --format json --no-write
npx ondelan-scan --fix                          # print suggested patches (git unchanged)
npx ondelan-scan --fix-commit                   # NEW local git branch after a printed notice
npx ondelan-scan --online                       # npm registry 404s (optional)
npx ondelan-scan --jwks https://idp.example/.well-known/jwks.json
npx ondelan-scan --supabase-url https://YOUR_PROJECT.supabase.co
npx ondelan-scan --fail-on none                 # report only; always exit 0 for findings
```

Optional, from source: `node packages/cli/dist/cli.js` (see [From source](#from-source) above).

`--active` sends GET/HEAD only to an origin you prove you own (`--db` match or `/.well-known/ondelan-scan.txt`) plus `--i-own-this`. No writes. No brute force.

Pre-commit: see [`.pre-commit-hooks.yaml`](.pre-commit-hooks.yaml). MCP (any editor): `npx ondelan-scan-mcp` (from source: `node packages/mcp/dist/index.js`). Install snippets: [docs/integrations.md](docs/integrations.md). `npx ondelan-scan init --agent cursor|claude|copilot|codex|gemini|all` writes missing MCP + instruction files only. `--format prompt` is a paste-ready prompt for any chat AI.

## Security & Network Model

Default `npx ondelan-scan` is **100% offline**. Zero network requests, zero telemetry, zero data leaves your machine.

Network access (`fetch`) runs only when you opt in:

- `--online`: npm/PyPI package existence checks for slopsquatting
- `--active`: read-only ownership proof and anon probe of an origin you own
- `--jwks` / `--supabase-url`: HTTPS GET of a public JWKS you name (no credentials, no telemetry). Off by default. A Supabase URL in the repo prints a hint; it is never auto-fetched.

Live Postgres inspection (`--db` / `--db-env`) is also opt-in. It requires the optional `pg` package (`npm install pg`). Default offline scans never import or load `pg`.

`git` is invoked only with `shell: false`, a stripped environment (no inherited tokens such as `GITHUB_TOKEN` or `STRIPE_SECRET_KEY`), explicit timeouts, and `-c core.fsmonitor=false -c core.hooksPath=/dev/null` so scanning an untrusted repository cannot run fsmonitor or git hooks. That is how the scanner inspects `.git` history and tracked secret files.

## Reports

Default writes `ondelan-scan-report.md` and `.html` into `<scanned project>/.ondelan/` (add `--json` for a JSON file). `--html` / `--md` override those paths. `--format json|sarif|md|html` prints that format on **stdout**; the banner stays on stderr so pipes work. Piped `--format json|sarif` skips files unless you pass `--out`, `--html`, or `--md`. `--no-write` / `--no-report` skip files. After a default scan the CLI prints `Report saved: <path>` for the HTML file. Add `.ondelan/` to `.gitignore`; the scanner never edits `.gitignore`. HTML reports are self-contained (no CDN) so they open offline.

Every finding has severity, evidence (`file:line` or table/policy), why it matters, and a copy-paste fix. Secrets are redacted to a **vendor prefix plus the last 4 characters** (`sk_test_…0000`). The report lists what was **not** checked, including paid human work that is not in this repo.

To record an accepted finding, give a reason (the item still appears under **suppressed**; it is not a pass):

- Path glob: `.ondelan-scanignore` with `# reason: ...` on the previous line, or `glob # reason: ...`. A matching path is omitted from **every** check (the file is not scanned). Use this for generated trees or vendor dirs, not for one finding in a live source file.
- One line: `ondelan-ignore <check-id> -- reason: ...` on that line or the previous line (SQL: `-- ondelan-ignore ...`; JS/TS: `// ondelan-ignore ...`). This is the only per-check suppression, and it has to live in the source. Adding it to an already-applied migration means editing that migration. There is no sidecar or baseline file that suppresses one check on one path while still scanning the file for other checks. `--skip <id>` turns the check off for the whole run. Inline ignore is **not** applied to `skill-binaries`, `s17-malicious-skill-text`, or `skill-untrusted-code` (a skill must not hide those findings). Use `.ondelan-scanignore` at the project root if you own the path.

Do not use either form to hide a live fail-open.

JSON Schema: [`packages/cli/src/schema/ondelan-scan-report.schema.json`](packages/cli/src/schema/ondelan-scan-report.schema.json).

## Limitations

These checks are a static (plus optional read-only DB / owned HTTP) pass over a repo you own. They are **not** a pentest, a guarantee, or a substitute for a person.

**Out of scope (and not hidden behind a flag):**

- Two-account IDOR on a live tenant
- AI-written fixes reviewed by a person
- Stripe *logic* (plan upgrades without payment)
- Live LLM cost-abuse or prompt-injection test cases
- Hosted continuous scans or an updated attack-pattern feed
- Auth design, XSS, CSRF, infra, dependency CVEs beyond typosquat distance, a pentest
- Schemas that PostgREST does not expose (for example `private`) as "missing RLS"
- Identifier names such as `SERVICE_ROLE` without key material
- Tracked `.cursor` / `.claude` files that contain no secret material (info at most)

**Operational limits:**

- Default mode is offline. `--db`, `--db-env`, proven `--active`, `--online`, and opt-in `--jwks` / `--supabase-url` are the only network paths.
- `--online` with no network reports `skipped (network unavailable)`, not a pass.
- `--fix` never changes git. `--fix-commit` is explicit, prints a notice, and still never pushes or applies SQL.
- A missing / unreadable `--path` exits `2`. Unreadable files inside a project are skipped (listed with `--verbose`).
- Symlinked directories are followed only when the real path stays inside the project root; cycles and escapes are skipped.

## Built by Ondelan Conseil

Ondelan Conseil builds production web and AI apps, runs security and architecture audits, and provides technical consulting. [ondelan.com](https://ondelan.com) · [hello@ondelan.com](mailto:hello@ondelan.com)

## Repo map

See [AGENTS.md](AGENTS.md). CLI: `packages/cli`. Landing page: `apps/web`. Launch steps that need npm/GitHub org access: [docs/LAUNCH.md](docs/LAUNCH.md).

## Contribute

[CONTRIBUTING.md](CONTRIBUTING.md). New checks: YAML under `skills/` when a regex is enough, otherwise `packages/cli/src/checks/<id>/`. Fixtures use `sk_test_FAKE...`. Vulnerabilities in the scanner: **security@ondelan.com**, not public issues ([SECURITY.md](SECURITY.md)).

## License

[Apache License 2.0](LICENSE) (patent grant). [NOTICE](NOTICE).
