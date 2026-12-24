# Ondelan Scan

Free, public, local security scanner for vibe-coded apps (Lovable, Bolt, Cursor, Replit) built on **Supabase + Stripe + an LLM API**.

By [Ondelan Conseil](https://ondelan.com) (Quebec). Apache-2.0. **No license key. No paid tier inside the tool.** Findings are never paywalled.

**Only scan projects you own.**

```bash
npx ondelan-scan
```

Node 20+. Nothing is uploaded. There is no telemetry.

A quiet report means: **no issues found by these checks**. It does not mean the app is secure.

## 30-second demo

```text
$ npx ondelan-scan --path ./packages/cli/tests/fixtures/supabase-policy-too-broad/vulnerable
Ondelan Scan v0.1.0  ·  ondelan.com
ONLY SCAN PROJECTS YOU OWN.

CRITICAL
  [supabase-policy-too-broad] Policy open_read on public.profiles is always true
    evidence: supabase/migrations/001.sql:3
    Policy "open_read" on public.profiles (roles: anon) uses USING (true).
    RLS is enabled but too broad: the anon key can still read every row.
  [supabase-policy-too-broad] Policy open_write on public.profiles is always true
    evidence: supabase/migrations/001.sql:6
    Policy "open_write" on public.profiles (roles: public) uses WITH CHECK (true).
    RLS is enabled but too broad: the anon key can still read or write every row.

Not checked / available in the paid review:
  - Two-account cross-user / IDOR verification
  - AI-written fixes reviewed by Jean
  ...

Get a human-signed AI Security Review in 48h, with fixes, $149 USD
https://buy.stripe.com/9B614m3410SL8SB1xwfw405
```

Full transcript: [docs/demo-transcript.txt](docs/demo-transcript.txt).

## What it catches (free)

| Area | Examples |
| --- | --- |
| Exposed keys | Stripe `sk_`, Supabase `service_role`, OpenAI/Anthropic keys in client code, `dist/` / `.next/static`, **git history**, `.env` / `.claude/` / `.cursor/` |
| RLS leaks | Tables without RLS, `USING (true)`, authenticated policies with no `auth.uid()`, [CVE-2025-48757](https://nvd.nist.gov/vuln/detail/CVE-2025-48757) |
| Stripe | Webhook skips `constructEvent` on the raw body, or has no `event.id` dedupe |
| LLM spend | Provider calls with no auth, rate limit, or daily token cap |
| Agents | Prompt injection concat/sinks, MCP shell/filesystem, SKILL.md that pipes a download to a shell |
| Config | `verify_jwt = false` + service key, roles from `user_metadata`, open Firebase rules, typosquat packages |
| Live DB | `--db` read-only: RLS off, too-broad policies, SECURITY DEFINER, public/listable storage |

List every check:

```bash
npx ondelan-scan --list-checks
```

Declarative YAML lives in [`skills/`](skills/). Agent Skills (Cursor/Claude) live next to those files and in `.cursor/skills` / `.claude/skills`. Catalog: [docs/intrusion-skills.md](docs/intrusion-skills.md).

## Install

```bash
npx ondelan-scan
npx ondelan-scan --path ./my-app
npx ondelan-scan --db "$DATABASE_URL"          # read-only transaction
npx ondelan-scan --json --out ./reports
npx ondelan-scan --fix                         # print suggested patches (git unchanged)
npx ondelan-scan --fix-commit                  # NEW local git branch; suggested, unreviewed
npx ondelan-scan --online                      # npm registry 404s (optional)
```

`--active` sends GET/HEAD only to an origin you prove you own (`--db` match or `/.well-known/ondelan-scan.txt`) plus `--i-own-this`. No writes. No brute force.

## Reports

Writes `ondelan-scan-report.md` and `.html` (add `--json` for JSON). Every finding has severity, evidence (`file:line` or table/policy), and a fix. Secrets are redacted to the **first 6 characters**. The report lists what was **not** checked, including paid human work that is not in this repo.

## What it does not check (and will not pretend to)

- Two-account IDOR on a live tenant
- AI-written fixes reviewed by a person
- Stripe *logic* (plan upgrades without payment)
- Live LLM cost-abuse or prompt-injection test cases
- Hosted continuous scans or an updated attack-pattern feed
- Auth design, XSS, infra, a pentest

Those belong in a human review, not a CLI flag.

## Human review (paid, outside this repo)

- **Get a human-signed AI Security Review in 48h, with fixes, $149 USD**: https://buy.stripe.com/9B614m3410SL8SB1xwfw405
- $29 Supabase/Stripe/LLM Security Kit: https://buy.stripe.com/fZu00ifQN6d5c4Ngsqfw403
- $499 48-hour audit: https://buy.stripe.com/7sY28q8olcBtgl3gsqfw401

## Repo map

See [AGENTS.md](AGENTS.md). CLI: `packages/cli`. Landing page: `apps/web`. Launch steps only Jean can do: [docs/LAUNCH.md](docs/LAUNCH.md).

## Contribute

[CONTRIBUTING.md](CONTRIBUTING.md). New checks: YAML under `skills/` when a regex is enough, otherwise `packages/cli/src/checks/<id>/`. Fixtures use `sk_test_FAKE...`. Vulnerabilities in the scanner: **security@ondelan.com**, not public issues ([SECURITY.md](SECURITY.md)).

## License

[Apache License 2.0](LICENSE) (patent grant). [NOTICE](NOTICE).
