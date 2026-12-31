# Intrusion skills catalog (free vs paid)

Source: internal catalog dated 23 December 2026. Public skill files describe the condition, the detection query, and the fix. Reproductions that would work against someone else's app are not published.

Scan only what you own. Evidence, not verdicts. Secrets redacted to a vendor prefix plus the last 4 characters.

## Implemented as free checks in this repo

| ID | Skill | Mode in CLI |
| --- | --- | --- |
| S1 | RLS off or USING (true) | static migrations + live-db + optional --active |
| S2 | RLS on but too broad / no auth.uid() | static (cross-user probe is paid) |
| S3 | Secrets in client bundles or git history | static |
| S4 | Secrets in .claude / .cursor / committed .env | static |
| S5 | Rotation checklist when keys are in-repo | note on exposed-keys findings (cannot read builder chats) |
| S6 | Edge Function verify_jwt=false + service key | static (config.toml) |
| S7 | Client-supplied id + service role | static YAML (two-account test is paid) |
| S8 | Roles from user_metadata | static YAML + live-db |
| S9 | SECURITY DEFINER views/functions to anon | static SQL + live-db |
| S10 | Public / listable storage buckets | static YAML (`s10-storage-public`) + live-db |
| S11 | Firebase rules open / test mode / any-signed-in writes | static YAML + SKILL.md |
| S12 | Stripe webhook signature + idempotency | static (logic review is paid) |
| S13 | LLM endpoint no auth / spend cap | static (cost-abuse review is paid) |
| S14 | Prompt injection concat / sinks (`dangerouslySetInnerHTML`, `eval`, `exec`) | static (test harness is paid) |
| S15 | MCP servers with too much access | static |
| S16 | Agent auto-run / auto-approve | static YAML |
| S17 | Malicious skill text (pipe-to-shell, exfil URL, hidden instructions), native skill binaries by header, covert skill scripts | static YAML + skill-binaries + skill-untrusted-code (updated name feed is paid). Not in scope: third-party content exposure, generic system modification, financial capability, or judging fake "official" claims. |
| S18 | Typosquat / hallucinated packages | static edit-distance; registry 404 only with --online |
| S19 | Platform advisory checklist | static informational |
| S20 | Destructive migrations / terraform destroy | static checklist |
| S21 | Scanner supply chain | GitHub Actions: pin SHAs, npm provenance (internal) |
| nextjs-server-action-auth | Next.js `"use server"` / mutating App Router routes without auth | static |
| ssrf-user-fetch | Server `fetch()` of a user-controlled URL (SSRF) | static |
| jwt-unverified | `jwt.decode()` without verify, or `algorithms: ['none']` | static |
| sensitive-route-rate-limit | Auth/reset/AI/billing POST without a rate limit | static |
| pg-catalog-sql-keywords | `pg_catalog.COALESCE/NULLIF/GREATEST/LEAST` (spaced/quoted too) in the latest function body | static |
| nullable-role-deny-list | Nullable role helper `NOT IN` / `NOT (IN ...)` used as a deny gate, including via a local variable | static |
| nullable-bool-auth-gate | `IF NOT` a boolean helper that can return NULL (3VL fail-open) | static |
| unbounded-definer-payload | JWT-callable SECURITY DEFINER write with unbounded jsonb/text[] payload | static |
| service-role-storage-authz | Service-role Storage download/sign before caller authz | static |
| silent-secret-read | Vault/`*secret*` RPC error ignored; continue with `data ?? ''` | static |
| quantum-vulnerable-crypto | DSA, weak DH, pairing ECC, RSA under 2048, P-256/Ed25519/X25519 (NIST 30 Dec 2026 PQC transition); optional live JWKS via `--jwks` / `--supabase-url` | static + opt-in JWKS GET |

## Paid, not in this repo

Two-account IDOR, human-reviewed AI-written fixes, Stripe logic / LLM cost-abuse / prompt-injection test review, hosted continuous scans + attack-pattern feed, signed reports. See report section "Outside static scanner scope". For consulting, [Ondelan Conseil](https://ondelan.com) (`hello@ondelan.com`).
