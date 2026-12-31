# Hosted tier (design note)

This is a design note. Nothing here is implemented in this repository. The local CLI stays no-network by default. Do not treat this document as a shipped product.

The hosted tier is an upsell next to the free local scanner, and a path into human-signed review work from [Ondelan Conseil](https://ondelan.com) (`hello@ondelan.com`). Findings in the local tool stay unpaywalled.

## What it would be

1. **Remote MCP** over [Streamable HTTP](https://modelcontextprotocol.io/docs/concepts/transports) (not stdio, not legacy SSE unless a client cannot speak Streamable HTTP).
2. **GPT Action** (OpenAPI) that accepts a **public GitHub repository URL** and returns a redacted scan report.

Both surfaces call the same scanner core that `npx ondelan-scan` uses today. They do not replace the local CLI.

## Auth

- User signs in (Ondelan account or GitHub OAuth).
- MCP: OAuth 2.1 as in the MCP authorization spec, with short-lived access tokens. No API keys in chat logs.
- GPT Action: the Action’s auth (OAuth or a user-held token). The OpenAPI schema must not invite pasting GitHub PATs into the chat.
- Every request is tied to an authenticated principal. Anonymous public scan of arbitrary URLs is not offered.

## Ownership and consent

- Default target is a **public** GitHub repo URL the caller claims to own or to have permission to scan.
- Consent text: only scan projects you own. Same banner as the CLI.
- Proof options (hosted, not local):
  - GitHub OAuth with `repo` (private) or public-repo read, plus a check that the token can see the repo as Owner or Admin, or
  - A well-known file at the default branch (same idea as `/.well-known/ondelan-scan.txt` for `--active`).
- Refuse org repos the user cannot administer. Refuse URLs that are not `https://github.com/{owner}/{repo}`.
- Private repos are out of v1 unless ownership is proven via OAuth. The GPT Action v1 is public-repo only so the Action never needs a stored PAT.

## No secret storage

- Do not store GitHub tokens, clone credentials, or scan artifacts that still contain secret material.
- Clone into an ephemeral workspace, scan, redact, delete the tree.
- Persist only: principal id, repo URL, commit SHA scanned, redacted summary, timestamp.
- Reports use the same redaction as the CLI (vendor prefix plus last 4 characters).
- Connection strings and env files in the clone are not written to object storage.

## Sandboxing

- Each scan runs in a throwaway container or VM: no network except `git clone` of the proven GitHub URL (HTTPS), plus optional `--online` registry GETs if the user opted in.
- No `--db`, no `--active`. Hosted must not accept a postgres URL or a live origin. That stays on the owner’s machine.
- Resource caps: CPU, memory, wall clock, clone size, file count (same class of limits as the local walker).
- The scanner process cannot reach customer databases, Stripe, or other tenants.
- `--fix` / `--fix-commit` are not exposed on the hosted API. Patches stay suggested, unreviewed, and only on the local CLI when the user passes those flags.

## Abuse and rate limits

- Per-principal rate limit (for example N public scans per hour) and a concurrent-scan cap of 1.
- Per-repo cooldown so a single URL cannot be used as a clone hammer.
- Payload size and timeout on the MCP and OpenAPI endpoints.
- WAF / bot checks on the HTTP front door.
- Block known malware-hosting or explicitly disallowed hosts even if they look like GitHub.
- Audit log: principal, repo, SHA, outcome, bytes cloned. No file contents.
- Abuse reports: `security@ondelan.com`.

## OpenAPI (GPT Action) sketch

`POST /v1/scan` with `{ "repoUrl": "https://github.com/owner/repo" }` after OAuth.

Response: redacted JSON report (same schema as `--format json`) plus `disclaimer` and a CTA to https://ondelan.com/security-review/.

The Action instructions must say: only submit repos you own; the result is not a security guarantee; do not auto-apply fixes.

## Upsell

The hosted report ends with the same Ondelan Conseil CTA as the CLI (https://ondelan.com · hello@ondelan.com). Hosted continuous scans and a signed PDF stay paid human work, outside this repo.

## Local CLI

Unchanged: no network except explicit `--db` / `--db-env`, proven-owned `--active`, optional `--online` registry GETs, and opt-in public JWKS GETs (`--jwks` / `--supabase-url`). No telemetry. MCP stdio in `packages/mcp` talks only to local files unless the caller passes `jwks` / `supabaseUrl`.
