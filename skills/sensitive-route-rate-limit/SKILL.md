---
name: ondelan-sensitive-route-rate-limit
description: Find auth/reset/password/otp/billing/checkout/AI POST handlers with no rate-limit helper in the file. Owner's repo only.
---

# Missing rate limit on sensitive routes

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `sensitive-route-rate-limit`.
3. `app/api/auth`, `reset`, `password`, `otp`, `billing`, `checkout`, `ai`, `chat` route handlers that export POST/PUT/PATCH/DELETE without `rateLimit` / Upstash / `slidingWindow` in that file.

## Remediation

- Apply a per-IP (and per-account) rate limit before the handler body.
- Pair with auth on billing/AI routes (`missing-auth-billing-llm`, `llm-rate-limit`).

## Examples

Vulnerable: `app/api/auth/reset/route.ts` exporting `POST` with no rate limiter.

Does not match: the same handler calling `ratelimit.limit(ip)` (Upstash `slidingWindow`) before sending mail.

CTA: https://ondelan.com/security-review/
