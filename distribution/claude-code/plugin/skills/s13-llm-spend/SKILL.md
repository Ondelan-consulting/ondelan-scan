---
name: ondelan-s13-llm-spend
description: Find LLM routes with no auth, no per-user rate limit, or no spend cap in a project the user owns.
---

# S13. LLM endpoint spend controls

Scan **only a project the user owns**. Never send real provider calls from this skill.

## Detect

1. Run `npx ondelan-scan` and read `llm-rate-limit`, `llm-spend-cap`, `missing-auth-billing-llm`.
2. A looped client should not be able to empty the provider account.

## Remediation

- Require `getUser` / `getServerSession`, a per-user rate limit, and a daily token cap.
- `--fix` templates are suggested, unreviewed.
- Live cost-abuse review is paid.

## Examples

Vulnerable: `openai.chat.completions.create(...)` in a POST handler with no auth and no `rateLimit`.

Does not match: `getUser()` then `rateLimit(user.id)` then the provider call, with `enforceLlmBudget`.

CTA: https://ondelan.com/security-review/
