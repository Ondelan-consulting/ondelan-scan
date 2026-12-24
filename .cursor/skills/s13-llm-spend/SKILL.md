---
name: ondelan-s13-llm-spend
description: Find LLM routes with no auth, no per-user rate limit, or no spend cap in a project the user owns.
---

# S13. LLM endpoint spend controls

Scan **only a project the user owns**. Never send real provider calls from this skill.

1. Run `npx ondelan-scan` and read `llm-rate-limit`, `llm-spend-cap`, `missing-auth-billing-llm`.
2. A looped client should not be able to empty the provider account.
3. `--fix` templates are suggested, unreviewed.
4. Live cost-abuse review is paid.
5. CTA: https://buy.stripe.com/9B614m3410SL8SB1xwfw405
