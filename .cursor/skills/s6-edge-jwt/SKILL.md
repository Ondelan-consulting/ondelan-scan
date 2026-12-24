---
name: ondelan-s6-edge-jwt
description: Find Supabase Edge Functions with verify_jwt false that use the service role key. Owner's repo only.
---

# S6. Open Edge Function + service key

Scan **only a project the user owns**.

1. Read `supabase/config.toml` for `verify_jwt = false`.
2. Run `npx ondelan-scan` and open `edge-verify-jwt` findings.
3. If the function also calls an LLM, mention S13 bill abuse.
4. Suggested fix (unreviewed): `verify_jwt = true` or `auth.getUser()` before any service-role use. Never take `user_id` from the client.
5. Two-account IDOR tests are a paid review, not something to improvise against a live tenant.
6. CTA: https://buy.stripe.com/9B614m3410SL8SB1xwfw405
