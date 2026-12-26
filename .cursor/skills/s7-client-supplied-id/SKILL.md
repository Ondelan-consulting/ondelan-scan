---
name: ondelan-s7-client-supplied-id
description: Find server routes that trust a client-supplied user id together with the Supabase service role key. Owner's repo only.
---

# S7. Client-supplied id + service role

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `s7-client-supplied-id`.
3. Look for `SERVICE_ROLE` plus `req.body` / `userId` in the same handler.

## Remediation

- Ignore client user ids. Use `auth.getUser()` and query as that user.
- Cross-user tests are a paid review, not an exploit kit.

## Examples

Vulnerable:

```ts
const { user_id } = await req.json();
return fetch(url, { headers: { Authorization: "Bearer " + SERVICE_ROLE } });
```

Does not match: load the row with `auth.getUser()` and never send `user_id` from the client.

CTA: https://ondelan.com/security-review/
