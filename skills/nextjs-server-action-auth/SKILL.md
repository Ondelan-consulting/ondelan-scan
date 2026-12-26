---
name: ondelan-nextjs-server-action-auth
description: Find Next.js "use server" actions and mutating App Router POST/PUT/DELETE handlers that write to the DB or Stripe without checking the session. Owner's repo only.
---

# Next.js Server Actions / mutating routes without auth

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `nextjs-server-action-auth`.
3. `"use server"` modules or App Router `POST`/`PUT`/`PATCH`/`DELETE` handlers that `.insert`/`.update`/`.delete` or create Stripe objects without `getUser` / `getServerSession`.

## Remediation

- Call `auth.getUser()` or `getServerSession()` (or `auth()`) and return 401 before the mutation.
- Do not treat `getSession()` as authorization.

## Examples

Vulnerable:

```ts
"use server";
export async function placeOrder(item: string) {
  await supabase.from("orders").insert({ item });
}
```

Does not match: the same action after `const { data } = await supabase.auth.getUser(); if (!data.user) throw ...`.

CTA: https://ondelan.com/security-review/
