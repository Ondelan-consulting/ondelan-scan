---
name: ondelan-edge-client-baseline
description: Find HTTP handlers that use a client-supplied role, plan, price/amount/credits, or owner/tenant/org id in an authorization or billing decision. Owner's repo only.
---

# Client-supplied role, price, or tenant id in a server decision

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `edge-client-baseline`.
3. Request body `role` / `amount` / `ownerId` (and similar) used in `if` / comparisons / writes without loading those fields under the caller session.

## Remediation

- Ignore client-supplied role, price, and owner/tenant id.
- Read those fields with the user-scoped client after auth.

## Examples

Vulnerable:

```ts
const body = await req.json();
if (body.role === "admin") {
  await db.from("orders").insert({ amount: body.amount, owner_id: body.ownerId });
}
```

Does not match:

```ts
const { data: user } = await userClient.auth.getUser();
const member = await userClient.from("org_members").select("role").eq("user_id", user.id).maybeSingle();
if (member.data?.role !== "admin") return new Response("forbidden", { status: 403 });
```

CTA: https://ondelan.com/security-review/
