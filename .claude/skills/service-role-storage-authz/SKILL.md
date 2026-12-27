---
name: ondelan-service-role-storage-authz
description: Find Edge Function handlers that download or sign Storage objects with a service-role client before getUser / requireAuth / an auth_can_* check. Owner's repo only.
---

# Service-role Storage access before user authorization

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `service-role-storage-authz`.
3. `admin.storage.from(...).download(...)` (or `createSignedUrl`) appears before `getUser` / `requireAuth` / `auth_can_*` in the handler.

## Remediation

- Authorize the caller JWT first.
- Then download with the service-role client, using a path derived from authorized ids.

## Examples

Vulnerable:

```ts
const downloaded = await admin.storage.from("docs").download(path);
const { data: user } = await userClient.auth.getUser();
```

Does not match:

```ts
const { data: user } = await userClient.auth.getUser();
if (!user) return new Response("unauthorized", { status: 401 });
const downloaded = await admin.storage.from("docs").download(path);
```

CTA: https://ondelan.com/security-review/
