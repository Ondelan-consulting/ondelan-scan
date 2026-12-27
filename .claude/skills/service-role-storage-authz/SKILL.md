---
name: ondelan-service-role-storage-authz
description: Find HTTP handlers that download or sign Storage objects with a client built from the service-role key before authenticating the caller. Owner's repo only.
---

# Service-role Storage access before caller authorization

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `service-role-storage-authz`.
3. A client constructed with the service-role key calls `storage.from(...).download` / `createSignedUrl` in the handler (or via a helper invoked there) before `getUser`, a cron secret, or a webhook signature check.

## Remediation

- Authenticate the caller first (JWT, cron secret, or webhook signature).
- Then download with the service-role client, using a path derived from authorized ids.

## Examples

Vulnerable:

```ts
const privileged = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
const downloaded = await privileged.storage.from("docs").download(path);
const { data: user } = await userClient.auth.getUser();
```

Does not match:

```ts
const { data: user } = await userClient.auth.getUser();
if (!user) return new Response("unauthorized", { status: 401 });
const downloaded = await fetchObject(path);
```

CTA: https://ondelan.com/security-review/
