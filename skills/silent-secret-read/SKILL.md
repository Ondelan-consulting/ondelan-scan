---
name: ondelan-silent-secret-read
description: Find Edge/server code that calls a *secret* or vault RPC, ignores error, and continues with data ?? ''. Owner's repo only.
---

# Silently swallowed secret-read errors

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `silent-secret-read`.
3. `rpc('...secret...')` or `rpc('...vault...')` with `data ?? ''` / `|| ''` and no check of `error` (including an aliased binding).

## Remediation

- Destructure `error` (or an alias) from the secret RPC.
- On failure return 5xx or throw. Never proceed with a blank secret.

## Examples

Vulnerable:

```ts
const { data } = await admin.rpc("app_vault_secret");
const secret = data ?? "";
```

Does not match:

```ts
const { data, error: err } = await admin.rpc("app_vault_secret");
if (err) return new Response("unavailable", { status: 503 });
```

CTA: https://ondelan.com/security-review/
