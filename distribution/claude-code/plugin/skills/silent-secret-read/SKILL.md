---
name: ondelan-silent-secret-read
description: Find Edge/server code that calls a *secret* or vault RPC, ignores error, and continues with data ?? ''. Owner's repo only.
---

# Silently swallowed secret-read errors

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `silent-secret-read`.
3. `rpc('...secret...')` with `{ data }` (no error check) and `data ?? ''`, then continue.

## Remediation

- Check `error` from the secret RPC.
- On failure return 503 (or throw) and emit a status-only log/metric. Never proceed with a blank secret.

## Examples

Vulnerable:

```ts
const { data } = await admin.rpc("app_cron_expected_secret");
const secret = data ?? "";
```

Does not match:

```ts
const { data, error } = await admin.rpc("app_cron_expected_secret");
if (error) return new Response(JSON.stringify({ error: "request_failed" }), { status: 503 });
```

CTA: https://ondelan.com/security-review/
