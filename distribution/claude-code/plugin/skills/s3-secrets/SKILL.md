---
name: ondelan-s3-secrets
description: Find Stripe, Supabase service_role, and LLM keys in client code, bundles, and git history of a repo the user owns.
---

# S3. Secrets in bundles or git history

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `secrets-client-exposure` and `secrets-git-history`.
3. Never print more than a vendor prefix plus the last 4 characters of a secret.

## Remediation

- **Rotate first**, then remove the key from git.
- Server-only files are not browser leaks. Do not "fix" those by moving them into `NEXT_PUBLIC_`.

## Examples

Vulnerable:

```ts
"use client";
export const stripe = "sk_test_FAKE000000000000";
```

Does not match (server route reading env):

```ts
export async function POST() {
  const stripe = process.env.STRIPE_SECRET_KEY;
  return Response.json({ ok: Boolean(stripe) });
}
```

CTA: https://ondelan.com/security-review/
