---
name: ondelan-s10-storage-public
description: Find Supabase Storage buckets marked public or storage.objects policies that let anon upload. Owner's repo only.
---

# S10. Public / writable storage buckets

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .` and optionally `--db "$DATABASE_URL"` (read-only).
2. Read findings from `s10-storage-public` (static) and `live-db-rls` (`public-bucket`).
3. `public: true` plus anon INSERT on `storage.objects` is upload abuse.

## Remediation

- Set the bucket private.
- Scope INSERT/UPDATE/DELETE to `authenticated` and `(storage.foldername(name))[1] = auth.uid()::text`.
- Do not apply SQL to production from this skill.

## Examples

Vulnerable:

```ts
await storage.createBucket("uploads", { public: true });
```

```sql
CREATE POLICY "anon upload" ON storage.objects FOR INSERT TO anon WITH CHECK (true);
```

Does not match: private bucket plus folder-scoped authenticated INSERT.

CTA: https://ondelan.com/security-review/
