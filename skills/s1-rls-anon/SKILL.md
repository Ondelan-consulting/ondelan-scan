---
name: ondelan-s1-rls-anon
description: Find Supabase tables with RLS off or USING (true) in a project the user owns. Use when auditing vibe-coded apps or CVE-2025-48757 class leaks.
---

# S1. Tables readable by anon

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .` and optionally `--db "$DATABASE_URL"` (read-only).
2. Read findings from `supabase-migration-rls`, `supabase-policy-too-broad`, `live-db-rls`.
3. Explain evidence in plain English: table name, policy name, why `USING (true)` still leaks with the anon key.

## Remediation

- `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`.
- Scope policies to `(SELECT auth.uid())`, not `USING (true)`.
- Draft a fix on a **new local branch**. Label it suggested, unreviewed. Do not push. Do not apply SQL to production.

## Examples

Vulnerable:

```sql
CREATE POLICY "public read" ON public.notes FOR SELECT USING (true);
```

Does not match:

```sql
CREATE POLICY "own rows" ON public.notes FOR SELECT TO authenticated
  USING (user_id = (SELECT auth.uid()));
```

Do not probe third-party Supabase URLs. This is not a statement the app is secure. CTA: https://ondelan.com/security-review/
