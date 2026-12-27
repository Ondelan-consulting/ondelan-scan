---
name: ondelan-pg-catalog-sql-keywords
description: Find pg_catalog.COALESCE/NULLIF/GREATEST/LEAST in the latest SECURITY DEFINER (or any) function body. Those names are SQL keywords, not catalog functions, under search_path = ''. Owner's repo only.
---

# pg_catalog qualifier on SQL keywords

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `pg-catalog-sql-keywords`.
3. Latest `CREATE OR REPLACE FUNCTION` body (ordered migrations) still contains `pg_catalog.coalesce(`, `pg_catalog.nullif(`, `pg_catalog.greatest(`, or `pg_catalog.least(`.

## Remediation

- Write `COALESCE` / `NULLIF` / `GREATEST` / `LEAST` without a `pg_catalog.` prefix.
- Keep `SET search_path = ''` on SECURITY DEFINER functions.

## Examples

Vulnerable:

```sql
SELECT pg_catalog.coalesce(p_note, '');
```

Does not match:

```sql
SELECT COALESCE(p_note, '');
```

A later migration that replaces the body wins. Comments and seed/test SQL are ignored.

CTA: https://ondelan.com/security-review/
