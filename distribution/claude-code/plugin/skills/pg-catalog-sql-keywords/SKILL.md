---
name: ondelan-pg-catalog-sql-keywords
description: Find pg_catalog.COALESCE/NULLIF/GREATEST/LEAST (including spaced or quoted forms) in the latest function body. Those names are SQL keywords, not catalog functions, and fail with 42883 regardless of search_path. Owner's repo only.
---

# pg_catalog qualifier on SQL keywords

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `pg-catalog-sql-keywords`.
3. Latest `CREATE OR REPLACE FUNCTION` body still contains `pg_catalog.coalesce(`, spaced `pg_catalog . coalesce (`, or quoted `pg_catalog."nullif"(` (same for GREATEST/LEAST).

## Remediation

- Write `COALESCE` / `NULLIF` / `GREATEST` / `LEAST` without a `pg_catalog.` prefix.

## Examples

Vulnerable:

```sql
SELECT pg_catalog . "coalesce" (p_note, '');
```

Does not match:

```sql
SELECT COALESCE(p_note, '');
```

A later migration that replaces the body wins. Comments and seed/test SQL are ignored.

CTA: https://ondelan.com/security-review/
