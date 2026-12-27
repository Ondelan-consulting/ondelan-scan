---
name: ondelan-nullable-bool-auth-gate
description: Find IF NOT boolean_helper(...) THEN deny when the helper can return NULL. NOT NULL is unknown, so the deny branch is skipped. Owner's repo only.
---

# Nullable boolean auth helper used as a deny gate

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `nullable-bool-auth-gate`.
3. Latest function body: `IF NOT auth_helper(...) THEN RAISE ...` (also `NOT (helper())`, `NOT (SELECT helper())`, or a local variable assigned from those). The helper is shown to be nullable (`FALSE OR (nullable = 'x')`, `nullable IN (...)`, or another nullable helper).

## Remediation

- Wrap the helper return in `COALESCE(..., false)`.
- At the caller, `IF NOT COALESCE(helper(...), false)` or `IF helper(...) IS NOT TRUE`.
- Do not treat every negated boolean call as a finding. Helpers that always return true/false (EXISTS, COALESCE to false, IS DISTINCT FROM) stay quiet.

## Examples

Vulnerable:

```sql
SELECT
  p_id IS NOT NULL
  AND (
    false
    OR (SELECT public.item_user_role(p_id)) = 'editor'
  );

IF NOT public.auth_can_write_item(p_id) THEN
  RAISE EXCEPTION 'not_found';
END IF;
```

Does not match:

```sql
SELECT COALESCE(..., false);

IF NOT COALESCE(public.auth_can_write_item(p_id), false) THEN
  RAISE EXCEPTION 'not_found';
END IF;
```

`--fix` does not emit SQL for this check.

CTA: https://ondelan.com/security-review/
