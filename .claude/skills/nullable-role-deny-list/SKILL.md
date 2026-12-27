---
name: ondelan-nullable-role-deny-list
description: Find SECURITY DEFINER functions that deny with role NOT IN (...) or NOT (role IN (...)). NULL IN is unknown, so non-members skip the deny branch. Owner's repo only.
---

# Nullable role helper used as a deny list

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `nullable-role-deny-list`.
3. Latest function body: `get_role(...) NOT IN ('owner', 'admin') THEN ... forbidden` (or `NOT (v_role IN (...))`). Also when the helper is stored first (`v_role := (SELECT get_role(x));` or `SELECT get_role(x) INTO v_role`).

## Remediation

- Deny when the role is NULL, or gate on `COALESCE(positive_helper(...), false)`.
- Do not use `NOT IN` as the membership check.

## Examples

Vulnerable:

```sql
IF public.get_role(p_org) NOT IN ('owner', 'admin') THEN
  RETURN jsonb_build_object('ok', false, 'code', 'forbidden');
END IF;
```

Does not match:

```sql
IF v_role IS NULL OR v_role NOT IN ('owner', 'admin') THEN
  RETURN jsonb_build_object('ok', false, 'code', 'forbidden');
END IF;
```

CTA: https://ondelan.com/security-review/
