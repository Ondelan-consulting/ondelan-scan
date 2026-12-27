---
name: ondelan-nullable-role-deny-list
description: Find SECURITY DEFINER functions that deny with current_user_*role(...) IN (...) or NOT IN (...). NULL IN is unknown, so non-members skip the deny branch. Owner's repo only.
---

# Nullable role helper used as a deny list

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `nullable-role-deny-list`.
3. Latest function body: `current_user_org_role(...) NOT IN ('owner', 'admin') THEN ... forbidden` (or `IN (...) THEN forbidden`).

## Remediation

- Gate on `COALESCE(positive_helper(...), false)`.
- Do not use a negative role list as the membership check.

## Examples

Vulnerable:

```sql
IF public.current_user_org_role(p_org) NOT IN ('owner', 'admin') THEN
  RETURN jsonb_build_object('ok', false, 'code', 'forbidden');
END IF;
```

Does not match:

```sql
IF NOT COALESCE(public.is_org_admin(p_org), false) THEN
  RETURN jsonb_build_object('ok', false, 'code', 'forbidden');
END IF;
```

CTA: https://ondelan.com/security-review/
