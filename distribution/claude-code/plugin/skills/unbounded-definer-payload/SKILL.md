---
name: ondelan-unbounded-definer-payload
description: Find JWT-callable SECURITY DEFINER write functions whose jsonb/text[] payload argument is written with no length, pg_column_size, jsonb_typeof allowlist, validating helper, or table CHECK bound. Owner's repo only.
---

# Unbounded jsonb/text[] on JWT-callable SECURITY DEFINER writes

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `unbounded-definer-payload`.
3. Latest definition is SECURITY DEFINER, callable by `authenticated` / `anon` / PUBLIC on `public`, writes a payload-like `jsonb` or `text[]` argument, and has no bound.

## Remediation

- Bound `length(p_payload::text)` (or `pg_column_size` / a validating helper / a column CHECK) before INSERT/UPDATE.
- Keep EXECUTE off `anon` unless the RPC is truly public.

## Examples

Vulnerable:

```sql
INSERT INTO public.items (id, payload) VALUES (p_id, p_payload);
```

Does not match:

```sql
IF length(p_payload::text) > 65536 THEN
  RETURN jsonb_build_object('ok', false, 'code', 'too_large');
END IF;
```

`--fix` does not emit SQL for this check.

CTA: https://ondelan.com/security-review/
