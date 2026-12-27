---
name: ondelan-unbounded-definer-payload
description: Find JWT-callable SECURITY DEFINER write functions whose jsonb/text[] payload argument has no octet_length or array-length bound. Owner's repo only.
---

# Unbounded jsonb/text[] on JWT-callable SECURITY DEFINER writes

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `unbounded-definer-payload`.
3. Latest definition is SECURITY DEFINER, granted to `authenticated`/`anon`/`public`, writes rows, takes a payload-like `jsonb` or `text[]` argument, and has no `octet_length` / `jsonb_array_length` / `cardinality` check.

## Remediation

- Bound `octet_length(p_payload::text)` (and array length) before INSERT/UPDATE.
- Keep EXECUTE off `anon` unless the RPC is truly public.

## Examples

Vulnerable:

```sql
INSERT INTO public.items (id, payload) VALUES (p_id, p_payload);
```

Does not match:

```sql
IF octet_length(p_payload::text) > 65536 THEN
  RETURN jsonb_build_object('ok', false, 'code', 'too_large');
END IF;
```

`--fix` does not emit SQL for this check.

CTA: https://ondelan.com/security-review/
