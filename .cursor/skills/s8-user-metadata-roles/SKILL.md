---
name: ondelan-s8-user-metadata-roles
description: Find authorization that reads role/plan/admin from user-editable user_metadata. Owner's repo only.
---

# S8. Roles from user_metadata

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `s8-user-metadata-roles`.
3. `raw_user_meta_data` can be updated by the signed-in user.

## Remediation

- Store role/plan/org in `app_metadata` (service_role only) or `public.profiles` with RLS.
- Never read `auth.jwt() -> user_metadata` for authorization.

## Examples

Vulnerable:

```ts
const role = user.user_metadata.role;
if (role === "admin") return true;
```

Does not match:

```ts
const role = user.app_metadata.role;
```

CTA: https://ondelan.com/security-review/
