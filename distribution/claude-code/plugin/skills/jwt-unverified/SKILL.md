---
name: ondelan-jwt-unverified
description: Find jwt.decode() used for authorization without jwt.verify(), or JWT algorithms including none. Owner's repo only.
---

# Weak or unverified JWT handling

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `jwt-unverified`.
3. `jwt.decode()` / `decodeJwt()` for auth without `jwt.verify()` / `jwtVerify()`, or `algorithms: ['none']`.

## Remediation

- Verify the signature with an explicit algorithm allowlist (`HS256` or `RS256`).
- Never include `none`.

## Examples

Vulnerable:

```ts
const payload = jwt.decode(token);
if (payload.role === "admin") return payload;
```

Does not match:

```ts
const payload = jwt.verify(token, secret, { algorithms: ["HS256"] });
```

CTA: https://ondelan.com/security-review/
