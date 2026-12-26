---
name: ondelan-s11-firebase-open-rules
description: Find Firestore/Storage rules that allow read/write if true, test-mode time windows, or any-signed-in writes with no ownership check. Owner's repo only.
---

# S11. Firebase rules open or in test mode

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `s11-firebase-open-rules`.
3. Flag `allow read, write: if true`, `request.time < ...` debug windows, and `allow write: if request.auth != null;` with no uid check.

## Remediation

- Require `request.auth != null && request.auth.uid == resource.data.uid` (or equivalent ownership).
- Remove timed test-mode windows before launch.

## Examples

Vulnerable:

```
allow read, write: if true;
allow read, write: if request.auth != null;
```

Does not match:

```
allow read, write: if request.auth != null && request.auth.uid == resource.data.uid;
```

CTA: https://ondelan.com/security-review/
