---
name: ondelan-edge-client-baseline
description: Find Edge Functions that compare model or document output to body.eventDate / body.guestCount (or similar) instead of loading those facts under the caller JWT. Owner's repo only.
---

# Client-supplied comparison baseline in Edge Functions

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `edge-client-baseline`.
3. `body.eventDate` (or guest count / curfew) used as the mismatch baseline with no `from(...).select(...)` load.

## Remediation

- After JWT authz, read event facts with the user client (RLS).
- Compare extracted output to that baseline. Ignore client-supplied copies of those fields.

## Examples

Vulnerable:

```ts
const extracted = extractEventDate(text);
const mismatch = extracted !== body.eventDate;
```

Does not match:

```ts
const loaded = await userClient.from("events").select("event_date").eq("id", body.eventId).maybeSingle();
const mismatch = extracted !== loaded.data?.event_date;
```

CTA: https://ondelan.com/security-review/
