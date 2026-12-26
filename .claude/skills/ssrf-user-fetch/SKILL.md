---
name: ondelan-ssrf-user-fetch
description: Find server fetch() calls that take a URL from req.body, searchParams, or tool input without a host allowlist or private-IP guard. Owner's repo only.
---

# SSRF in AI / server fetch handlers

Scan **only a project the user owns**. Do not probe third-party URLs.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `ssrf-user-fetch`.
3. `const { url } = await req.json(); await fetch(url)` with no `ALLOWED_HOSTS` / `url.hostname` check.

## Remediation

- Parse the URL.
- Allowlist hostnames.
- Reject private, link-local, and cloud-metadata IPs, then fetch only the parsed href.

## Examples

Vulnerable:

```ts
const { url } = await req.json();
await fetch(url);
```

Does not match:

```ts
const parsed = new URL(url);
if (!ALLOWED_HOSTS.has(parsed.hostname)) return new Response("blocked", { status: 400 });
await fetch(parsed.href);
```

CTA: https://ondelan.com/security-review/
