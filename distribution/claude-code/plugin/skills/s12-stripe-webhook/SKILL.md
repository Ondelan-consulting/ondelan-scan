---
name: ondelan-s12-stripe-webhook
description: Check Stripe webhooks for raw-body signature verification and event.id idempotency in a project the user owns.
---

# S12. Stripe webhook signature and idempotency

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan` and read `stripe-webhook-signature` plus `stripe-webhook-idempotency`.
2. Required pattern: raw body, `constructEvent` / `constructEventAsync`, then insert `event.id` into a unique table.

## Remediation

- `--fix` prints **suggested, unreviewed** templates. Do not push. Do not apply SQL blindly.
- Plan-upgrade-without-payment review is paid, not in this skill.

## Examples

Vulnerable: `stripe.webhooks.constructEvent(JSON.stringify(req.body), sig, secret)` (parsed body).

Does not match: `constructEvent(await req.text(), sig, secret)` then store `event.id` uniquely.

CTA: https://ondelan.com/security-review/
