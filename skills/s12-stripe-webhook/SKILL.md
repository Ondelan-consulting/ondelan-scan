---
name: ondelan-s12-stripe-webhook
description: Check Stripe webhooks for raw-body signature verification and event.id idempotency in a project the user owns.
---

# S12. Stripe webhook signature and idempotency

Scan **only a project the user owns**.

1. Run `npx ondelan-scan` and read `stripe-webhook-signature` plus `stripe-webhook-idempotency`.
2. Required pattern: raw body, `constructEvent` / `constructEventAsync`, then insert `event.id` into a unique table.
3. `--fix` writes **suggested, unreviewed** templates. Do not push. Do not apply SQL blindly.
4. Plan-upgrade-without-payment review is paid, not in this skill.
5. CTA: https://buy.stripe.com/9B614m3410SL8SB1xwfw405
