// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { STRIPE_SIGNATURE, has, webhookHandlerIndex } from "../_shared/text.js";
import { finding, type Check, type Finding } from "../types.js";
import { stripeWebhookFix } from "../../fix/templates.js";

const IDEMPOTENCY =
  /stripe_events|event\.id|event_id|idempoten|processed_events|already processed|duplicate delivery|onConflict.*event/i;

function withoutComments(src: string): string {
  return src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/[^\n]*/g, "");
}

function isWebhookFile(rel: string, content: string): boolean {
  const n = rel.replace(/\\/g, "/").toLowerCase();
  if (n.includes("webhook")) return true;
  return has(content, /stripe-signature/i) || has(content, STRIPE_SIGNATURE);
}

const check: Check = {
  meta: {
    id: "stripe-webhook-idempotency",
    title: "Stripe webhook is not idempotent on event id",
    severity: "high",
    category: "stripe",
    description:
      "Stripe retries webhooks. Handlers that do not claim event.id (unique insert / processed-events table) can double-grant entitlements.",
    modes: ["static"],
    references: [
      {
        title: "Stripe: handle duplicate events",
        url: "https://docs.stripe.com/webhooks#handle-duplicate-events",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      if (file.kind === "migration" || file.kind === "bundle") continue;
      if (!isWebhookFile(file.relPath, file.content)) continue;
      if (!has(file.content, /stripe/i)) continue;
      const body = withoutComments(file.content);
      if (!has(body, /constructEvent|event\.type|stripe-signature/i) && !has(file.content, /constructEvent|stripe-signature/i)) {
        continue;
      }
      if (has(body, IDEMPOTENCY)) continue;
      findings.push(
        finding(check.meta, {
          title: "Stripe webhook has no event-id dedupe",
          evidence: evidence(file, webhookHandlerIndex(file.content)),
          message:
            "This webhook processes Stripe events without recording event.id. Retries can apply the same payment or subscription change twice.",
          fix: "Insert event.id into a stripe_events table with a primary key (service_role only, RLS on, no anon policies) and treat unique-violation as a duplicate 200.",
        }),
      );
    }
    return findings;
  },
  suggestFix() {
    return stripeWebhookFix();
  },
};

export default check;
