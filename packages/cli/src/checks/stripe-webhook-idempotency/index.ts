// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { isNonProductionPath } from "../_shared/skip-paths.js";
import {
  RESEND_SVIX,
  STRIPE_IDEMPOTENCY,
  STRIPE_SIGNATURE,
  has,
  isHttpEndpointFile,
  stripCodeComments,
} from "../_shared/text.js";
import { finding, type Check, type Finding } from "../types.js";
import { stripeWebhookFix } from "../../fix/templates.js";

function isWebhookFile(rel: string, content: string): boolean {
  const n = rel.replace(/\\/g, "/").toLowerCase();
  if (/\.(md|yaml|yml|toml)$/i.test(n)) return false;
  if (isNonProductionPath(n)) return false;
  if (!isHttpEndpointFile(rel, content)) return false;
  if (n.includes("webhook") && /\.(ts|tsx|js|jsx|mjs|cjs)$/i.test(n)) return true;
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
      const body = stripCodeComments(file.content);
      if (has(body, RESEND_SVIX) && !has(body, /constructEvent|checkout\.session/i)) continue;
      if (
        !has(body, /constructEvent|verifyStripeSignature|event\.type|stripe-signature/i) &&
        !has(file.content, /constructEvent|verifyStripeSignature|stripe-signature/i)
      ) {
        continue;
      }
      if (has(body, STRIPE_IDEMPOTENCY)) continue;
      findings.push(
        finding(check.meta, {
          title: "Stripe webhook has no event-id dedupe",
          evidence: evidence(file, Math.max(0, file.content.search(/Deno\.serve|export\s+async\s+function\s+POST|stripe/i))),
          message:
            "This webhook processes Stripe events without recording event.id. Retries can apply the same payment or subscription change twice.",
          fix: "Insert event.id into a stripe_events table with a primary key (service_role only, RLS on, no anon policies) and treat unique-violation as a duplicate 200.",
        }),
      );
    }
    return findings;
  },
  suggestFix(_findings, ctx) {
    return stripeWebhookFix(ctx.files);
  },
};

export default check;
