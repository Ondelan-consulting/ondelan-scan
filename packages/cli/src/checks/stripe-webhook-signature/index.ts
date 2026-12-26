// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { isNonProductionPath } from "../_shared/skip-paths.js";
import {
  RAW_BODY,
  RESEND_SVIX,
  STRIPE_HMAC,
  STRIPE_SIG_CUSTOM,
  STRIPE_SIGNATURE,
  has,
  isHttpEndpointFile,
  search,
  stripCodeComments,
  webhookHandlerIndex,
} from "../_shared/text.js";
import { finding, type Check, type Finding } from "../types.js";
import { stripeWebhookFix } from "../../fix/templates.js";

function isWebhookFile(rel: string, content: string): boolean {
  const n = rel.replace(/\\/g, "/").toLowerCase();
  if (/\.(md|yaml|yml|toml)$/i.test(n)) return false;
  if (isNonProductionPath(n)) return false;
  if (!isHttpEndpointFile(rel, content)) return false;
  if (n.includes("webhook") && /\.(ts|tsx|js|jsx|mjs|cjs)$/i.test(n)) return true;
  if (has(content, /stripe-signature/i) && has(content, /stripe/i)) return true;
  if (has(content, /checkout\.session\.completed|customer\.subscription\.|invoice\.payment_failed/)) {
    return has(content, /stripe/i) || n.includes("stripe");
  }
  return false;
}

function isResendOrSvixHandler(rel: string, content: string): boolean {
  const n = rel.replace(/\\/g, "/").toLowerCase();
  if (/resend|svix/.test(n) && !/stripe/.test(n)) return true;
  const body = stripCodeComments(content);
  if (!has(body, RESEND_SVIX)) return false;
  if (has(body, /constructEvent(?:Async)?|checkout\.session\.completed|customer\.subscription/)) return false;
  if (n.includes("stripe")) return false;
  return true;
}

function hasStripeVerification(content: string): boolean {
  if (has(content, STRIPE_SIGNATURE)) return true;
  if (has(content, STRIPE_SIG_CUSTOM) && has(content, STRIPE_HMAC)) return true;
  return false;
}

const check: Check = {
  meta: {
    id: "stripe-webhook-signature",
    title: "Stripe webhook does not verify signatures on the raw body",
    severity: "critical",
    category: "stripe",
    description:
      "Webhook handlers that skip constructEvent/constructEventAsync, or that JSON.parse the body first, can be forged.",
    modes: ["static"],
    references: [
      {
        title: "Stripe: verify signatures",
        url: "https://docs.stripe.com/webhooks/signatures",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      if (file.kind === "migration" || file.kind === "bundle") continue;
      if (!isWebhookFile(file.relPath, file.content)) continue;
      if (isResendOrSvixHandler(file.relPath, file.content)) continue;
      const pathLooksStripe = file.relPath.replace(/\\/g, "/").toLowerCase().includes("stripe");
      if (!has(file.content, /stripe/i) && !pathLooksStripe) continue;

      if (!hasStripeVerification(file.content)) {
        findings.push(
          finding(check.meta, {
            title: "Stripe webhook handler has no signature verification",
            evidence: evidence(file, webhookHandlerIndex(file.content)),
            message:
              "This handler looks like a Stripe webhook but never calls constructEvent or constructEventAsync. Anyone who can hit the URL can forge events.",
            fix: "Read the raw body, then stripe.webhooks.constructEvent(rawBody, signature, webhookSecret). Reject on failure.",
          }),
        );
        continue;
      }

      const constructs = search(file, STRIPE_SIGNATURE);
      const parsesJsonFirst = has(file.content, /req\.json\s*\(|JSON\.parse\s*\(\s*(?:await\s+)?(?:req|request)\.text/);
      const hasRaw = has(file.content, RAW_BODY);
      if (constructs.length && parsesJsonFirst && !hasRaw) {
        findings.push(
          finding(check.meta, {
            title: "Stripe webhook parses JSON before signature verification",
            evidence: evidence(file, file.content.search(/req\.json|JSON\.parse/)),
            message:
              "HMAC verification must use the exact raw bytes Stripe sent. Parsing JSON first changes the payload and the signature check will fail open or be skipped.",
            fix: "Use req.text() / the raw body, then constructEvent. Do not JSON.parse first.",
          }),
        );
      }
    }
    return findings;
  },
  suggestFix(_findings, ctx) {
    return stripeWebhookFix(ctx.files);
  },
};

export default check;
