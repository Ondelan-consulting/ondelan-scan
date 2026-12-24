// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

export const CTA = {
  primary: {
    title: "Get a human-signed AI Security Review in 48h, with fixes, $149 USD",
    url: "https://ondelan.com/security-review/",
  },
  kit: {
    title: "$29 Supabase/Stripe/LLM Security Kit",
    url: "https://buy.stripe.com/fZu00ifQN6d5c4Ngsqfw403",
  },
  audit: {
    title: "$499 48-hour audit",
    url: "https://buy.stripe.com/7sY28q8olcBtgl3gsqfw401",
  },
  site: "https://ondelan.com",
  scanSite: "https://ondelan.com/scan/",
  email: "hello@ondelan.com",
} as const;

export function ctaMarkdown(): string {
  return [
    "## Next step",
    "",
    `**${CTA.primary.title}**`,
    "",
    CTA.primary.url,
    "",
    "Also available:",
    "",
    `- ${CTA.kit.title}: ${CTA.kit.url}`,
    `- ${CTA.audit.title}: ${CTA.audit.url}`,
    "",
    "Ondelan Conseil (Quebec). These checks are not a guarantee of security.",
  ].join("\n");
}
