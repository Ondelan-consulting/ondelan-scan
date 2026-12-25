// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

export const CTA = {
  heading: "Built by Ondelan Conseil",
  blurb:
    "Ondelan Conseil builds production web and AI apps, runs security and architecture audits, and provides technical consulting.",
  site: "https://ondelan.com",
  scanSite: "https://ondelan.com/scan/",
  email: "hello@ondelan.com",
} as const;

export function ctaMarkdown(): string {
  return [
    `## ${CTA.heading}`,
    "",
    CTA.blurb,
    "",
    `${CTA.site} · ${CTA.email}`,
    "",
    "Ondelan Conseil (Quebec). These checks are not a guarantee of security.",
  ].join("\n");
}
