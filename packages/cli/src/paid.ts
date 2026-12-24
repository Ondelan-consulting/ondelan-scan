// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

/**
 * Paid work lives outside this repository. The free CLI never paywalls a finding.
 * These items appear in every report under "not checked / available in the paid review".
 */
export interface PaidOffering {
  id: string;
  title: string;
  reason: string;
}

export const PAID_REVIEW_ITEMS: PaidOffering[] = [
  {
    id: "paid-cross-user-idor",
    title: "Two-account cross-user / IDOR verification (S2, S7)",
    reason: "Requires two test users on an app you own. Not shipped in the public repo (no exploit kit).",
  },
  {
    id: "paid-ai-fixes-reviewed",
    title: "AI-written fixes reviewed by Jean",
    reason: "CLI --fix emits deterministic templates labelled suggested, unreviewed. Human-signed patches are a paid review.",
  },
  {
    id: "paid-stripe-logic",
    title: "Stripe logic review (S12 paid)",
    reason: "Plan upgrades without payment, price-id allowlists, and staging unsigned-POST confirmation.",
  },
  {
    id: "paid-llm-cost-abuse",
    title: "LLM cost-abuse review (S13 paid)",
    reason: "Live spend-path testing and provider-limit configuration review.",
  },
  {
    id: "paid-prompt-injection-tests",
    title: "Prompt-injection test review (S14 paid)",
    reason: "Canary-string harness against a private data path. Static concat/sink checks stay free.",
  },
  {
    id: "paid-attack-feed",
    title: "Hosted continuous scans + updated attack-pattern feed (S17 watchlist)",
    reason: "New incident-derived skills after v0.1, including newly reported malicious agent skills.",
  },
  {
    id: "paid-signed-report",
    title: "Human-signed report",
    reason: "A correlated, signed PDF/report is the $149 / $499 engagement, not a CLI flag.",
  },
];
