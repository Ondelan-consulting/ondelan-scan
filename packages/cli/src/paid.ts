// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

/**
 * Work this static CLI does not perform. The JSON field remains `paidReview`
 * for schema compatibility. Report copy is "outside static scanner scope".
 * Findings from checks that did run are never paywalled.
 */
export interface PaidOffering {
  id: string;
  title: string;
  reason: string;
}

export const OUT_OF_SCOPE_HEADING = "Outside static scanner scope";

export const PAID_REVIEW_ITEMS: PaidOffering[] = [
  {
    id: "paid-cross-user-idor",
    title: "Two-account cross-user / IDOR verification (S2, S7)",
    reason: "Requires two test users on an app you own. Outside static scanner scope (no exploit kit).",
  },
  {
    id: "paid-ai-fixes-reviewed",
    title: "Human-reviewed AI-written fixes",
    reason: "CLI --fix emits deterministic templates labelled suggested, unreviewed. Human-signed patches are outside this scanner.",
  },
  {
    id: "paid-stripe-logic",
    title: "Stripe logic review (S12)",
    reason: "Plan upgrades without payment, price-id allowlists, and staging unsigned-POST confirmation. Outside static scanner scope.",
  },
  {
    id: "paid-llm-cost-abuse",
    title: "LLM cost-abuse review (S13)",
    reason: "Live spend-path testing and provider-limit configuration review. Outside static scanner scope.",
  },
  {
    id: "paid-prompt-injection-tests",
    title: "Prompt-injection tests (S14)",
    reason: "Canary-string harness against a private data path. Static concat/sink checks still run. Live harnesses are outside static scanner scope.",
  },
  {
    id: "paid-attack-feed",
    title: "Hosted continuous scans + updated attack-pattern feed (S17 watchlist)",
    reason: "New incident-derived skills after the shipped catalog, including newly reported malicious agent skills. Outside this scanner.",
  },
  {
    id: "paid-signed-report",
    title: "Human-signed report",
    reason: "A correlated, signed PDF/report is outside this scanner, not a CLI flag.",
  },
];
