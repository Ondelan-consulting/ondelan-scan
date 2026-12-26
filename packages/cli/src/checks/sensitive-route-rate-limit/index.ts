// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { RATE_LIMIT, has, isTestPath } from "../_shared/text.js";
import { finding, type Check, type Finding } from "../types.js";

const MUTATING_EXPORT = /export\s+async\s+function\s+(POST|PUT|PATCH|DELETE)\s*\(/;

function isSensitiveRoute(rel: string): boolean {
  const n = rel.replace(/\\/g, "/");
  if (!/route\.(t|j)sx?$/i.test(n)) return false;
  return /(^|\/)(app|pages)\/(?:api\/)?(?:auth|login|signup|sign-up|register|reset|password|forgot|otp|magic-link|billing|checkout|ai|chat|completions)(?:\/|$)/i.test(
    n,
  );
}

const check: Check = {
  meta: {
    id: "sensitive-route-rate-limit",
    skill: "sensitive-route-rate-limit",
    title: "Auth, reset, AI, or billing route without a rate limit",
    severity: "high",
    category: "unauthenticated-routes",
    description:
      "POST/PUT/PATCH/DELETE handlers under auth/reset/password/otp/billing/checkout/ai/chat with no rate-limit helper in the file.",
    modes: ["static"],
    references: [
      {
        title: "CWE-307: Improper Restriction of Excessive Authentication Attempts",
        url: "https://cwe.mitre.org/data/definitions/307.html",
      },
      {
        title: "OWASP API4: Unrestricted Resource Consumption",
        url: "https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      if (file.kind === "bundle" || file.kind === "migration" || file.kind === "client") continue;
      if (isTestPath(file.relPath)) continue;
      if (!isSensitiveRoute(file.relPath)) continue;
      if (!has(file.content, MUTATING_EXPORT)) continue;
      if (has(file.content, RATE_LIMIT)) continue;
      const idx = file.content.search(MUTATING_EXPORT);
      findings.push(
        finding(check.meta, {
          title: "Sensitive route has no rate limit",
          evidence: evidence(file, idx >= 0 ? idx : 0),
          message: `${file.relPath} is an auth/reset/AI/billing POST (or other mutating) handler with no rateLimit / Upstash / slidingWindow in this file. Attackers can spray passwords, burn LLM quota, or open checkout sessions.`,
          fix: "Apply a per-IP (and per-account) rate limit before the handler body. Suggested, unreviewed.",
        }),
      );
    }
    return findings;
  },
};

export default check;
