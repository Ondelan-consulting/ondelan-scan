// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { isNonProductionPath } from "../_shared/skip-paths.js";
import {
  AUTH_CHECK,
  GET_SESSION_ONLY,
  LLM_CALL,
  LLM_IMPORT,
  NON_JWT_AUTH,
  STRIPE_SIGNATURE,
  has,
  isHttpEndpointFile,
} from "../_shared/text.js";
import { finding, type Check, type Finding } from "../types.js";

const BILLING =
  /checkout\.sessions\.create|billingPortal|stripe\.customers|createCheckoutSession/i;

const check: Check = {
  meta: {
    id: "missing-auth-billing-llm",
    title: "Stripe billing or LLM endpoint without auth",
    severity: "critical",
    category: "unauthenticated-routes",
    description:
      "Checkout session creators and LLM proxies that skip authentication become free payment or spend oracles.",
    modes: ["static"],
    references: [
      {
        title: "CWE-306: Missing Authentication for Critical Function",
        url: "https://cwe.mitre.org/data/definitions/306.html",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      if (file.kind === "bundle" || file.kind === "migration" || file.kind === "client") continue;
      const rel = file.relPath.replace(/\\/g, "/");
      if (isNonProductionPath(rel)) continue;
      if (!isHttpEndpointFile(rel, file.content)) continue;
      if (/supabase\.functions\.invoke\s*\(/.test(file.content) && !/Deno\.serve\s*\(|export\s+(?:async\s+)?function\s+(?:GET|POST)/.test(file.content)) {
        continue;
      }
      const stripeish = has(file.content, BILLING);
      const llmish = has(file.content, LLM_CALL) || has(file.content, LLM_IMPORT);
      if (!stripeish && !llmish) continue;
      if ((has(file.content, STRIPE_SIGNATURE) || has(file.content, NON_JWT_AUTH)) && !llmish) continue;
      if (has(file.content, AUTH_CHECK) || has(file.content, NON_JWT_AUTH)) continue;
      const idx = file.content.search(stripeish ? BILLING : LLM_CALL);
      if (has(file.content, GET_SESSION_ONLY)) {
        findings.push(
          finding(check.meta, {
            ruleId: "get-session",
            severity: "high",
            title: stripeish
              ? "Stripe billing endpoint uses getSession() instead of getUser()"
              : "LLM endpoint uses getSession() instead of getUser()",
            evidence: evidence(file, idx >= 0 ? idx : file.content.search(GET_SESSION_ONLY)),
            message: `${file.relPath} calls getSession() for authorization. Use getUser() or getClaims(); getSession() reads unverified cookies. createServerClient() is not an auth check.`,
            fix: "Call auth.getUser() (or getClaims()) and return 401 before billing or LLM spend.",
          }),
        );
        continue;
      }
      findings.push(
        finding(check.meta, {
          title: stripeish
            ? "Stripe billing endpoint has no authenticated user"
            : "LLM endpoint has no authenticated user",
          evidence: evidence(file, idx >= 0 ? idx : 0),
          message: stripeish
            ? `${file.relPath} creates Stripe checkout/billing state without getUser/getServerSession. Anyone can open a session or attach a customer. createServerClient() is not auth.`
            : `${file.relPath} calls an LLM provider without getUser/getServerSession. Anyone can spend your quota.`,
          fix: "Require an authenticated user first, then map Stripe customers / LLM spend to that user id on the server.",
        }),
      );
    }
    return findings;
  },
};

export default check;
