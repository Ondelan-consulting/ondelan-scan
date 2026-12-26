// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { contentWithOneImportLevel } from "../_shared/imports.js";
import { isNonProductionPath } from "../_shared/skip-paths.js";
import {
  AUTH_CHECK,
  GET_SESSION_ONLY,
  NON_JWT_AUTH,
  STRIPE_SIGNATURE,
  has,
  hasHttpHandler,
} from "../_shared/text.js";
import { finding, type Check, type Finding } from "../types.js";

function looksLikeHandler(rel: string, content: string): boolean {
  const n = rel.replace(/\\/g, "/");
  if (isNonProductionPath(n)) return false;
  if (/supabase\/functions\/_shared\//i.test(n)) return false;
  if (/supabase\/functions\/.+\/index\.(ts|js|tsx)$/i.test(n)) {
    return hasHttpHandler(content);
  }
  if (/(^|\/)(app|pages)\/api\//i.test(n) && /route\.(ts|js)|handler/i.test(n)) return true;
  if (hasHttpHandler(content) && /api\//i.test(n)) {
    return true;
  }
  return false;
}

const PUBLIC_OK = /health|ready|webhook|og-image|favicon|robots/i;

const check: Check = {
  meta: {
    id: "unauthenticated-routes",
    title: "Edge function or API route with no auth check",
    severity: "high",
    category: "unauthenticated-routes",
    description:
      "Supabase Edge Functions and Next/API routes that never call getUser/getSession are callable with the anon key or from the internet.",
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
      if (!looksLikeHandler(file.relPath, file.content)) continue;
      if (PUBLIC_OK.test(file.relPath) && !/admin|delete|users/i.test(file.relPath)) continue;
      const combined = contentWithOneImportLevel(file, ctx.files);
      if (has(combined, STRIPE_SIGNATURE)) continue;
      if (has(combined, AUTH_CHECK) || has(combined, NON_JWT_AUTH)) continue;
      const idx = file.content.search(/Deno\.serve|export\s+async\s+function\s+(GET|POST)|serve\s*\(/);
      if (has(file.content, GET_SESSION_ONLY)) {
        findings.push(
          finding(check.meta, {
            ruleId: "get-session",
            severity: "high",
            title: "API/edge handler uses getSession() instead of getUser()",
            evidence: evidence(file, idx >= 0 ? idx : file.content.search(GET_SESSION_ONLY)),
            message: `${file.relPath} calls getSession() on the server. Supabase documents that getSession() reads unverified cookies; use getUser() or getClaims() for authorization.`,
            fix: "Replace getSession() with auth.getUser() (or getClaims()) and return 401 before any data access.",
          }),
        );
        continue;
      }
      findings.push(
        finding(check.meta, {
          title: "API/edge handler has no authentication check",
          evidence: evidence(file, idx >= 0 ? idx : 0),
          message: `${file.relPath} looks like an HTTP handler and never calls getUser / getServerSession / getClaims. Unauthenticated callers can invoke it. createServerClient() only constructs a client.`,
          fix: "Require a user (auth.getUser() / getServerSession) and return 401 before any data access. Webhooks should verify signatures instead of session cookies.",
        }),
      );
    }
    return findings;
  },
};

export default check;
