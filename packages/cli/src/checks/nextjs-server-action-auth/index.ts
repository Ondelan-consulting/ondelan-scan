// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { AUTH_CHECK, GET_SESSION_ONLY, STRIPE_SIGNATURE, has, isTestPath } from "../_shared/text.js";
import { finding, type Check, type Finding } from "../types.js";

const USE_SERVER = /['"]use server['"]/;
const MUTATING_HANDLER = /export\s+async\s+function\s+(POST|PUT|PATCH|DELETE)\s*\(/;
const DB_MUTATION =
  /\.from\s*\([^)]*\)[\s\S]{0,160}\.(?:insert|update|upsert|delete)\s*\(/i;
const PRISMA_MUTATION =
  /prisma\.\w+\.(?:create|update|delete|upsert|deleteMany|updateMany|createMany)\s*\(/i;
const STRIPE_MUTATION =
  /checkout\.sessions\.create|billingPortal\.sessions\.create|stripe\.(?:charges|customers|subscriptions|paymentIntents)\.create/i;
const SQL_MUTATION = /\b(?:insert\s+into|update\s+\w+\s+set|delete\s+from)\b/i;

function isMutating(content: string): boolean {
  return (
    has(content, DB_MUTATION) ||
    has(content, PRISMA_MUTATION) ||
    has(content, STRIPE_MUTATION) ||
    has(content, SQL_MUTATION)
  );
}

function mutationIndex(content: string): number {
  for (const re of [DB_MUTATION, PRISMA_MUTATION, STRIPE_MUTATION, SQL_MUTATION, MUTATING_HANDLER, USE_SERVER]) {
    const idx = content.search(re);
    if (idx >= 0) return idx;
  }
  return 0;
}

function isAppRouteHandler(rel: string, content: string): boolean {
  const n = rel.replace(/\\/g, "/");
  return /(^|\/)(app|pages)\/.*route\.(t|j)sx?$/i.test(n) && has(content, MUTATING_HANDLER);
}

const check: Check = {
  meta: {
    id: "nextjs-server-action-auth",
    skill: "nextjs-server-action-auth",
    title: "Next.js Server Action or mutating route handler without auth",
    severity: "high",
    category: "unauthenticated-routes",
    description:
      "Mutating \"use server\" actions and App Router POST/PUT/PATCH/DELETE handlers that write to the DB or Stripe without getUser/getServerSession.",
    modes: ["static"],
    references: [
      {
        title: "CWE-306: Missing Authentication for Critical Function",
        url: "https://cwe.mitre.org/data/definitions/306.html",
      },
      {
        title: "Next.js authentication",
        url: "https://nextjs.org/docs/app/building-your-application/authentication",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      if (file.kind === "bundle" || file.kind === "migration" || file.kind === "client") continue;
      if (isTestPath(file.relPath)) continue;
      if (!/\.(t|j)sx?$/.test(file.relPath)) continue;
      const serverAction = has(file.content, USE_SERVER);
      const mutatingRoute = isAppRouteHandler(file.relPath, file.content);
      if (!serverAction && !mutatingRoute) continue;
      if (!isMutating(file.content)) continue;
      if (has(file.content, STRIPE_SIGNATURE)) continue;
      if (has(file.content, AUTH_CHECK)) continue;
      const idx = mutationIndex(file.content);
      if (has(file.content, GET_SESSION_ONLY)) {
        findings.push(
          finding(check.meta, {
            ruleId: "get-session",
            severity: "high",
            title: serverAction
              ? "Server Action uses getSession() instead of getUser()"
              : "Mutating route handler uses getSession() instead of getUser()",
            evidence: evidence(file, idx),
            message: `${file.relPath} mutates data but authorizes with getSession(). Use getUser() / getClaims(); getSession() reads unverified cookies.`,
            fix: "Call auth.getUser() (or getServerSession / auth()) and return 401 before any insert/update/delete or Stripe write. Suggested, unreviewed.",
          }),
        );
        continue;
      }
      findings.push(
        finding(check.meta, {
          title: serverAction
            ? "Server Action mutates data without an auth check"
            : "Mutating App Router handler has no auth check",
          evidence: evidence(file, idx),
          message: serverAction
            ? `${file.relPath} is a "use server" module that writes to the DB or Stripe and never calls getUser / getServerSession. Anyone who can invoke the action can mutate rows.`
            : `${file.relPath} exports POST/PUT/PATCH/DELETE, writes to the DB or Stripe, and never calls getUser / getServerSession.`,
          fix: "Require an authenticated user (auth.getUser / getServerSession / auth()) before the mutation. Suggested, unreviewed.",
        }),
      );
    }
    return findings;
  },
};

export default check;
