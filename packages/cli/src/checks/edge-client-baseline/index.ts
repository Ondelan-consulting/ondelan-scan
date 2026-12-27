// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { blankCodeComments, isHttpEndpointFile, isTestPath } from "../_shared/text.js";
import { finding, type Check, type Finding } from "../types.js";

const EDGE = /(^|\/)supabase\/functions\//;

/** Values the server should own: identity, entitlement, or price. */
const PRIVILEGED =
  "(?:role|isAdmin|is_admin|isOwner|is_owner|plan|price|amount|unit_amount|unitAmount|credits|ownerId|owner_id|tenantId|tenant_id|orgId|org_id|accountId|account_id)";

const BODY_DOT = new RegExp(
  `\\b(?:body|reqBody|jsonBody|payload)\\s*\\.\\s*(${PRIVILEGED})\\b`,
  "g",
);

const DESTRUCTURE = new RegExp(
  `(?:const|let|var)\\s*\\{([\\s\\S]{0,240})\\}\\s*=\\s*(?:await\\s+)?(?:req(?:uest)?\\.json\\s*\\(|body|jsonBody|payload)`,
  "g",
);

function privilegedFromDestructure(inner: string): string[] {
  const names: string[] = [];
  const re = new RegExp(`\\b(${PRIVILEGED})\\b(?:\\s*:\\s*\\w+)?`, "g");
  let m: RegExpExecArray | null;
  while ((m = re.exec(inner)) !== null) names.push(m[1]!);
  return names;
}

function usedInDecision(src: string, name: string): number {
  const n = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const patterns = [
    new RegExp(`\\bif\\s*\\([\\s\\S]{0,160}\\b${n}\\b`),
    new RegExp(`\\b${n}\\s*(?:===|!==|==|!=)`),
    new RegExp(`(?:===|!==|==|!=)\\s*${n}\\b`),
    new RegExp(`\\b(?:unit_amount|amount|credits|price)\\s*:\\s*(?:body\\.)?${n}\\b`),
    new RegExp(`\\.(?:insert|update|upsert)\\s*\\([\\s\\S]{0,200}\\b${n}\\b`),
  ];
  let best = -1;
  for (const re of patterns) {
    const idx = src.search(re);
    if (idx >= 0 && (best < 0 || idx < best)) best = idx;
  }
  return best;
}

const check: Check = {
  meta: {
    id: "edge-client-baseline",
    skill: "edge-client-baseline",
    title: "Client-supplied role, price, or tenant id used in a server decision",
    severity: "high",
    category: "unauthenticated-routes",
    description:
      "Edge/server handlers that take role, plan, price/amount/credits, or owner/tenant/org id from the request body and use that value in an authorization or billing decision instead of loading it under the caller session.",
    modes: ["static"],
    references: [
      {
        title: "CWE-807: Reliance on Untrusted Inputs in a Security Decision",
        url: "https://cwe.mitre.org/data/definitions/807.html",
      },
      {
        title: "CWE-639: Authorization Bypass Through User-Controlled Key",
        url: "https://cwe.mitre.org/data/definitions/639.html",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      const rel = file.relPath.replace(/\\/g, "/");
      if (!EDGE.test(rel) && !isHttpEndpointFile(rel, file.content)) continue;
      if (isTestPath(rel)) continue;
      if (file.kind === "bundle" || file.kind === "client") continue;
      if (!isHttpEndpointFile(rel, file.content)) continue;
      const src = blankCodeComments(file.content);
      const names = new Map<string, number>();
      BODY_DOT.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = BODY_DOT.exec(src)) !== null) {
        names.set(m[1]!, m.index);
      }
      DESTRUCTURE.lastIndex = 0;
      while ((m = DESTRUCTURE.exec(src)) !== null) {
        for (const n of privilegedFromDestructure(m[1] ?? "")) {
          if (!names.has(n)) names.set(n, m.index);
        }
      }
      if (!names.size) continue;
      for (const [name, srcIdx] of names) {
        const useIdx = usedInDecision(src, name);
        if (useIdx < 0) continue;
        const loaded = new RegExp(
          `\\.select\\s*\\([\\s\\S]{0,160}\\b${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`,
          "i",
        );
        const explicitThis = new RegExp(
          `\\b(?:body|reqBody|jsonBody|payload)\\s*\\.\\s*${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`,
        ).test(src);
        if (!explicitThis && loaded.test(src)) continue;
        findings.push(
          finding(check.meta, {
            title: `Client-supplied ${name} used in a server decision`,
            evidence: evidence(file, srcIdx >= 0 ? srcIdx : useIdx),
            message: `${rel} uses request-body ${name} in an authorization or billing decision. Load role, price, and tenant/owner id from the database under the caller session instead of trusting the client.`,
            fix: "Ignore client-supplied role, amount/credits, and owner/tenant id. Read those fields with the user-scoped client after auth. Suggested, unreviewed.",
          }),
        );
        break;
      }
    }
    return findings;
  },
};

export default check;
