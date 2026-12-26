// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { rlsHardeningFix } from "../../fix/templates.js";
import { isDenyPolicy, parsePolicies } from "../_shared/sql.js";
import { isNonProductionPath } from "../_shared/skip-paths.js";
import { finding, type Check, type Finding } from "../types.js";

const check: Check = {
  meta: {
    id: "supabase-policy-too-broad",
    skill: "S2",
    title: "RLS policy USING (true) / WITH CHECK (true) or granted to anon too broadly",
    severity: "critical",
    category: "rls-leaks",
    description:
      "Differentiator vs Supabase Security Advisor: RLS can be ON and still wide open. Policies that always pass, or that grant write to anon/public, leak data.",
    modes: ["static"],
    references: [
      {
        title: "CVE-2025-48757 (Lovable RLS exposure)",
        url: "https://nvd.nist.gov/vuln/detail/CVE-2025-48757",
      },
      {
        title: "Matt Palmer statement on CVE-2025-48757",
        url: "https://mattpalmer.io/posts/2025/05/statement-on-CVE-2025-48757/",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const p of parsePolicies(ctx.files)) {
      const evidenceFile = p.evidence.split(":")[0] ?? "";
      if (isNonProductionPath(evidenceFile)) continue;
      if (isDenyPolicy(p)) continue;
      const roles = p.roles.toLowerCase();
      const openUsing = p.usingTrue || (!!p.using && /^\s*\(?\s*true\s*\)?\s*$/i.test(p.using));
      const openCheck = p.checkTrue || (!!p.withCheck && /^\s*\(?\s*true\s*\)?\s*$/i.test(p.withCheck));
      const anonOrPublic = p.roleList.some((r) => r === "anon" || r === "public") || /\banon\b|\bpublic\b/.test(roles);
      const authenticated = p.roleList.some((r) => r === "authenticated") || /\bauthenticated\b/.test(roles);
      const ownership = p.hasOwnershipCheck || p.hasAuthUid || /auth\.uid\s*\(/.test(`${p.using} ${p.withCheck}`);
      const authNoUid = authenticated && !ownership;

      if (openUsing || openCheck) {
        findings.push(
          finding(check.meta, {
            ruleId: "using-true",
            title: `Policy ${p.name} on ${p.schema}.${p.table} is always true`,
            evidence: p.evidence,
            message: `Policy "${p.name}" on ${p.schema}.${p.table} (roles: ${p.roles}) uses ${openUsing ? "USING (true)" : ""}${openUsing && openCheck ? " and " : ""}${openCheck ? "WITH CHECK (true)" : ""}. RLS is enabled but too broad: the anon key can still read or write every row.`,
            fix: "Replace true with a predicate tied to (SELECT auth.uid()) or a tenant membership helper (SECURITY DEFINER SET search_path = '').",
          }),
        );
        continue;
      }

      if (authNoUid) {
        findings.push(
          finding(check.meta, {
            ruleId: "authenticated-no-uid",
            severity: "high",
            title: `Policy ${p.name} on ${p.schema}.${p.table} is for authenticated but has no auth.uid() predicate`,
            evidence: p.evidence,
            message: `S2: policy "${p.name}" applies to authenticated without an ownership check. That is the inverted/too-broad guard class (The Register, Feb 2026). Cross-user tests are outside static scanner scope.`,
            fix: "Add USING (user_id = (SELECT auth.uid())). Suggested, unreviewed.",
          }),
        );
        continue;
      }

      if (anonOrPublic && !p.hasAuthUid) {
        findings.push(
          finding(check.meta, {
            ruleId: "anon-grant",
            title: `Policy ${p.name} on ${p.schema}.${p.table} is granted to anon/public`,
            severity: "high",
            evidence: p.evidence,
            message: `Policy "${p.name}" on ${p.schema}.${p.table} applies to ${p.roles}. Anon/public policies must be the exception (truly public catalogs), never owner data.`,
            fix: "Scope the policy TO authenticated and constrain it with auth.uid(). If the table is a public catalog, document why and still avoid WITH CHECK (true) for writes.",
          }),
        );
      }
    }
    return findings;
  },
  suggestFix(findings, ctx) {
    return rlsHardeningFix(findings, ctx.files);
  },
};

export default check;
