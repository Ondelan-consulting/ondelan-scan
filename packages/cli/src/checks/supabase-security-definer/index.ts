// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { finding, type Check, type Finding } from "../types.js";

const check: Check = {
  meta: {
    id: "supabase-security-definer",
    title: "SECURITY DEFINER function without a fixed search_path",
    severity: "high",
    category: "rls-leaks",
    description:
      "SECURITY DEFINER functions run as the owner. A mutable search_path lets a caller hijack unqualified names. Granting EXECUTE to anon/authenticated widens that.",
    modes: ["static"],
    references: [
      {
        title: "Postgres: writing SECURITY DEFINER functions safely",
        url: "https://www.postgresql.org/docs/current/sql-createfunction.html#SQL-CREATEFUNCTION-SECURITY",
      },
    ],
  },
  async detect(ctx) {
    const re =
      /CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+([\s\S]+?)LANGUAGE\s+\w+[\s\S]*?;/gi;
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      if (!file.relPath.endsWith(".sql")) continue;
      let m: RegExpExecArray | null;
      while ((m = re.exec(file.content)) !== null) {
        const body = m[0];
        if (!/SECURITY\s+DEFINER/i.test(body)) continue;
        const hasPath = /SET\s+search_path\s*(=|TO)\s*/i.test(body);
        const line = file.content.slice(0, m.index).split("\n").length;
        const nameMatch = /FUNCTION\s+((?:[a-zA-Z_][\w]*\.)?[a-zA-Z_][\w]*)/i.exec(body);
        const name = nameMatch?.[1] ?? "function";
        if (!hasPath) {
          findings.push(
            finding(check.meta, {
              title: `${name} is SECURITY DEFINER without search_path`,
              evidence: `${file.relPath.replace(/\\/g, "/")}:${line}`,
              message: `${name} runs as the owner without SET search_path. An attacker who can create objects on a writable schema can redirect unqualified names.`,
              fix: "Add SET search_path = '' (or SET search_path TO '') and REVOKE ALL FROM PUBLIC; GRANT EXECUTE only to the roles that need it.",
            }),
          );
        }
      }
    }
    return findings;
  },
  suggestFix() {
    return [
      {
        relativePath: "ondelan-scan-patches/security-definer-search-path.sql",
        description: "Example definer helper with fixed search_path",
        contents: `CREATE OR REPLACE FUNCTION public.is_org_member(target_org_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.organization_members m
    WHERE m.organization_id = target_org_id
      AND m.user_id = (SELECT auth.uid())
      AND m.status = 'active'
  );
$$;
REVOKE ALL ON FUNCTION public.is_org_member(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.is_org_member(uuid) TO authenticated;
`,
      },
      {
        relativePath: "ondelan-scan-patches/security-definer-search-path.rollback.sql",
        description: "Rollback",
        contents: `DROP FUNCTION IF EXISTS public.is_org_member(uuid);
`,
      },
    ];
  },
};

export default check;
