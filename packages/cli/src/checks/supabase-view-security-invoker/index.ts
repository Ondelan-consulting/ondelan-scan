// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { viewExposureSchemas, viewGrantedToJwt } from "../_shared/sql.js";
import { finding, type Check, type Finding } from "../types.js";

const check: Check = {
  meta: {
    id: "supabase-view-security-invoker",
    title: "View without security_invoker (can bypass RLS)",
    severity: "high",
    category: "rls-leaks",
    description: "Postgres 15+ views default to the view owner. Without security_invoker = true they can bypass RLS on the underlying tables.",
    modes: ["static"],
    references: [
      {
        title: "Postgres security_invoker views",
        url: "https://www.postgresql.org/docs/current/sql-createview.html",
      },
    ],
  },
  async detect(ctx) {
    const re = /CREATE\s+(?:OR\s+REPLACE\s+)?VIEW\s+(?:([a-zA-Z_][\w]*)\.)?([a-zA-Z_][\w]*)([\s\S]*?)AS/gi;
    const findings: Finding[] = [];
    const exposure = viewExposureSchemas(ctx.files);
    for (const file of ctx.files) {
      if (!file.relPath.endsWith(".sql")) continue;
      let m: RegExpExecArray | null;
      while ((m = re.exec(file.content)) !== null) {
        const opts = m[3] ?? "";
        if (/security_invoker\s*=\s*true/i.test(opts) || /security_invoker\s*=\s*true/i.test(m[0])) continue;
        const schema = (m[1] ?? "public").toLowerCase();
        const name = m[2]!;
        const line = file.content.slice(0, m.index).split("\n").length;
        const jwtGranted = viewGrantedToJwt(schema, name, ctx.files);
        // Supabase grants on `public` by default; never lower that schema.
        const lower = schema !== "public" && exposure != null && !exposure.has(schema) && !jwtGranted;
        findings.push(
          finding(check.meta, {
            title: `View ${schema}.${name} does not use security_invoker`,
            evidence: `${file.relPath.replace(/\\/g, "/")}:${line}`,
            severity: lower ? "low" : check.meta.severity,
            message: lower
              ? `${schema}.${name} is created without WITH (security_invoker = true) in a schema that this repo's PostgREST config does not expose, and it is not granted to anon or authenticated. Severity is low.`
              : `${schema}.${name} is created without WITH (security_invoker = true). Callers may see rows that RLS on the base table would hide.`,
            fix: `CREATE OR REPLACE VIEW ${schema}.${name} WITH (security_invoker = true) AS ...`,
          }),
        );
      }
    }
    return findings;
  },
  suggestFix() {
    return [
      {
        relativePath: "ondelan-scan-patches/views-security-invoker.sql",
        description: "Recreate views with security_invoker",
        contents: `-- Example: recreate a view so it respects caller RLS
-- CREATE OR REPLACE VIEW public.my_safe_view
--   WITH (security_invoker = true) AS
--   SELECT id, name, created_at FROM public.projects;
`,
      },
      {
        relativePath: "ondelan-scan-patches/views-security-invoker.rollback.sql",
        description: "Rollback note",
        contents: `-- Restore the previous view definition from version control.
-- DROP VIEW IF EXISTS public.my_safe_view;
`,
      },
    ];
  },
};

export default check;
