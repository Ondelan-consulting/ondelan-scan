// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { rlsHardeningFix } from "../../fix/templates.js";
import { isTempRelation, parseCreatedTables, rlsEnabledTables } from "../_shared/sql.js";
import { isNonProductionPath } from "../_shared/skip-paths.js";
import { finding, type Check, type Finding } from "../types.js";

const check: Check = {
  meta: {
    id: "supabase-migration-rls",
    title: "CREATE TABLE without ENABLE ROW LEVEL SECURITY",
    severity: "critical",
    category: "rls-leaks",
    description:
      "Supabase exposes public tables through PostgREST. Tables created without RLS are readable/writable with the anon key.",
    modes: ["static"],
    references: [
      {
        title: "CVE-2025-48757 (Lovable RLS exposure)",
        url: "https://nvd.nist.gov/vuln/detail/CVE-2025-48757",
      },
      {
        title: "Supabase Row Level Security",
        url: "https://supabase.com/docs/guides/database/postgres/row-level-security",
      },
    ],
  },
  async detect(ctx) {
    const tables = parseCreatedTables(ctx.files);
    const enabled = rlsEnabledTables(ctx.files);
    const findings: Finding[] = [];
    for (const t of tables) {
      const key = `${t.schema}.${t.name}`;
      if (t.temporary || isTempRelation(t.schema, t.name)) continue;
      const rel = t.file.relPath.replace(/\\/g, "/");
      if (isNonProductionPath(rel)) continue;
      if (enabled.has(key)) continue;
      findings.push(
        finding(check.meta, {
          title: `Table ${key} is created without RLS`,
          evidence: t.evidence,
          message: `${key} is created in a migration and no migration enables row level security on it. With the anon key, PostgREST can expose every row (CVE-2025-48757 class).`,
          fix: `ALTER TABLE ${key} ENABLE ROW LEVEL SECURITY; ALTER TABLE ${key} FORCE ROW LEVEL SECURITY; then add policies that use (SELECT auth.uid()), not USING (true).`,
        }),
      );
    }
    return findings;
  },
  suggestFix(findings, ctx) {
    return rlsHardeningFix(findings, ctx.files);
  },
};

export default check;
