// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { rlsHardeningFix } from "../../fix/templates.js";
import { finding, type Check, type DbQuery, type Finding } from "../types.js";
import {
  SQL_ANON_GRANTS,
  SQL_DEFINER_EXEC_ANON,
  SQL_DEFINER_NO_SEARCH_PATH,
  SQL_NO_POLICIES,
  SQL_NO_RLS,
  SQL_OPEN_POLICIES,
  SQL_PUBLIC_BUCKETS,
  SQL_STORAGE_OBJECT_POLICIES,
  SQL_USER_METADATA_POLICIES,
  SQL_VIEWS_NO_INVOKER,
} from "./queries.js";

async function safeRows<T>(db: DbQuery, sql: string): Promise<T[]> {
  try {
    return await db.rows<T>(sql);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "";
    if (/refusing|only accepts SELECT/i.test(msg)) throw err;
    return [];
  }
}

const check: Check = {
  meta: {
    id: "live-db-rls",
    skill: "S1",
    title: "Live Postgres RLS / grants / views / definer / storage audit (read-only)",
    severity: "critical",
    category: "live-db",
    description:
      "Read-only queries adapted from the Ondelan RLS kit. Catches RLS disabled, RLS enabled but USING (true), views without security_invoker, SECURITY DEFINER without search_path, public storage buckets, and broad anon grants. Differentiator vs Supabase Security Advisor: too-broad policies, not only missing RLS.",
    modes: ["live-db"],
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
    if (!ctx.db) return [];
    const db = ctx.db;
    const findings: Finding[] = [];

    const noRls = await safeRows<{ schemaname: string; tablename: string }>(db, SQL_NO_RLS);
    for (const row of noRls) {
      findings.push(
        finding(check.meta, {
          ruleId: "rls-disabled",
          title: `Table ${row.schemaname}.${row.tablename} has RLS disabled`,
          evidence: `${row.schemaname}.${row.tablename} (pg_class.relrowsecurity = false)`,
          message: `Live database: ${row.schemaname}.${row.tablename} is in an exposed schema without row level security. The anon key can read or write every row.`,
          fix: `ALTER TABLE ${row.schemaname}.${row.tablename} ENABLE ROW LEVEL SECURITY; ALTER TABLE ${row.schemaname}.${row.tablename} FORCE ROW LEVEL SECURITY; then add uid-scoped policies.`,
        }),
      );
    }

    const noPolicies = await safeRows<{ tablename: string; schemaname: string }>(db, SQL_NO_POLICIES);
    for (const row of noPolicies) {
      findings.push(
        finding(check.meta, {
          ruleId: "rls-no-policies",
          severity: "medium",
          title: `Table ${row.schemaname}.${row.tablename} has RLS on but zero policies`,
          evidence: `${row.schemaname}.${row.tablename} (RLS enabled, no pg_policies rows)`,
          message: "RLS with no policies locks the table for non-owners. Confirm this is intentional; table owners still bypass RLS unless FORCE ROW LEVEL SECURITY is set.",
          fix: "Add least-privilege policies, or FORCE ROW LEVEL SECURITY if the lock is the goal.",
        }),
      );
    }

    const openPolicies = await safeRows<{
      schemaname: string;
      tablename: string;
      policyname: string;
      roles: string;
      cmd: string;
      qual: string | null;
      with_check: string | null;
    }>(
      db,
      SQL_OPEN_POLICIES,
    );
    for (const row of openPolicies) {
      findings.push(
        finding(check.meta, {
          ruleId: "policy-using-true",
          title: `Policy ${row.policyname} on ${row.schemaname}.${row.tablename} is USING/CHECK true`,
          evidence: `${row.schemaname}.${row.tablename} policy "${row.policyname}" cmd=${row.cmd} roles=${row.roles} qual=${row.qual ?? "∅"} with_check=${row.with_check ?? "∅"}`,
          message:
            "RLS is enabled but this policy always passes. That is the failure mode Supabase Security Advisor under-reports and that CVE-2025-48757 class bugs live in.",
          fix: "Rewrite the policy so USING / WITH CHECK call (SELECT auth.uid()) or a tenant helper. Drop USING (true) for anon.",
        }),
      );
    }

    const definerOk = await safeRows<{
      schema: string;
      function_name: string;
      args: string;
    }>(
      db,
      SQL_DEFINER_NO_SEARCH_PATH,
    );
    for (const row of definerOk) {
      findings.push(
        finding(check.meta, {
          ruleId: "security-definer-search-path",
          severity: "high",
          title: `${row.schema}.${row.function_name}(${row.args}) is SECURITY DEFINER without search_path`,
          evidence: `${row.schema}.${row.function_name}(${row.args}) prosecdef=true, no search_path in proconfig`,
          message: "Definers without a fixed search_path are a privilege-escalation gadget if a caller can create objects.",
          fix: "SET search_path = public, pg_temp on the function. REVOKE EXECUTE FROM PUBLIC / anon unless required.",
        }),
      );
    }

    const views = await safeRows<{ view_name: string; reloptions: string[] | null }>(
      db,
      SQL_VIEWS_NO_INVOKER,
    );
    for (const row of views) {
      findings.push(
        finding(check.meta, {
          ruleId: "view-no-security-invoker",
          severity: "high",
          title: `View public.${row.view_name} does not use security_invoker`,
          evidence: `view ${row.view_name} reloptions=${(row.reloptions ?? []).join(",") || "∅"}`,
          message: "Without security_invoker = true the view runs as its owner and can bypass RLS on base tables.",
          fix: "CREATE OR REPLACE VIEW ... WITH (security_invoker = true) AS ...",
        }),
      );
    }

    const buckets = await safeRows<{ id: string; name: string; public: boolean }>(
      db,
      SQL_PUBLIC_BUCKETS,
    );
    for (const row of buckets) {
      if (!row.public) continue;
      findings.push(
        finding(check.meta, {
          ruleId: "public-bucket",
          severity: "high",
          title: `Storage bucket ${row.name} is public`,
          evidence: `storage.buckets id=${row.id} name=${row.name} public=true`,
          message: "Anyone with the URL can read every object in a public bucket. That is rarely what a user-uploads bucket should be.",
          fix: "Set the bucket to private and add a storage.objects policy scoped to (storage.foldername(name))[1] = auth.uid()::text. Suggested, unreviewed.",
        }),
      );
    }

    const objectPolicies = await safeRows<{ policyname: string; roles: string; cmd: string; qual: string | null }>(
      db,
      SQL_STORAGE_OBJECT_POLICIES,
    );
    for (const row of objectPolicies) {
      findings.push(
        finding(check.meta, {
          ruleId: "listable-storage",
          severity: "high",
          title: `storage.objects policy ${row.policyname} is listable/writable by ${row.roles}`,
          evidence: `storage.objects policy "${row.policyname}" cmd=${row.cmd} roles=${row.roles} qual=${row.qual ?? "∅"}`,
          message: "Anon can list or write objects (S10). The check does not download files.",
          fix: "Drop broad storage.objects policies. Scope SELECT/INSERT to the caller's folder. Suggested, unreviewed.",
        }),
      );
    }

    const userMeta = await safeRows<{ tablename: string; policyname: string; qual: string | null }>(
      db,
      SQL_USER_METADATA_POLICIES,
    );
    for (const row of userMeta) {
      findings.push(
        finding(check.meta, {
          ruleId: "user-metadata-policy",
          severity: "high",
          title: `Policy ${row.policyname} on ${row.tablename} reads user_metadata`,
          evidence: `pg_policies ${row.tablename}.${row.policyname} qual uses user_metadata`,
          message: "S8: JWT user_metadata is user-editable. Authorization belongs in app_metadata or a table.",
          fix: "Switch the policy to app_metadata or a profiles.role column. Suggested, unreviewed.",
        }),
      );
    }

    const grants = await safeRows<{ grantee: string; table_name: string; privilege_type: string }>(
      db,
      SQL_ANON_GRANTS,
    );
    for (const row of grants) {
      findings.push(
        finding(check.meta, {
          ruleId: "anon-grant",
          severity: "high",
          title: `${row.grantee} has ${row.privilege_type} on public.${row.table_name}`,
          evidence: `role_table_grants ${row.grantee} ${row.privilege_type} on public.${row.table_name}`,
          message: "Write grants to anon/public on an exposed table are almost always too broad, even when RLS exists.",
          fix: `REVOKE ${row.privilege_type} ON public.${row.table_name} FROM ${row.grantee}; keep writes on authenticated + RLS.`,
        }),
      );
    }

    const execAnon = await safeRows<{ schema: string; function_name: string; args: string }>(
      db,
      SQL_DEFINER_EXEC_ANON,
    );
    for (const row of execAnon) {
      findings.push(
        finding(check.meta, {
          ruleId: "definer-exec-anon",
          severity: "high",
          title: `anon/public can EXECUTE definer ${row.schema}.${row.function_name}`,
          evidence: `${row.schema}.${row.function_name}(${row.args}) SECURITY DEFINER EXECUTE granted to anon/public`,
          message: "SECURITY DEFINER plus EXECUTE for anon is a stored-privilege backdoor.",
          fix: "REVOKE ALL ON FUNCTION ... FROM PUBLIC, anon; GRANT EXECUTE TO authenticated only if needed.",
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
