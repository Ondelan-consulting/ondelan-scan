import { describe, expect, it } from "vitest";
import { loadChecks } from "../src/checks/loader.js";
import type { Check, DbQuery } from "../src/checks/types.js";

function mockDb(handlers: Record<string, unknown[]>): DbQuery {
  return {
    async rows<T>(sql: string): Promise<T[]> {
      const key = Object.keys(handlers)
        .sort((a, b) => b.length - a.length)
        .find((k) => sql.includes(k));
      if (!key) return [];
      return handlers[key] as T[];
    },
  };
}

describe("live-db-rls", () => {
  it("emits findings for disabled RLS, USING true, public buckets, and anon grants", async () => {
    const checks = await loadChecks();
    const check = checks.find((c) => c.meta.id === "live-db-rls") as Check;
    const db = mockDb({
      "c.relrowsecurity = false": [{ schemaname: "public", tablename: "profiles" }],
      "p.policyname IS NULL": [],
      "coalesce(qual": [
        {
          schemaname: "public",
          tablename: "profiles",
          policyname: "open_read",
          roles: "{anon}",
          cmd: "SELECT",
          qual: "true",
          with_check: null,
        },
      ],
      "search_path=%": [{ schema: "public", function_name: "is_admin", args: "" }],
      "relkind = 'v'": [{ view_name: "profile_emails", reloptions: null }],
      "storage.buckets": [{ id: "1", name: "uploads", public: true }],
      role_table_grants: [{ grantee: "anon", table_name: "profiles", privilege_type: "DELETE" }],
      has_function_privilege: [{ schema: "public", function_name: "is_admin", args: "" }],
    });
    const findings = await check.detect({ root: ".", files: [], db });
    const rules = new Set(findings.map((f) => f.ruleId));
    expect(rules.has("rls-disabled")).toBe(true);
    expect(rules.has("policy-using-true")).toBe(true);
    expect(rules.has("public-bucket")).toBe(true);
    expect(rules.has("anon-grant")).toBe(true);
    expect(findings.every((f) => f.evidence.length > 0 && f.fix.length > 0)).toBe(true);
  });

  it("returns no findings on an empty hardened database", async () => {
    const checks = await loadChecks();
    const check = checks.find((c) => c.meta.id === "live-db-rls") as Check;
    const db: DbQuery = { async rows() { return []; } };
    const findings = await check.detect({ root: ".", files: [], db });
    expect(findings).toHaveLength(0);
  });
});
