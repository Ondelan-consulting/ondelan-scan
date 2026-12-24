import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { runScan } from "../src/engine.js";
import { baseOpts } from "./helpers.js";

const url = process.env.ONDELAN_TEST_DATABASE_URL;

describe.skipIf(!url)("live SQL on real Postgres", () => {
  it("applies a migration and live-db-rls flags missing RLS on public.profiles", async () => {
    const { default: pg } = await import("pg");
    const client = new pg.Client({ connectionString: url, connectionTimeoutMillis: 5000 });
    await client.connect();
    try {
      await client.query("DROP TABLE IF EXISTS public.profiles CASCADE");
      await client.query("CREATE TABLE public.profiles (id uuid PRIMARY KEY, email text)");
      const dir = mkdtempSync(join(tmpdir(), "live-sql-"));
      mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
      writeFileSync(join(dir, "supabase/migrations/001.sql"), "CREATE TABLE public.profiles (id uuid PRIMARY KEY);\n");
      const result = await runScan(baseOpts(dir, { db: url }));
      expect(result.report.findings.some((f) => f.checkId === "live-db-rls" && f.ruleId === "rls-disabled")).toBe(true);
    } finally {
      await client.query("DROP TABLE IF EXISTS public.profiles CASCADE").catch(() => undefined);
      await client.end();
    }
  });
});
