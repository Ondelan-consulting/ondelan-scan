import { mkdtempSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { describe, expect, it } from "vitest";
import { runScan } from "../src/engine.js";
import { baseOpts, fixture } from "./helpers.js";
import { rlsHardeningFix, tablesFromRlsFindings } from "../src/fix/templates.js";
import type { Finding } from "../src/checks/types.js";

function git(cwd: string, args: string[]) {
  return spawnSync("git", args, { cwd, encoding: "utf8" });
}

describe("QA8 --fix print-only and targeted patches", () => {
  it("QA8: --fix does not change git branch or working tree; prints patches for flagged tables", async () => {
    const src = fixture("supabase-policy-too-broad", "vulnerable");
    const dir = mkdtempSync(join(tmpdir(), "qa8-"));
    mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
    writeFileSync(
      join(dir, "supabase/migrations/001.sql"),
      `CREATE TABLE public.profiles (id uuid PRIMARY KEY, email text);
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
CREATE POLICY "open_read" ON public.profiles FOR SELECT TO anon USING (true);
`,
    );
    writeFileSync(join(dir, "README.md"), "app\n");
    git(dir, ["init"]);
    git(dir, ["config", "user.email", "dev@example.com"]);
    git(dir, ["config", "user.name", "Dev"]);
    git(dir, ["add", "-A"]);
    git(dir, ["commit", "-m", "init"]);
    const before = git(dir, ["branch", "--show-current"]).stdout.trim();
    const statusBefore = git(dir, ["status", "--porcelain"]).stdout;

    const out = mkdtempSync(join(tmpdir(), "qa8-out-"));
    const result = await runScan(baseOpts(src, { fix: true, out, path: dir }));
    const after = git(dir, ["branch", "--show-current"]).stdout.trim();
    expect(after).toBe(before);
    expect(git(dir, ["status", "--porcelain"]).stdout).toBe(statusBefore);
    expect(result.fixBranch).toBeUndefined();
    expect(existsSync(join(dir, "ondelan-scan-patches"))).toBe(false);
    expect(result.terminal).toMatch(/print-only|Git branch and working tree were not changed/i);
    expect(result.terminal).toMatch(/public\.profiles/);
    expect(result.terminal).not.toMatch(/public\.projects/);
  });

  it("QA8: --fix-commit prints a notice and creates a local branch", async () => {
    const dir = mkdtempSync(join(tmpdir(), "qa8c-"));
    mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
    writeFileSync(
      join(dir, "supabase/migrations/001.sql"),
      "CREATE TABLE public.invoices (id uuid PRIMARY KEY, user_id uuid);\n",
    );
    git(dir, ["init"]);
    git(dir, ["config", "user.email", "dev@example.com"]);
    git(dir, ["config", "user.name", "Dev"]);
    git(dir, ["add", "-A"]);
    git(dir, ["commit", "-m", "init"]);
    const before = git(dir, ["branch", "--show-current"]).stdout.trim();
    const result = await runScan(baseOpts(dir, { fixCommit: true, out: dir }));
    expect(result.report.notes.some((n) => /NOTICE: --fix-commit/.test(n))).toBe(true);
    expect(result.fixBranch).toMatch(/^ondelan-scan-fix\//);
    expect(result.fixBranch).not.toBe(before);
    expect(git(dir, ["branch", "--show-current"]).stdout.trim()).toBe(result.fixBranch);
    const sql = spawnSync("git", ["show", "HEAD:ondelan-scan-patches/rls-hardening.sql"], {
      cwd: dir,
      encoding: "utf8",
    }).stdout;
    expect(sql).toMatch(/public\.invoices/);
    expect(sql).not.toMatch(/public\.projects/);
  });

  it("QA8: rlsHardeningFix never emits a generic public.projects template", () => {
    const findings: Finding[] = [
      {
        checkId: "supabase-migration-rls",
        title: "Table public.notes is created without RLS",
        severity: "critical",
        category: "rls-leaks",
        evidence: "supabase/migrations/001.sql:1",
        message: "missing",
        fix: "enable",
      },
    ];
    expect(tablesFromRlsFindings(findings)).toEqual([{ schema: "public", table: "notes" }]);
    const patches = rlsHardeningFix(findings);
    const body = patches.map((p) => p.contents).join("\n");
    expect(body).toMatch(/public\.notes/);
    expect(body).not.toMatch(/public\.projects/);
    expect(rlsHardeningFix([])).toEqual([]);
  });
});
