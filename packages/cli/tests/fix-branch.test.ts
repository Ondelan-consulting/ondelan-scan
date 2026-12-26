import { mkdtempSync, mkdirSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { describe, expect, it } from "vitest";
import { applyFixesLocalBranch, isGitRepo } from "../src/fix.js";
import { stripeWebhookFix, llmBudgetFix, rlsHardeningFix } from "../src/fix/templates.js";

function git(cwd: string, args: string[]) {
  return spawnSync("git", args, { cwd, encoding: "utf8" });
}

describe("--fix local branch", () => {
  it("writes SQL + rollback + TS snippets on a new local branch and does not push", () => {
    const dir = mkdtempSync(join(tmpdir(), "fixrepo-"));
    git(dir, ["init"]);
    git(dir, ["config", "user.email", "dev@example.com"]);
    git(dir, ["config", "user.name", "Dev"]);
    writeFileSync(join(dir, "README.md"), "app\n");
    git(dir, ["add", "."]);
    git(dir, ["commit", "-m", "init"]);
    const before = git(dir, ["branch", "--show-current"]).stdout.trim();

    const result = applyFixesLocalBranch(dir, [
      ...stripeWebhookFix(),
      ...llmBudgetFix(),
      ...rlsHardeningFix(
        [
          {
            checkId: "supabase-migration-rls",
            title: "Table public.profiles is created without RLS",
            severity: "critical",
            category: "rls-leaks",
            evidence: "supabase/migrations/001.sql:1",
            message: "missing RLS",
            fix: "enable RLS",
          },
        ],
        [
          {
            absPath: join(dir, "supabase/migrations/001.sql"),
            relPath: "supabase/migrations/001.sql",
            kind: "migration",
            content: "CREATE TABLE public.profiles (id uuid PRIMARY KEY, user_id uuid);\n",
          },
        ],
      ),
    ]);
    expect(result.branch.startsWith("ondelan-scan-fix/")).toBe(true);
    expect(result.branch).not.toBe(before);
    expect(isGitRepo(dir)).toBe(true);

    const sql = readFileSync(join(dir, "ondelan-scan-patches/stripe-events.sql"), "utf8");
    const rollback = readFileSync(join(dir, "ondelan-scan-patches/stripe-events.rollback.sql"), "utf8");
    expect(sql).toMatch(/stripe_events/);
    expect(rollback).toMatch(/DROP TABLE/);
    expect(readFileSync(join(dir, "ondelan-scan-patches/stripe-webhook-handler.ts"), "utf8")).toMatch(
      /constructEvent/,
    );
    expect(readFileSync(join(dir, "ondelan-scan-patches/llm-budget-guard.ts"), "utf8")).toMatch(
      /enforceLlmBudget/,
    );
    expect(readFileSync(join(dir, "ondelan-scan-patches/rls-hardening.sql"), "utf8")).toMatch(/public\.profiles/);
    expect(readFileSync(join(dir, "ondelan-scan-patches/rls-hardening.sql"), "utf8")).not.toMatch(/public\.projects/);
    expect(readFileSync(join(dir, "ondelan-scan-patches/rls-hardening.sql"), "utf8")).toMatch(
      /ENABLE ROW LEVEL SECURITY/,
    );
    expect(readFileSync(join(dir, "ondelan-scan-patches/rls-hardening.rollback.sql"), "utf8")).toMatch(
      /DROP POLICY/,
    );

    const remotes = git(dir, ["remote"]).stdout.trim();
    expect(remotes).toBe("");
    expect(git(dir, ["status", "-sb"]).stdout).not.toMatch(/origin/);
  });

  it("refuses --fix outside a git repo", () => {
    const dir = mkdtempSync(join(tmpdir(), "nongit-"));
    mkdirSync(dir, { recursive: true });
    expect(() => applyFixesLocalBranch(dir, stripeWebhookFix())).toThrow(/git repository/);
  });
});
