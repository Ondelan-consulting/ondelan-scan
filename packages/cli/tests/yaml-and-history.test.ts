import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { describe, expect, it } from "vitest";
import { matchGlob } from "../src/glob.js";
import { asRule, parseSimpleYaml } from "../src/yaml-rules/parse.js";
import { loadYamlChecks } from "../src/yaml-rules/load.js";
import { loadChecks } from "../src/checks/loader.js";
import { PAID_REVIEW_ITEMS } from "../src/paid.js";
import { levenshtein } from "../src/checks/slopsquat-packages/index.js";
import { runScan } from "../src/engine.js";
import { baseOpts } from "./helpers.js";

describe("glob and yaml rules", () => {
  it("matches brace globs", () => {
    expect(matchGlob("src/a.ts", "**/*.{ts,tsx}")).toBe(true);
    expect(matchGlob("firestore.rules", "**/*.{rules,json}")).toBe(true);
    expect(matchGlob(".cursor/settings.json", "**/settings.json")).toBe(true);
  });

  it("parses a skill YAML file", () => {
    const obj = parseSimpleYaml(`id: demo
title: Hello
patterns:
  - glob: "**/*.ts"
    regex: "foo"
    message: "bar"
`);
    const rule = asRule(obj);
    expect(rule.id).toBe("demo");
    expect(rule.patterns[0]?.regex).toBe("foo");
  });

  it("unescapes double-quoted regex so \\\\s is whitespace", () => {
    const obj = parseSimpleYaml(`id: demo
patterns:
  - glob: "**/*.ts"
    regex: "user_metadata\\\\s*[.]role"
    message: "bar"
`);
    const rule = asRule(obj);
    expect(rule.patterns[0]?.regex).toBe("user_metadata\\s*[.]role");
    expect("user_metadata.role").toMatch(new RegExp(rule.patterns[0]!.regex, "g"));
  });

  it("loads YAML checks from skills/", () => {
    const yaml = loadYamlChecks();
    const ids = yaml.map((c) => c.meta.id);
    expect(ids).toContain("s8-user-metadata-roles");
    expect(ids).toContain("s11-firebase-open-rules");
    expect(ids).toContain("s17-malicious-skill-text");
  });
});

describe("slopsquat distance", () => {
  it("detects lodahs vs lodash", () => {
    expect(levenshtein("lodahs", "lodash")).toBe(1);
  });
});

describe("paid catalog", () => {
  it("lists paid work that is not in the repo", () => {
    expect(PAID_REVIEW_ITEMS.some((p) => p.id === "paid-cross-user-idor")).toBe(true);
    expect(PAID_REVIEW_ITEMS.some((p) => /Jean/i.test(p.title + p.reason))).toBe(false);
  });
});

describe("git history secrets (S3)", () => {
  it("flags a key that existed in a past commit and is gone from HEAD", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hist-"));
    spawnSync("git", ["init"], { cwd: dir });
    spawnSync("git", ["config", "user.email", "dev@example.com"], { cwd: dir });
    spawnSync("git", ["config", "user.name", "Dev"], { cwd: dir });
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(join(dir, "src/app.ts"), 'const k = "sk_test_FAKEHISTORY000000000000000";\n');
    spawnSync("git", ["add", "."], { cwd: dir });
    spawnSync("git", ["commit", "-m", "leak"], { cwd: dir });
    writeFileSync(join(dir, "src/app.ts"), "const k = process.env.STRIPE_SECRET_KEY;\n");
    spawnSync("git", ["add", "."], { cwd: dir });
    spawnSync("git", ["commit", "-m", "remove"], { cwd: dir });

    const result = await runScan(baseOpts(dir, { out: dir }));
    const hist = result.report.findings.filter((f) => f.checkId === "secrets-git-history");
    expect(hist.length).toBeGreaterThan(0);
    expect(hist[0]?.evidence).toMatch(/commit/);
    expect(JSON.stringify(hist)).not.toContain("FAKEHISTORY000000");
  });
});

describe("report paid section", () => {
  it("always includes paid-review items and never paywalls findings", async () => {
    const checks = await loadChecks();
    expect(checks.some((c) => c.meta.id === "live-db-rls")).toBe(true);
    const dir = mkdtempSync(join(tmpdir(), "paid-"));
    writeFileSync(join(dir, "README.md"), "x\n");
    const result = await runScan(baseOpts(dir, { out: dir, json: true }));
    expect(result.report.paidReview.length).toBeGreaterThan(3);
    expect(result.terminal).toMatch(/Outside static scanner scope/i);
    expect(result.terminal).not.toMatch(/available in the paid review/i);
    expect(result.terminal).not.toMatch(/\$149|\$499/);
    expect(result.terminal).toMatch(/Built by Ondelan Conseil/);
    expect(result.terminal).not.toMatch(/buy\.stripe\.com/);
  });
});
