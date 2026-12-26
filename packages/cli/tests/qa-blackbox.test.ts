// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { describe, expect, it } from "vitest";
import { gitignoreIgnoresOndelan } from "../src/ignore.js";
import { PAID_REVIEW_ITEMS } from "../src/paid.js";
import { PROGRESS_CLEAR } from "../src/progress.js";
import { renderSarif } from "../src/reporters/sarif.js";
import { htmlReporter } from "../src/reporters/html.js";
import { markdownReporter } from "../src/reporters/markdown.js";
import { runCli } from "../src/run-cli.js";
import { runScan } from "../src/engine.js";
import { matchSecrets } from "../src/secrets.js";
import { baseOpts, fixture } from "./helpers.js";

/** Assembled at runtime so this file is not itself a git-history finding. */
const FAKE_OPENAI = ["sk", "proj", "FAKEOPENAI" + "x".repeat(64)].join("-");
const FAKE_ANT = ["sk-ant-api03", "FAKEANTHROPIC" + "y".repeat(40)].join("-");

function tmp(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function mem() {
  let buf = "";
  const stream = {
    write(chunk: string | Uint8Array) {
      buf += String(chunk);
      return true;
    },
  } as NodeJS.WritableStream;
  return { stream, text: () => buf };
}

function mockTty(columns = 80) {
  let buf = "";
  const stream = {
    isTTY: true as const,
    columns,
    write(chunk: string | Uint8Array) {
      buf += String(chunk);
      return true;
    },
  };
  return { stream: stream as typeof stream & NodeJS.WritableStream, text: () => buf };
}

function gitInit(dir: string) {
  spawnSync("git", ["-c", "commit.gpgsign=false", "init"], { cwd: dir, encoding: "utf8" });
  spawnSync("git", ["-c", "commit.gpgsign=false", "config", "user.email", "dev@example.com"], { cwd: dir });
  spawnSync("git", ["-c", "commit.gpgsign=false", "config", "user.name", "Dev"], { cwd: dir });
  spawnSync("git", ["-c", "commit.gpgsign=false", "config", "commit.gpgsign", "false"], { cwd: dir });
}

function gitCommit(dir: string, message: string) {
  spawnSync("git", ["-c", "commit.gpgsign=false", "add", "-A"], { cwd: dir, encoding: "utf8" });
  spawnSync("git", ["-c", "commit.gpgsign=false", "commit", "-m", message], { cwd: dir, encoding: "utf8" });
}

const SALES = /available in the paid review|Cross-user tests are a paid review|\$149\s*\/\s*\$499|paid feed \/ review/i;

describe("QA1 standalone OpenAI / Anthropic keys", () => {
  it("matchSecrets finds sk-proj- and sk-ant- without a Stripe sk_ in the same file", () => {
    expect(matchSecrets(`export const OPENAI_API_KEY = "${FAKE_OPENAI}";`).some((h) => h.id === "openai-proj")).toBe(
      true,
    );
    expect(matchSecrets(`export const ANTHROPIC_API_KEY = "${FAKE_ANT}";`).some((h) => h.id === "anthropic")).toBe(true);
    expect(matchSecrets(`const stripe = "sk_test_FAKE0000000000000000000000000000";`).some((h) => h.id === "stripe-secret")).toBe(
      true,
    );
  });

  it("flags a standalone sk-proj- key in a client file", async () => {
    const dir = tmp("qa1-openai-");
    writeFileSync(
      join(dir, "f.tsx"),
      `"use client";\nexport const OPENAI_API_KEY = "${FAKE_OPENAI}";\n`,
    );
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["secrets-client-exposure"] }));
    const hits = result.report.findings.filter((f) => f.checkId === "secrets-client-exposure");
    expect(hits.some((f) => f.ruleId === "openai-proj"), JSON.stringify(hits, null, 2)).toBe(true);
    expect(JSON.stringify(hits)).not.toContain(FAKE_OPENAI);
  });

  it("flags a standalone sk-ant- key in a client file", async () => {
    const dir = tmp("qa1-ant-");
    writeFileSync(
      join(dir, "f.tsx"),
      `"use client";\nexport const ANTHROPIC_API_KEY = "${FAKE_ANT}";\n`,
    );
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["secrets-client-exposure"] }));
    const hits = result.report.findings.filter((f) => f.checkId === "secrets-client-exposure");
    expect(hits.some((f) => f.ruleId === "anthropic"), JSON.stringify(hits, null, 2)).toBe(true);
  });

  it("flags sk-proj- in src/lib imported by a client component", async () => {
    const dir = tmp("qa1-lib-");
    mkdirSync(join(dir, "src/lib"), { recursive: true });
    mkdirSync(join(dir, "app"), { recursive: true });
    writeFileSync(join(dir, "src/lib/openai.ts"), `export const OPENAI_API_KEY = "${FAKE_OPENAI}";\n`);
    writeFileSync(
      join(dir, "app/page.tsx"),
      `"use client";\nimport { OPENAI_API_KEY } from "@/lib/openai";\nexport default function Page() { return OPENAI_API_KEY; }\n`,
    );
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["secrets-client-exposure"] }));
    const hits = result.report.findings.filter((f) => f.checkId === "secrets-client-exposure");
    expect(hits.some((f) => f.ruleId === "openai-proj" && /src\/lib\/openai\.ts/.test(f.evidence)), JSON.stringify(hits, null, 2)).toBe(
      true,
    );
  });

  it("flags sk-ant- in src/lib imported by a client component", async () => {
    const dir = tmp("qa1-lib-ant-");
    mkdirSync(join(dir, "src/lib"), { recursive: true });
    mkdirSync(join(dir, "app"), { recursive: true });
    writeFileSync(join(dir, "src/lib/anthropic.ts"), `export const ANTHROPIC_API_KEY = "${FAKE_ANT}";\n`);
    writeFileSync(
      join(dir, "app/page.tsx"),
      `"use client";\nimport { ANTHROPIC_API_KEY } from "@/lib/anthropic";\nexport default function Page() { return ANTHROPIC_API_KEY; }\n`,
    );
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["secrets-client-exposure"] }));
    const hits = result.report.findings.filter((f) => f.checkId === "secrets-client-exposure");
    expect(hits.some((f) => f.ruleId === "anthropic" && /src\/lib\/anthropic\.ts/.test(f.evidence)), JSON.stringify(hits, null, 2)).toBe(
      true,
    );
  });

  it("flags an OpenAI key committed then deleted from git history", async () => {
    const dir = tmp("qa1-hist-oa-");
    gitInit(dir);
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(join(dir, "src/keys.ts"), `export const k = "${FAKE_OPENAI}";\n`);
    gitCommit(dir, "leak");
    writeFileSync(join(dir, "src/keys.ts"), "export const k = process.env.OPENAI_API_KEY;\n");
    gitCommit(dir, "remove");
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["secrets-git-history"] }));
    const hist = result.report.findings.filter((f) => f.checkId === "secrets-git-history");
    expect(hist.length).toBeGreaterThan(0);
    expect(JSON.stringify(hist)).not.toContain("FAKEOPENAI");
  });

  it("flags an Anthropic key committed then deleted from git history", async () => {
    const dir = tmp("qa1-hist-ant-");
    gitInit(dir);
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(join(dir, "src/keys.ts"), `export const k = "${FAKE_ANT}";\n`);
    gitCommit(dir, "leak");
    writeFileSync(join(dir, "src/keys.ts"), "export const k = process.env.ANTHROPIC_API_KEY;\n");
    gitCommit(dir, "remove");
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["secrets-git-history"] }));
    const hist = result.report.findings.filter((f) => f.checkId === "secrets-git-history");
    expect(hist.length).toBeGreaterThan(0);
    expect(JSON.stringify(hist)).not.toContain("FAKEANTHROPIC");
  });
});

describe("QA2 leftover paid-review sales copy", () => {
  it("reports use outside-scope wording, keep paidReview, and keep Ondelan attribution", async () => {
    expect(PAID_REVIEW_ITEMS.some((p) => p.id === "paid-signed-report")).toBe(true);
    expect(JSON.stringify(PAID_REVIEW_ITEMS)).not.toMatch(SALES);
    const dir = tmp("qa2-paid-");
    writeFileSync(join(dir, "README.md"), "app\n");
    const result = await runScan(baseOpts(dir, { noWrite: true }));
    expect(result.report.paidReview.length).toBeGreaterThan(3);
    expect(result.terminal).toMatch(/Outside static scanner scope/);
    expect(result.terminal).toMatch(/ondelan\.com/);
    expect(result.terminal).toMatch(/hello@ondelan\.com/);
    expect(result.terminal).not.toMatch(SALES);
    const md = markdownReporter.render(result.report);
    const html = htmlReporter.render(result.report);
    const json = JSON.stringify(result.report);
    expect(md).toMatch(/Outside static scanner scope/);
    expect(html).toMatch(/Outside static scanner scope/);
    expect(md).not.toMatch(SALES);
    expect(html).not.toMatch(SALES);
    expect(json).not.toMatch(/\$149|\$499|available in the paid review/);
  });
});

describe("QA3 TTY progress lifecycle", () => {
  it("clears the bar before the report and never prints Finishing after it", async () => {
    const stdout = mem();
    const stderr = mockTty();
    const code = await runCli(
      ["--path", fixture("secrets-client-exposure", "safe"), "--no-write", "--fail-on", "none"],
      { stdout: stdout.stream, stderr: stderr.stream, env: { FORCE_COLOR: "0" } },
    );
    expect(code).toBe(0);
    const err = stderr.text();
    const out = stdout.text();
    expect(err).toContain(PROGRESS_CLEAR);
    expect(err).not.toMatch(/Finishing/);
    expect(out).not.toContain("Finishing");
    const lastClear = err.lastIndexOf(PROGRESS_CLEAR);
    const afterClear = err.slice(lastClear + PROGRESS_CLEAR.length);
    expect(afterClear).not.toMatch(/Scanning|Discovering files|Finishing/);
    expect(out.indexOf("Findings:")).toBeGreaterThanOrEqual(0);
  });
});

describe("QA4 --quiet", () => {
  it("suppresses banner and progress and stays silent on 0 findings", async () => {
    const dir = tmp("qa4-quiet-");
    writeFileSync(join(dir, "README.md"), "app\n");
    const stdout = mem();
    const stderr = mockTty();
    const code = await runCli(["--path", dir, "--quiet", "--no-write", "--fail-on", "none"], {
      stdout: stdout.stream,
      stderr: stderr.stream,
      env: { FORCE_COLOR: "0" },
    });
    expect(code).toBe(0);
    expect(stdout.text().trim()).toBe("");
    expect(stderr.text()).not.toMatch(/Ondelan Scan v/);
    expect(stderr.text()).not.toContain("Discovering files...");
    expect(stderr.text()).not.toContain("\r");
  });

  it("prints findings without banner or progress when there are hits", async () => {
    const dir = tmp("qa4-hits-");
    writeFileSync(join(dir, "f.tsx"), `"use client";\nexport const OPENAI_API_KEY = "${FAKE_OPENAI}";\n`);
    const stdout = mem();
    const stderr = mockTty();
    const code = await runCli(["--path", dir, "-q", "--no-write"], {
      stdout: stdout.stream,
      stderr: stderr.stream,
      env: { FORCE_COLOR: "0" },
    });
    expect(code).toBeGreaterThan(0);
    expect(stdout.text()).toMatch(/Findings:/);
    expect(stderr.text()).not.toMatch(/Ondelan Scan v/);
    expect(stderr.text()).not.toContain("Discovering files...");
  });
});

describe("QA5 .ondelan gitignore hint", () => {
  it("gitignoreIgnoresOndelan accepts .ondelan, .ondelan/, /.ondelan, /.ondelan/", () => {
    for (const line of [".ondelan", ".ondelan/", "/.ondelan", "/.ondelan/", "**/.ondelan"]) {
      const dir = tmp("qa5-gi-");
      writeFileSync(join(dir, ".gitignore"), `node_modules\n${line}\n`);
      expect(gitignoreIgnoresOndelan(dir), line).toBe(true);
    }
    const missing = tmp("qa5-gi-miss-");
    writeFileSync(join(missing, "README.md"), "x\n");
    expect(gitignoreIgnoresOndelan(missing)).toBe(false);
    const other = tmp("qa5-gi-other-");
    writeFileSync(join(other, ".gitignore"), "node_modules/\n.env\n");
    expect(gitignoreIgnoresOndelan(other)).toBe(false);
  });

  it("does not print the hint when .ondelan/ is already in .gitignore", async () => {
    const dir = tmp("qa5-hint-yes-");
    writeFileSync(join(dir, "README.md"), "app\n");
    writeFileSync(join(dir, ".gitignore"), ".ondelan/\n");
    const stderr = mem();
    await runCli(["--path", dir, "--fail-on", "none"], {
      stdout: mem().stream,
      stderr: stderr.stream,
      env: { FORCE_COLOR: "0", CI: "1" },
    });
    expect(stderr.text()).not.toMatch(/Add \.ondelan\/ to \.gitignore/);
  });

  it("prints the hint when .ondelan/ is not ignored", async () => {
    const dir = tmp("qa5-hint-no-");
    writeFileSync(join(dir, "README.md"), "app\n");
    const stderr = mem();
    await runCli(["--path", dir, "--fail-on", "none"], {
      stdout: mem().stream,
      stderr: stderr.stream,
      env: { FORCE_COLOR: "0", CI: "1" },
    });
    expect(stderr.text()).toMatch(/Add \.ondelan\/ to \.gitignore/);
  });
});

describe("QA6 evidence line offsets", () => {
  it("verify_jwt points at verify_jwt = false, not the [functions.*] header", async () => {
    const findings = (
      await runScan(baseOpts(fixture("edge-verify-jwt", "vulnerable"), { noWrite: true, only: ["edge-verify-jwt"] }))
    ).report.findings.filter((f) => f.ruleId === "verify-jwt-false");
    expect(findings.length).toBeGreaterThan(0);
    expect(findings[0]?.evidence).toBe("supabase/config.toml:2");
  });

  it("Stripe webhook points at the POST handler, not import Stripe", async () => {
    const findings = (
      await runScan(
        baseOpts(fixture("stripe-webhook-signature", "vulnerable"), {
          noWrite: true,
          only: ["stripe-webhook-signature"],
        }),
      )
    ).report.findings.filter((f) => f.checkId === "stripe-webhook-signature");
    expect(findings.length).toBeGreaterThan(0);
    expect(findings[0]?.evidence).toBe("app/api/webhooks/stripe/route.ts:6");
  });

  it("RLS policy points at USING / WITH CHECK, not CREATE POLICY", async () => {
    const findings = (
      await runScan(
        baseOpts(fixture("supabase-policy-too-broad", "vulnerable"), {
          noWrite: true,
          only: ["supabase-policy-too-broad"],
        }),
      )
    ).report.findings.filter((f) => f.checkId === "supabase-policy-too-broad");
    const read = findings.find((f) => /open_read/.test(f.title));
    const write = findings.find((f) => /open_write/.test(f.title));
    expect(read?.evidence).toBe("supabase/migrations/001.sql:5");
    expect(write?.evidence).toBe("supabase/migrations/001.sql:8");
  });
});

describe("QA7 git-history HEAD skip and SARIF slopsquat anchoring", () => {
  it("does not re-alert a secret that is still present in HEAD", async () => {
    const dir = tmp("qa7-head-");
    gitInit(dir);
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(join(dir, "src/keys.ts"), `export const k = "${FAKE_OPENAI}";\n`);
    gitCommit(dir, "leak");
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["secrets-git-history"] }));
    expect(result.report.findings.filter((f) => f.checkId === "secrets-git-history")).toHaveLength(0);
  });

  it("SARIF slopsquat results include package.json path and line", async () => {
    const result = await runScan(
      baseOpts(fixture("slopsquat-packages", "vulnerable"), { format: "sarif", noWrite: true, only: ["slopsquat-packages"] }),
    );
    const finding = result.report.findings.find((f) => f.checkId === "slopsquat-packages");
    expect(finding?.evidence).toBe("package.json:4");
    const doc = JSON.parse(renderSarif(result.report)) as {
      runs: {
        results: {
          locations?: {
            physicalLocation?: {
              artifactLocation?: { uri?: string; uriBaseId?: string };
              region?: { startLine?: number };
            };
          }[];
        }[];
      }[];
    };
    const loc = doc.runs[0]?.results[0]?.locations?.[0]?.physicalLocation;
    expect(loc?.artifactLocation?.uri).toMatch(/package\.json$/);
    expect(loc?.artifactLocation?.uriBaseId).toBe("%SRCROOT%");
    expect(loc?.region?.startLine).toBe(4);
  });
});
