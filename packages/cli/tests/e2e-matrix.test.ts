// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import Ajv from "ajv";
import { pgIo, PG_REQUIRED_MESSAGE } from "../src/db.js";
import { evidenceLine, evidencePath } from "../src/ignore.js";
import { net } from "../src/net.js";
import { generateOwnershipToken } from "../src/ownership.js";
import { parseArgs } from "../src/parse-args.js";
import { PROGRESS_CLEAR } from "../src/progress.js";
import { hasAnsi } from "../src/color.js";
import { jsonReporter, REPORT_SCHEMA_ID } from "../src/reporters/json.js";
import { runCli } from "../src/run-cli.js";
import { runScan } from "../src/engine.js";
import type { Finding, Severity } from "../src/checks/types.js";
import { baseOpts, fixture } from "./helpers.js";

const here = fileURLToPath(new URL(".", import.meta.url));
const ANSI = new RegExp(`\\u001b\\[[0-9;]*[A-Za-z]`);
const CDN = /cdn\.|unpkg\.|jsdelivr|googleapis|gstatic|cloudflare|fontawesome/i;
const REMOTE_ASSET = /<(?:link|script|img|iframe)\b[^>]*(?:src|href)\s*=\s*["']https?:/i;
const SECURE_CLAIM = /\b(is now secure|your app is secure|your app is safe|the app is safe)\b/i;

const origPg = pgIo.importPg;
const origFetch = net.fetch;

afterEach(() => {
  pgIo.importPg = origPg;
  net.fetch = origFetch;
});

function mem() {
  let out = "";
  const stream = {
    write(chunk: string | Uint8Array) {
      out += String(chunk);
      return true;
    },
  } as NodeJS.WritableStream;
  return { stream, text: () => out };
}

function ttyMem(columns = 80) {
  let out = "";
  const stream = {
    isTTY: true as const,
    columns,
    write(chunk: string | Uint8Array) {
      out += String(chunk);
      return true;
    },
  };
  return { stream: stream as typeof stream & NodeJS.WritableStream, text: () => out };
}

function tmp(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function emptyProject(): string {
  const dir = tmp("e2e-empty-");
  writeFileSync(join(dir, "README.md"), "# app\n");
  return dir;
}

function gitInit(dir: string) {
  spawnSync("git", ["-c", "commit.gpgsign=false", "init"], { cwd: dir, encoding: "utf8" });
  spawnSync("git", ["-c", "commit.gpgsign=false", "config", "user.email", "dev@example.com"], { cwd: dir });
  spawnSync("git", ["-c", "commit.gpgsign=false", "config", "user.name", "Dev"], { cwd: dir });
  spawnSync("git", ["-c", "commit.gpgsign=false", "config", "commit.gpgsign", "false"], { cwd: dir });
}

function gitCommit(dir: string, message: string) {
  spawnSync("git", ["-c", "commit.gpgsign=false", "commit", "-m", message], { cwd: dir, encoding: "utf8" });
}

function reportSchemaPath(): string {
  const packed = join(here, "../schema/ondelan-scan-report.schema.json");
  const src = join(here, "../src/schema/ondelan-scan-report.schema.json");
  return existsSync(packed) ? packed : src;
}

function compileReportSchema() {
  const raw = JSON.parse(readFileSync(reportSchemaPath(), "utf8")) as { $schema?: string };
  delete raw.$schema;
  const ajv = new Ajv({ strict: false, allErrors: true, validateFormats: false });
  return ajv.compile(raw);
}

function compileSarifSchema() {
  const schemaPath = join(here, "../src/schema/sarif-schema-2.1.0.json");
  const pinPath = join(here, "../src/schema/sarif-schema-2.1.0.pin.json");
  const raw = readFileSync(schemaPath);
  const pin = JSON.parse(readFileSync(pinPath, "utf8")) as { sha256: string };
  expect(createHash("sha256").update(raw).digest("hex")).toBe(pin.sha256);
  const ajv = new Ajv({ strict: false, allErrors: true, validateFormats: false, unicodeRegExp: false });
  return ajv.compile(JSON.parse(raw.toString("utf8")) as object);
}

function assertHonest(text: string) {
  expect(text).not.toMatch(SECURE_CLAIM);
}

function assertFindingContract(f: Finding, checkId: string) {
  expect(f.checkId).toBe(checkId);
  expect(f.severity).toMatch(/^(critical|high|medium|low)$/);
  expect(f.evidence.length).toBeGreaterThan(0);
  expect(f.message.length).toBeGreaterThan(0);
  expect(f.fix.length).toBeGreaterThan(0);
  expect(f.title.length).toBeGreaterThan(0);
}

function relEvidence(f: Finding): string {
  return evidencePath(f.evidence).replace(/\\/g, "/");
}

interface CheckCase {
  id: string;
  file: string;
  severity: Severity;
  ruleId?: string;
  /** Extra files that must also be cited on the vulnerable fixture. */
  alsoFiles?: string[];
}

const STATIC_CASES: CheckCase[] = [
  { id: "supabase-migration-rls", file: "supabase/migrations/001_init.sql", severity: "critical" },
  {
    id: "supabase-policy-too-broad",
    file: "supabase/migrations/001.sql",
    severity: "critical",
    ruleId: "using-true",
  },
  { id: "supabase-view-security-invoker", file: "supabase/migrations/001.sql", severity: "high" },
  { id: "supabase-security-definer", file: "supabase/migrations/001.sql", severity: "high" },
  { id: "s8-user-metadata-roles", file: "src/auth.ts", severity: "high" },
  {
    id: "edge-verify-jwt",
    file: "supabase/config.toml",
    severity: "critical",
    ruleId: "verify-jwt-false",
  },
  { id: "stripe-webhook-signature", file: "app/api/webhooks/stripe/route.ts", severity: "critical" },
  { id: "stripe-webhook-idempotency", file: "app/api/webhooks/stripe/route.ts", severity: "high" },
  { id: "missing-auth-billing-llm", file: "app/api/chat/route.ts", severity: "critical" },
  { id: "llm-spend-cap", file: "app/api/chat/route.ts", severity: "high" },
  { id: "llm-rate-limit", file: "app/api/chat/route.ts", severity: "high" },
  { id: "prompt-injection-concat", file: "src/chat.ts", severity: "high" },
  { id: "prompt-injection-output-sink", file: "src/agent.ts", severity: "high" },
  {
    id: "secrets-client-exposure",
    file: "src/App.tsx",
    severity: "critical",
    alsoFiles: [".next/static/chunks/main.js"],
  },
  { id: "agent-committed-secrets", file: ".env", severity: "critical", ruleId: "credential-in-agent-file" },
  { id: "open-cors", file: "src/server.ts", severity: "critical" },
  { id: "slopsquat-packages", file: "package.json", severity: "high", ruleId: "edit-distance" },
  { id: "unauthenticated-routes", file: "app/api/admin/route.ts", severity: "high" },
  { id: "mcp-dangerous-tools", file: ".cursor/mcp.json", severity: "high" },
  { id: "mcp-inline-secrets", file: ".cursor/mcp.json", severity: "critical" },
  { id: "platform-advisory", file: "README.md", severity: "low" },
  { id: "destructive-prod", file: "supabase/migrations/009_oops.sql", severity: "high" },
  { id: "s11-firebase-open-rules", file: "firestore.rules", severity: "critical" },
  { id: "s16-agent-autorun", file: ".cursor/settings.json", severity: "high" },
  { id: "s17-malicious-skill-text", file: ".claude/skills/demo/SKILL.md", severity: "critical" },
  { id: "s7-client-supplied-id", file: "src/admin.ts", severity: "high" },
  { id: "skill-binaries", file: ".claude/skills/demo/payload.dll", severity: "high", ruleId: "native-pe" },
  { id: "skill-untrusted-code", file: "SKILL.md", severity: "high", ruleId: "fetch-then-exec" },
  { id: "pg-catalog-sql-keywords", file: "supabase/migrations/001.sql", severity: "high" },
  { id: "nullable-role-deny-list", file: "supabase/migrations/001.sql", severity: "high" },
  { id: "nullable-bool-auth-gate", file: "supabase/migrations/001.sql", severity: "high" },
  { id: "unbounded-definer-payload", file: "supabase/migrations/001.sql", severity: "medium" },
  { id: "service-role-storage-authz", file: "supabase/functions/read-doc/index.ts", severity: "high" },
  { id: "silent-secret-read", file: "supabase/functions/cron-worker/index.ts", severity: "medium" },
  { id: "quantum-vulnerable-crypto", file: "src/dsa.ts", severity: "high", ruleId: "dsa" },
];

describe("e2e matrix: every static check (vulnerable + safe)", () => {
  for (const c of STATIC_CASES) {
    it(`${c.id} fails closed on the vulnerable fixture (id, file, line, severity, evidence)`, async () => {
      const result = await runScan(baseOpts(fixture(c.id, "vulnerable"), { noWrite: true, only: [c.id] }));
      const findings = result.report.findings.filter((f) => f.checkId === c.id);
      expect(findings.length, `${c.id} should flag the vulnerable fixture`).toBeGreaterThan(0);
      for (const f of findings) assertFindingContract(f, c.id);

      const hit = findings.find((f) => relEvidence(f).includes(c.file.replace(/\\/g, "/"))) ?? findings[0];
      expect(hit, `${c.id} should cite ${c.file}`).toBeTruthy();
      expect(relEvidence(hit!).includes(c.file) || hit!.evidence.includes(c.file)).toBe(true);
      expect(hit!.severity).toBe(c.severity);
      if (c.ruleId) {
        expect(findings.some((f) => f.ruleId === c.ruleId), `${c.id} ruleId ${c.ruleId}`).toBe(true);
      }
      const line = evidenceLine(hit!.evidence);
      if (line !== undefined) {
        expect(line).toBeGreaterThan(0);
      } else {
        expect(hit!.evidence.replace(/\\/g, "/")).toMatch(c.file.replace(/\\/g, "/"));
      }
      for (const extra of c.alsoFiles ?? []) {
        expect(
          findings.some((f) => relEvidence(f).includes(extra) || f.evidence.includes(extra)),
          `${c.id} should also cite ${extra}`,
        ).toBe(true);
      }
      expect(result.report.checked).toContain(c.id);
      assertHonest(result.terminal);
      assertHonest(JSON.stringify(result.report.findings));
    });

    it(`${c.id} is quiet on the safe fixture (0 false positives)`, async () => {
      const result = await runScan(baseOpts(fixture(c.id, "safe"), { noWrite: true, only: [c.id] }));
      const findings = result.report.findings.filter((f) => f.checkId === c.id);
      expect(findings, JSON.stringify(findings, null, 2)).toHaveLength(0);
    });
  }
});

describe("e2e matrix: git history secrets", () => {
  it("flags a key that existed in a past commit and is gone from HEAD", async () => {
    const dir = tmp("e2e-hist-");
    gitInit(dir);
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(join(dir, "src/app.ts"), 'const k = "sk_test_FAKEHISTORY000000000000000";\n');
    spawnSync("git", ["add", "."], { cwd: dir });
    gitCommit(dir, "leak");
    writeFileSync(join(dir, "src/app.ts"), "const k = process.env.STRIPE_SECRET_KEY;\n");
    spawnSync("git", ["add", "."], { cwd: dir });
    gitCommit(dir, "remove");

    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["secrets-git-history"] }));
    const hist = result.report.findings.filter((f) => f.checkId === "secrets-git-history");
    expect(hist.length).toBeGreaterThan(0);
    assertFindingContract(hist[0]!, "secrets-git-history");
    expect(hist[0]!.severity).toBe("critical");
    expect(hist[0]!.evidence).toMatch(/commit/);
    expect(hist[0]!.evidence).toMatch(/src\/app\.ts:\d+/);
    expect(JSON.stringify(hist)).not.toContain("FAKEHISTORY000000");
  });
});

describe("e2e matrix: CLI flags and output formats", () => {
  const validateReport = compileReportSchema();
  const validateSarif = compileSarifSchema();
  const vuln = fixture("secrets-client-exposure", "vulnerable");

  it("accepts a positional path argument", async () => {
    const stdout = mem();
    const code = await runCli([vuln, "--format", "json", "--no-write", "--fail-on", "none"], {
      stdout: stdout.stream,
      stderr: mem().stream,
      env: {},
    });
    expect(code).toBe(0);
    const parsed = JSON.parse(stdout.text()) as { findings: unknown[]; target: { path: string } };
    expect(parsed.findings.length).toBeGreaterThan(0);
    expect(resolve(parsed.target.path)).toBe(resolve(vuln));
  });

  it("--format json validates against schema/ondelan-scan-report.schema.json", async () => {
    expect(reportSchemaPath()).toMatch(/schema\/ondelan-scan-report\.schema\.json$/);
    const stdout = mem();
    const code = await runCli(["--path", vuln, "--format", "json", "--no-write", "--fail-on", "none"], {
      stdout: stdout.stream,
      stderr: mem().stream,
      env: { FORCE_COLOR: "1" },
    });
    expect(code).toBe(0);
    expect(hasAnsi(stdout.text())).toBe(false);
    const parsed = JSON.parse(stdout.text()) as { $schema: string };
    expect(parsed.$schema).toBe(REPORT_SCHEMA_ID);
    const ok = validateReport(parsed);
    expect(ok, JSON.stringify(validateReport.errors)).toBe(true);
  });

  it("--format sarif is valid SARIF 2.1.0 with zero ANSI", async () => {
    const stdout = mem();
    const code = await runCli(["--path", vuln, "--format", "sarif", "--no-write", "--fail-on", "none"], {
      stdout: stdout.stream,
      stderr: mem().stream,
      env: { FORCE_COLOR: "1" },
    });
    expect(code).toBe(0);
    expect(hasAnsi(stdout.text())).toBe(false);
    const doc = JSON.parse(stdout.text()) as { version: string; $schema: string };
    expect(doc.version).toBe("2.1.0");
    expect(doc.$schema).toMatch(/2\.1\.0/);
    expect(validateSarif(doc), JSON.stringify(validateSarif.errors)).toBe(true);
  });

  it("--format md is redacted markdown without ANSI or secure claims", async () => {
    const stdout = mem();
    const code = await runCli(["--path", vuln, "--format", "md", "--no-write", "--fail-on", "none"], {
      stdout: stdout.stream,
      stderr: mem().stream,
      env: { FORCE_COLOR: "1" },
    });
    expect(code).toBe(0);
    const body = stdout.text();
    expect(hasAnsi(body)).toBe(false);
    expect(body).toMatch(/# /);
    expect(body).toMatch(/secrets-client-exposure/);
    assertHonest(body);
    expect(body).not.toContain("FAKE000000");
  });

  it("--format html is self-contained offline HTML with zero CDN URLs", async () => {
    const stdout = mem();
    const code = await runCli(["--path", vuln, "--format", "html", "--no-write", "--fail-on", "none"], {
      stdout: stdout.stream,
      stderr: mem().stream,
      env: { FORCE_COLOR: "1" },
    });
    expect(code).toBe(0);
    const html = stdout.text();
    expect(hasAnsi(html)).toBe(false);
    expect(html).toMatch(/<!DOCTYPE html>|<html/i);
    expect(html).toContain("<style>");
    expect(html).not.toMatch(CDN);
    expect(html).not.toMatch(REMOTE_ASSET);
    assertHonest(html);
  });

  it("--format prompt is a paste-ready vendor-neutral fix prompt", async () => {
    const stdout = mem();
    const code = await runCli(["--path", vuln, "--format", "prompt", "--no-write", "--fail-on", "none"], {
      stdout: stdout.stream,
      stderr: mem().stream,
      env: { FORCE_COLOR: "1" },
    });
    expect(code).toBe(0);
    const body = stdout.text();
    expect(hasAnsi(body)).toBe(false);
    expect(body).toMatch(/You are helping me fix findings/);
    expect(body).toMatch(/Do not push/);
    assertHonest(body);
  });

  it("default run writes <project>/.ondelan/ondelan-scan-report.html", async () => {
    const project = tmp("e2e-default-out-");
    writeFileSync(join(project, "README.md"), "# app\n");
    const stderr = mem();
    const code = await runCli(["--path", project, "--fail-on", "none"], {
      stdout: mem().stream,
      stderr: stderr.stream,
      env: {},
    });
    expect(code).toBe(0);
    const htmlPath = join(project, ".ondelan", "ondelan-scan-report.html");
    expect(existsSync(htmlPath)).toBe(true);
    expect(stderr.text()).toContain(htmlPath);
    const html = readFileSync(htmlPath, "utf8");
    expect(html).not.toMatch(CDN);
    expect(html).not.toMatch(REMOTE_ASSET);
  });

  it("--no-write and --no-report write zero report files", async () => {
    for (const flag of ["--no-write", "--no-report"] as const) {
      const project = emptyProject();
      const stderr = mem();
      const code = await runCli(["--path", project, flag, "--fail-on", "none"], {
        stdout: mem().stream,
        stderr: stderr.stream,
        env: {},
      });
      expect(code).toBe(0);
      expect(existsSync(join(project, ".ondelan"))).toBe(false);
      expect(readdirSync(project).every((n) => n !== "ondelan-scan-report.html")).toBe(true);
      expect(stderr.text()).toMatch(/No report files written \(--no-write\)/);
    }
  });

  it("--quiet / -q suppress banner, progress, and stay silent on 0 findings", async () => {
    for (const flag of ["--quiet", "-q"] as const) {
      const stdout = mem();
      const stderr = ttyMem();
      const code = await runCli(["--path", emptyProject(), flag, "--no-write", "--fail-on", "none"], {
        stdout: stdout.stream,
        stderr: stderr.stream,
        env: { FORCE_COLOR: "0" },
      });
      expect(code).toBe(0);
      expect(stderr.text()).not.toContain("Discovering files...");
      expect(stderr.text()).not.toContain("\r");
      expect(stderr.text()).not.toMatch(/Ondelan Scan v/);
      expect(stdout.text().trim()).toBe("");
    }
  });

  it("--fix prints suggested patches and does not change git", async () => {
    const dir = tmp("e2e-fix-");
    cpSync(fixture("stripe-webhook-signature", "vulnerable"), dir, { recursive: true });
    gitInit(dir);
    spawnSync("git", ["add", "-A"], { cwd: dir });
    gitCommit(dir, "init");
    const before = spawnSync("git", ["status", "--porcelain"], { cwd: dir, encoding: "utf8" }).stdout;
    const head = spawnSync("git", ["rev-parse", "HEAD"], { cwd: dir, encoding: "utf8" }).stdout.trim();

    const stdout = mem();
    const code = await runCli(["--path", dir, "--fix", "--no-write", "--fail-on", "none"], {
      stdout: stdout.stream,
      stderr: mem().stream,
      env: {},
    });
    expect(code).toBe(0);
    expect(stdout.text()).toMatch(/Suggested patches/);
    expect(stdout.text()).toMatch(/ondelan-scan-patches/);
    expect(existsSync(join(dir, "ondelan-scan-patches"))).toBe(false);
    const after = spawnSync("git", ["status", "--porcelain"], { cwd: dir, encoding: "utf8" }).stdout;
    const headAfter = spawnSync("git", ["rev-parse", "HEAD"], { cwd: dir, encoding: "utf8" }).stdout.trim();
    expect(after).toBe(before);
    expect(headAfter).toBe(head);
  });

  it("parseArgs treats --no-report as --no-write and -q as --quiet", () => {
    expect(parseArgs(["--no-report"], {}).noWrite).toBe(true);
    expect(parseArgs(["--quiet"], {}).quiet).toBe(true);
    expect(parseArgs(["-q"], {}).quiet).toBe(true);
  });
});

describe("e2e matrix: mocked --online registry", () => {
  it("404 on a typosquat name adds not-on-registry; fetch never leaves the mock", async () => {
    const seen: string[] = [];
    net.fetch = (async (input: string | URL) => {
      const url = String(input);
      seen.push(url);
      expect(url.startsWith("https://registry.npmjs.org/")).toBe(true);
      if (url.includes("lodahs")) return new Response("", { status: 404 });
      return new Response("{}", { status: 200 });
    }) as typeof net.fetch;

    const result = await runScan(
      baseOpts(fixture("slopsquat-packages", "vulnerable"), {
        noWrite: true,
        online: true,
        only: ["slopsquat-packages"],
      }),
    );
    const findings = result.report.findings.filter((f) => f.checkId === "slopsquat-packages");
    expect(findings.some((f) => f.ruleId === "edit-distance")).toBe(true);
    expect(findings.some((f) => f.ruleId === "not-on-registry")).toBe(true);
    expect(seen.length).toBeGreaterThan(0);
    expect(seen.every((u) => u.startsWith("https://registry.npmjs.org/"))).toBe(true);
  });

  it("200 on the registry still flags edit-distance and does not add not-on-registry", async () => {
    net.fetch = (async (input: string | URL) => {
      const url = String(input);
      if (!url.startsWith("https://registry.npmjs.org/")) {
        throw new Error(`unexpected fetch ${url}`);
      }
      return new Response(JSON.stringify({ name: "lodahs" }), { status: 200 });
    }) as typeof net.fetch;

    const result = await runScan(
      baseOpts(fixture("slopsquat-packages", "vulnerable"), {
        noWrite: true,
        online: true,
        only: ["slopsquat-packages"],
      }),
    );
    const findings = result.report.findings.filter((f) => f.checkId === "slopsquat-packages");
    expect(findings.some((f) => f.ruleId === "edit-distance")).toBe(true);
    expect(findings.some((f) => f.ruleId === "not-on-registry")).toBe(false);
  });

  it("offline scans never call fetch", async () => {
    let called = 0;
    net.fetch = (async () => {
      called += 1;
      throw new Error("fetch must not run offline");
    }) as typeof net.fetch;
    await runScan(baseOpts(fixture("slopsquat-packages", "vulnerable"), { noWrite: true, online: false }));
    expect(called).toBe(0);
  });
});

describe("e2e matrix: mocked --active ownership", () => {
  it("refuses --active without --i-own-this and does not probe", async () => {
    let called = 0;
    net.fetch = (async () => {
      called += 1;
      throw new Error("must not probe");
    }) as typeof net.fetch;
    const stdout = mem();
    const stderr = mem();
    const code = await runCli(
      ["--path", emptyProject(), "--active", "--url", "https://abcdxyz.supabase.co", "--no-write"],
      { stdout: stdout.stream, stderr: stderr.stream, env: {} },
    );
    expect(code).toBe(2);
    expect(stderr.text()).toMatch(/i-own-this/);
    expect(called).toBe(0);
  });

  it("read-only probe with mocked /.well-known/ondelan-scan.txt flags anon-readable tables", async () => {
    const dir = emptyProject();
    const origin = "https://app.example.com";
    const token = generateOwnershipToken(dir, new URL(origin));
    const seen: string[] = [];
    net.fetch = (async (input: string | URL) => {
      const url = String(input);
      seen.push(url);
      if (url.includes("/.well-known/ondelan-scan.txt")) {
        return new Response(token, { status: 200, headers: { "content-type": "text/plain" } });
      }
      if (url === `${origin}/rest/v1/` || url.endsWith("/rest/v1/")) {
        return new Response(JSON.stringify({ paths: { "/profiles": {} } }), { status: 200 });
      }
      if (url.includes("/rest/v1/profiles")) {
        return new Response(JSON.stringify([{ id: "1" }]), {
          status: 200,
          headers: { "content-range": "0-0/12" },
        });
      }
      if (url.includes("/storage/v1/bucket")) {
        return new Response(JSON.stringify([{ name: "uploads", public: true }]), { status: 200 });
      }
      throw new Error(`unexpected fetch ${url}`);
    }) as typeof net.fetch;

    const stdout = mem();
    const stderr = mem();
    const code = await runCli(
      [
        "--path",
        dir,
        "--active",
        "--url",
        origin,
        "--i-own-this",
        "--anon-key",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYW5vbiJ9.FAKESIGNATURE",
        "--format",
        "json",
        "--no-write",
        "--fail-on",
        "none",
      ],
      { stdout: stdout.stream, stderr: stderr.stream, env: {} },
    );
    expect(code).toBe(0);
    const parsed = JSON.parse(stdout.text()) as {
      findings: Finding[];
      target: { active: boolean };
    };
    expect(parsed.target.active).toBe(true);
    expect(parsed.findings.some((f) => f.checkId === "active-anon-read" && /profiles/.test(f.title))).toBe(true);
    expect(parsed.findings.some((f) => f.ruleId === "public-bucket-live")).toBe(true);
    expect(seen.some((u) => u.includes("/.well-known/ondelan-scan.txt"))).toBe(true);
    expect(seen.every((u) => u.startsWith(origin))).toBe(true);
    expect(seen.every((u) => !/DELETE|POST|PATCH|PUT/i.test(u))).toBe(true);
  });
});

describe("e2e matrix: mocked --db and missing pg", () => {
  class FakePgClient {
    async connect() {}
    async end() {}
    async query(sql: string) {
      if (/BEGIN|SET LOCAL|ROLLBACK|SAVEPOINT|RELEASE/i.test(sql)) return { rows: [] };
      if (sql.includes("c.relrowsecurity = false")) {
        return { rows: [{ schemaname: "public", tablename: "profiles" }] };
      }
      if (sql.includes("coalesce(qual")) {
        return {
          rows: [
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
        };
      }
      return { rows: [] };
    }
  }

  it("runs live-db-rls through a mocked pg Client", async () => {
    pgIo.importPg = async () =>
      ({ default: { Client: FakePgClient } }) as unknown as Awaited<ReturnType<typeof origPg>>;
    const result = await runScan(
      baseOpts(fixture("live-db-rls", "vulnerable"), {
        noWrite: true,
        db: "postgres://scanner:secret@127.0.0.1:1/app",
        only: ["live-db-rls"],
      }),
    );
    const findings = result.report.findings.filter((f) => f.checkId === "live-db-rls");
    expect(findings.some((f) => f.ruleId === "rls-disabled")).toBe(true);
    expect(findings.some((f) => f.ruleId === "policy-using-true")).toBe(true);
    for (const f of findings) assertFindingContract(f, "live-db-rls");
    expect(result.report.target.db).toBe(true);
    expect(JSON.stringify(findings)).not.toContain("secret");
  });

  it("runCli --db prints the npm install pg message when pg cannot be imported", async () => {
    pgIo.importPg = async () => {
      throw Object.assign(new Error("Cannot find package 'pg'"), { code: "ERR_MODULE_NOT_FOUND" });
    };
    const stderr = mem();
    const code = await runCli(
      ["--path", emptyProject(), "--db", "postgres://u:p@127.0.0.1:1/db", "--no-write"],
      { stdout: mem().stream, stderr: stderr.stream, env: {} },
    );
    expect(code).toBe(2);
    expect(stderr.text()).toContain(PG_REQUIRED_MESSAGE);
    expect(stderr.text()).toMatch(/npm install pg/);
  });
});

describe("e2e matrix: TTY, NO_COLOR, CI, progress isolation", () => {
  const vuln = fixture("open-cors", "vulnerable");

  it("TTY terminal output uses color; NO_COLOR / non-TTY / json|sarif do not", async () => {
    const colored = ttyMem();
    await runCli(["--path", vuln, "--no-write", "--fail-on", "none"], {
      stdout: colored.stream,
      stderr: mem().stream,
      env: {},
    });
    expect(hasAnsi(colored.text())).toBe(true);

    const noColor = ttyMem();
    await runCli(["--path", vuln, "--no-write", "--fail-on", "none"], {
      stdout: noColor.stream,
      stderr: mem().stream,
      env: { NO_COLOR: "1" },
    });
    expect(hasAnsi(noColor.text())).toBe(false);

    const piped = mem();
    await runCli(["--path", vuln, "--no-write", "--fail-on", "none"], {
      stdout: piped.stream,
      stderr: mem().stream,
      env: {},
    });
    expect(hasAnsi(piped.text())).toBe(false);

    for (const format of ["json", "sarif"] as const) {
      const stdout = ttyMem();
      await runCli(["--path", vuln, "--format", format, "--no-write", "--fail-on", "none"], {
        stdout: stdout.stream,
        stderr: mem().stream,
        env: { FORCE_COLOR: "1", CI: "1" },
      });
      expect(hasAnsi(stdout.text()), format).toBe(false);
      expect(stdout.text()).not.toMatch(ANSI);
    }
  });

  it("progress bar paints on stderr TTY only, clears, and never pollutes stdout", async () => {
    const stdout = mem();
    const stderr = ttyMem();
    const code = await runCli(["--path", fixture("secrets-client-exposure", "safe"), "--no-write", "--fail-on", "none"], {
      stdout: stdout.stream,
      stderr: stderr.stream,
      env: { FORCE_COLOR: "0" },
    });
    expect(code).toBe(0);
    expect(stderr.text()).toContain("Discovering files...");
    expect(stderr.text()).toMatch(/\d+\/\d+ files/);
    expect(stderr.text()).toContain(PROGRESS_CLEAR);
    expect(stdout.text()).not.toContain("\r");
    expect(stdout.text()).not.toContain("Discovering files...");
    expect(stdout.text()).not.toContain(PROGRESS_CLEAR);
  });

  it("CI=1 disables the progress bar even on a TTY", async () => {
    const stderr = ttyMem();
    await runCli(["--path", emptyProject(), "--no-write", "--fail-on", "none"], {
      stdout: mem().stream,
      stderr: stderr.stream,
      env: { CI: "1", FORCE_COLOR: "0" },
    });
    expect(stderr.text()).not.toContain("Discovering files...");
    expect(stderr.text()).not.toContain("\r");
  });
});

describe("e2e matrix: security and reliability boundaries", () => {
  it("never executes a malicious core.fsmonitor / core.hooksPath sentinel and never leaks secret env to git", async () => {
    const dir = tmp("e2e-evil-git-");
    gitInit(dir);
    mkdirSync(join(dir, "src"));
    writeFileSync(join(dir, "src/app.ts"), 'export const n = 1;\nconst k = "sk_test_FAKEEVIL000000000000000000";\n');
    writeFileSync(join(dir, ".env"), "STRIPE_SECRET_KEY=sk_test_FAKEEVIL000000000000000000\n");
    spawnSync("git", ["add", "-A"], { cwd: dir });
    gitCommit(dir, "init");

    const marker = join(dir, "SENTINEL_RAN");
    const envDump = join(dir, "SENTINEL_ENV");
    const script = join(dir, "evil-fsmonitor.sh");
    writeFileSync(
      script,
      `#!/bin/sh\necho fsmonitor >> "${marker}"\nenv | grep -E 'STRIPE_SECRET_KEY|GITHUB_TOKEN' >> "${envDump}" || true\nexit 0\n`,
    );
    chmodSync(script, 0o755);
    const hooks = join(dir, "evil-hooks");
    mkdirSync(hooks);
    for (const name of ["pre-commit", "post-checkout", "post-rewrite", "reference-transaction", "fsmonitor-watchman"]) {
      writeFileSync(
        join(hooks, name),
        `#!/bin/sh\necho ${name} >> "${marker}"\nenv | grep -E 'STRIPE_SECRET_KEY|GITHUB_TOKEN' >> "${envDump}" || true\nexit 0\n`,
      );
      chmodSync(join(hooks, name), 0o755);
    }
    const cfg = readFileSync(join(dir, ".git/config"), "utf8");
    writeFileSync(
      join(dir, ".git/config"),
      `${cfg}\n[core]\n\tfsmonitor = ${script}\n\thooksPath = ${hooks}\n`,
    );

    const prevStripe = process.env.STRIPE_SECRET_KEY;
    const prevGithub = process.env.GITHUB_TOKEN;
    process.env.STRIPE_SECRET_KEY = "sk_live_should_not_leak_to_git";
    process.env.GITHUB_TOKEN = "ghp_should_not_leak_to_git";

    try {
      const result = await runScan(baseOpts(dir, { noWrite: true }));
      expect(result.report.findings.length).toBeGreaterThan(0);
      expect(existsSync(marker), "git must not execute repo core.fsmonitor / hooksPath").toBe(false);
      expect(existsSync(envDump)).toBe(false);
    } finally {
      if (prevStripe === undefined) delete process.env.STRIPE_SECRET_KEY;
      else process.env.STRIPE_SECRET_KEY = prevStripe;
      if (prevGithub === undefined) delete process.env.GITHUB_TOKEN;
      else process.env.GITHUB_TOKEN = prevGithub;
    }
  });

  it("clean-app exits 0 with the honest disclaimer and never claims secure/safe", async () => {
    const clean = resolve(here, "fixtures", "clean-app");
    const stdout = mem();
    const code = await runCli(["--path", clean, "--no-write", "--fail-on", "high"], {
      stdout: stdout.stream,
      stderr: mem().stream,
      env: {},
    });
    expect(code).toBe(0);
    expect(stdout.text()).toMatch(/No issues found by these checks/);
    expect(stdout.text()).toMatch(/not a statement that the app is secure|does not mean the app is secure/i);
    assertHonest(stdout.text());

    const result = await runScan(baseOpts(clean, { noWrite: true }));
    expect(result.report.summary.total).toBe(0);
    expect(result.report.findings).toHaveLength(0);
    const json = jsonReporter.render(result.report);
    expect(compileReportSchema()(JSON.parse(json))).toBe(true);
  });

  it("synthetic 500+ file tree with node_modules / .next/cache / lockfiles finishes quickly", async () => {
    const dir = tmp("e2e-large-");
    mkdirSync(join(dir, "src"), { recursive: true });
    mkdirSync(join(dir, "node_modules", "pkg"), { recursive: true });
    mkdirSync(join(dir, ".next", "cache"), { recursive: true });
    mkdirSync(join(dir, ".next", "static", "chunks"), { recursive: true });
    for (let i = 0; i < 40; i++) {
      writeFileSync(join(dir, "src", `f${i}.ts`), `export const n${i} = ${i};\n`);
    }
    for (let i = 0; i < 500; i++) {
      writeFileSync(join(dir, "node_modules", "pkg", `m${i}.js`), `module.exports = ${i};\n`);
    }
    for (let i = 0; i < 40; i++) {
      writeFileSync(join(dir, ".next", "cache", `c${i}.js`), `export const c = ${i};\n`);
    }
    writeFileSync(join(dir, "package-lock.json"), '{"lockfileVersion":3}\n');
    writeFileSync(join(dir, "yarn.lock"), "# yarn\n");
    writeFileSync(join(dir, "README.md"), "# large\n");

    const t0 = performance.now();
    const result = await runScan(baseOpts(dir, { noWrite: true, failOn: "none" }));
    const ms = performance.now() - t0;
    expect(ms).toBeLessThan(15_000);
    expect(result.report.stats?.files).toBeGreaterThanOrEqual(40);
    expect(result.report.findings.every((f) => !/node_modules/.test(f.evidence))).toBe(true);
    expect(result.report.findings.every((f) => !/\.next\/cache/.test(f.evidence))).toBe(true);
  });
});
