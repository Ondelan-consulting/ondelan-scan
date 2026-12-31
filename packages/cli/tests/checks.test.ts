import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { loadChecks } from "../src/checks/loader.js";
import { runScan } from "../src/engine.js";
import { baseOpts, fixture, scanCheck } from "./helpers.js";

const STATIC_IDS = [
  "secrets-client-exposure",
  "stripe-webhook-signature",
  "stripe-webhook-idempotency",
  "llm-rate-limit",
  "llm-spend-cap",
  "supabase-migration-rls",
  "supabase-policy-too-broad",
  "supabase-view-security-invoker",
  "supabase-security-definer",
  "prompt-injection-concat",
  "prompt-injection-output-sink",
  "mcp-dangerous-tools",
  "mcp-inline-secrets",
  "unauthenticated-routes",
  "missing-auth-billing-llm",
  "open-cors",
  "agent-committed-secrets",
  "edge-verify-jwt",
  "slopsquat-packages",
  "platform-advisory",
  "destructive-prod",
  "s8-user-metadata-roles",
  "s10-storage-public",
  "s11-firebase-open-rules",
  "s16-agent-autorun",
  "s17-malicious-skill-text",
  "s7-client-supplied-id",
  "skill-binaries",
  "skill-untrusted-code",
  "nextjs-server-action-auth",
  "ssrf-user-fetch",
  "jwt-unverified",
  "sensitive-route-rate-limit",
  "pg-catalog-sql-keywords",
  "nullable-role-deny-list",
  "nullable-bool-auth-gate",
  "unbounded-definer-payload",
  "service-role-storage-authz",
  "silent-secret-read",
  "quantum-vulnerable-crypto",
] as const;

describe("check loader", () => {
  it("auto-discovers unique check ids", async () => {
    const checks = await loadChecks();
    const ids = checks.map((c) => c.meta.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of STATIC_IDS) {
      expect(ids).toContain(id);
    }
    expect(ids).toContain("live-db-rls");
    expect(ids).toContain("active-anon-read");
    expect(ids).toContain("secrets-git-history");
    for (const c of checks) {
      expect(c.meta.references.length).toBeGreaterThan(0);
      expect(c.meta.modes.length).toBeGreaterThan(0);
    }
  });
});

describe("static checks against fixtures", () => {
  for (const id of STATIC_IDS) {
    it(`${id} flags the vulnerable fixture`, async () => {
      const findings = await scanCheck(id, "vulnerable");
      expect(findings.length, `${id} should flag vulnerable fixture`).toBeGreaterThan(0);
      for (const f of findings) {
        expect(f.evidence.length).toBeGreaterThan(0);
        expect(f.fix.length).toBeGreaterThan(0);
        expect(f.severity).toMatch(/critical|high|medium|low/);
      }
    });

    it(`${id} is quiet on the safe fixture`, async () => {
      const findings = await scanCheck(id, "safe");
      expect(findings, JSON.stringify(findings, null, 2)).toHaveLength(0);
    });
  }
});

describe("false-positive guard: server-only secrets", () => {
  it("does not flag Stripe or service_role keys in server routes as client exposure", async () => {
    const findings = await scanCheck("secrets-client-exposure", "safe");
    expect(findings).toHaveLength(0);
  });

  it("does not flag secrets in .next/server bundles", async () => {
    const result = await runScan(baseOpts(fixture("secrets-client-exposure", "safe")));
    const client = result.report.findings.filter((f) => f.checkId === "secrets-client-exposure");
    expect(client).toHaveLength(0);
  });
});

describe("reports", () => {
  it("writes md and html with evidence, CTA, and no secure/safe verdict", async () => {
    const out = mkdtempSync(join(tmpdir(), "ondelan-scan-"));
    const result = await runScan(
      baseOpts(fixture("supabase-policy-too-broad", "vulnerable"), { out, json: true }),
    );
    expect(result.filesWritten.some((f) => f.endsWith(".md"))).toBe(true);
    expect(result.filesWritten.some((f) => f.endsWith(".html"))).toBe(true);
    expect(result.filesWritten.some((f) => f.endsWith(".json"))).toBe(true);
    expect(result.terminal).toMatch(/Built by Ondelan Conseil/);
    expect(result.terminal).toMatch(/ondelan\.com/);
    expect(result.terminal).not.toMatch(/buy\.stripe\.com/);
    expect(result.terminal).not.toMatch(/is secure|is safe|your app is secure/i);
    const md = result.report.findings[0];
    expect(md?.evidence).toMatch(/\.sql:\d+/);
    expect(result.report.notChecked.some((n) => n.checkId === "live-db-rls")).toBe(true);
    expect(result.report.notChecked.some((n) => n.checkId === "active-anon-read")).toBe(true);
  });

  it("says no issues found by these checks on a clean static repo", async () => {
    const dir = mkdtempSync(join(tmpdir(), "ondelan-empty-"));
    writeFileSync(join(dir, "README.md"), "# empty app\n");
    const result = await runScan(baseOpts(dir, { out: dir }));
    expect(result.report.summary.total).toBe(0);
    expect(result.terminal).toMatch(/No issues found by these checks/);
    expect(result.terminal).toMatch(/not a statement that the app is secure/);
    expect(result.terminal).not.toMatch(/is now secure|your app is secure/i);
  });
});
