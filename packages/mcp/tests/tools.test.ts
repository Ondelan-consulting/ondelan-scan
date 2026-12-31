// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { resetSession } from "../src/session.js";
import { failTool, scanOutputSchema } from "../src/server.js";
import { explainFinding, getFixPrompt, scanProject } from "../src/tools.js";

const here = fileURLToPath(new URL(".", import.meta.url));
const fixture = resolve(here, "../../cli/tests/fixtures/supabase-policy-too-broad/vulnerable");
const secretsFixture = resolve(here, "../../cli/tests/fixtures/secrets-client-exposure/vulnerable");

describe("MCP tool handlers", () => {
  it("scan_project returns redacted structured findings with ids", async () => {
    resetSession();
    const out = await scanProject({ path: fixture });
    expect(out.disclaimer).toMatch(/not a statement that the app is secure/i);
    const findings = out.findings as { id: string; checkId: string }[];
    expect(findings.some((f) => f.checkId === "supabase-policy-too-broad")).toBe(true);
    expect(findings[0]?.id).toMatch(/^f\d+:/);
    const blob = JSON.stringify(out);
    expect(blob.toLowerCase()).not.toMatch(/your app is secure/);
  });

  it("explain_finding works with checkId and findingId", async () => {
    resetSession();
    const scanned = await scanProject({ path: fixture });
    const first = (scanned.findings as { id: string; checkId: string }[])[0];
    const byCheck = await explainFinding({ checkId: "supabase-policy-too-broad" });
    expect(byCheck.checkId).toBe("supabase-policy-too-broad");
    expect(String(byCheck.description ?? "")).toMatch(/RLS/i);
    const byFinding = await explainFinding({ findingId: first?.id });
    expect(byFinding.findingId).toBe(first?.id);
    expect(byFinding.evidence).toBeTruthy();
  });

  it("get_fix_prompt is model-agnostic and redacted", async () => {
    resetSession();
    const scanned = await scanProject({ path: secretsFixture });
    const leaked = (scanned.findings as { id: string; message: string }[]).find((f) =>
      f.message.includes("sk_test_"),
    );
    expect(leaked).toBeTruthy();
    const out = await getFixPrompt({ findingId: leaked!.id });
    const prompt = String(out.prompt);
    expect(prompt).toMatch(/suggested, unreviewed/i);
    const preamble = prompt.split("Findings:")[0] ?? "";
    expect(preamble).not.toMatch(/Claude|ChatGPT|Cursor|Gemini|Copilot/i);
    expect(prompt).not.toMatch(new RegExp(["sk", "test", "FAKE" + "0".repeat(32)].join("_")));
    expect(prompt).toMatch(/sk_test_…/);
    expect(prompt.toLowerCase()).not.toMatch(/your app is secure/);
  });

  it("get_fix_prompt requires a prior scan", async () => {
    resetSession();
    await expect(getFixPrompt({ findingId: "f1:nope" })).rejects.toThrow(/scan_project first/i);
  });

  it("scan_project includes suppressed findings with reasons", async () => {
    resetSession();
    const dir = mkdtempSync(join(tmpdir(), "mcp-sup-"));
    mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
    writeFileSync(
      join(dir, "supabase/migrations/001_messages.sql"),
      `CREATE TABLE public.messages (id uuid PRIMARY KEY, body text); -- ondelan-ignore supabase-migration-rls -- reason: fixture table, not production\n`,
    );
    const out = await scanProject({ path: dir, only: "supabase-migration-rls" });
    const suppressed = out.suppressed as { checkId: string; reason: string; source: string }[];
    expect(suppressed.some((s) => s.checkId === "supabase-migration-rls" && /fixture table/.test(s.reason))).toBe(
      true,
    );
    expect(suppressed[0]?.source).toBe("inSource");
  });

  it("scan_project accepts jwks / supabaseUrl keys in the input schema sense (non-https is refused)", async () => {
    resetSession();
    await expect(scanProject({ path: fixture, jwks: "http://idp.example/jwks.json" })).rejects.toThrow(/https/i);
  });

  it("error path omits structuredContent and fails scanOutputSchema if included", () => {
    const failed = failTool(new Error("boom"));
    expect(failed.isError).toBe(true);
    expect("structuredContent" in failed).toBe(false);
    const text = failed.content[0]?.text ?? "";
    const payload = JSON.parse(text) as { error: string };
    expect(payload.error).toBe("boom");
    const parsed = scanOutputSchema.safeParse(payload);
    expect(parsed.success).toBe(false);
  });
});
