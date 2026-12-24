// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { resetSession } from "../src/session.js";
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
    expect(prompt).not.toMatch(/sk_test_FAKE0000000000000000000000000000/);
    expect(prompt).toMatch(/sk_test_…/);
    expect(prompt.toLowerCase()).not.toMatch(/your app is secure/);
  });

  it("get_fix_prompt requires a prior scan", async () => {
    resetSession();
    await expect(getFixPrompt({ findingId: "f1:nope" })).rejects.toThrow(/scan_project first/i);
  });
});
