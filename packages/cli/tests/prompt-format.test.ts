// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { parseArgs } from "../src/parse-args.js";
import { runScan } from "../src/engine.js";
import { renderFixPrompt } from "../src/reporters/prompt.js";
import { findingIdFor } from "../src/finding-id.js";
import { baseOpts, fixture } from "./helpers.js";

describe("--format prompt", () => {
  it("is accepted by parseArgs", () => {
    expect(parseArgs(["--format", "prompt"], {}).format).toBe("prompt");
  });

  it("emits one paste-ready, vendor-neutral, redacted prompt", async () => {
    const result = await runScan(baseOpts(fixture("secrets-client-exposure", "vulnerable"), { format: "prompt", noWrite: true }));
    expect(result.stdout).toBe(renderFixPrompt(result.report));
    expect(result.stdout).toMatch(/You are helping me fix findings/);
    expect(result.stdout).toMatch(/suggested, unreviewed/i);
    expect(result.stdout).toMatch(/f1:/);
    const preamble = result.stdout.split("Findings:")[0] ?? "";
    expect(preamble).not.toMatch(/Claude|ChatGPT|Cursor|Gemini|Copilot|Lovable|Bolt/i);
    expect(result.stdout).not.toMatch(/sk_test_FAKE0000000000000000000000000000/);
    expect(result.stdout).toMatch(/sk_test_…/);
    expect(result.stdout.toLowerCase()).not.toMatch(/your app is secure/);
    expect(result.stdout).toContain("Built by Ondelan Conseil");
    expect(result.stdout).not.toContain("buy.stripe.com");
    expect(findingIdFor(result.report.findings[0]!, 0)).toMatch(/^f1:/);
  });

  it("quiet prompt still refuses a secure verdict", () => {
    const text = renderFixPrompt({
      generatedAt: "2026-01-01T00:00:00.000Z",
      tool: { name: "ondelan-scan", version: "0.1.0" },
      target: { path: "/tmp/app", db: false, active: false },
      findings: [],
      suppressed: [],
      checked: [],
      notChecked: [],
      paidReview: [],
      summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
      notes: [],
      skipped: [],
    });
    expect(text).toMatch(/no issues found by these checks/i);
    expect(text.toLowerCase()).not.toMatch(/your app is secure/);
    expect(text.toLowerCase()).not.toMatch(/is now secure/);
  });
});
