// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const here = fileURLToPath(new URL(".", import.meta.url));
const serverJs = resolve(here, "../dist/index.js");
const fixture = resolve(here, "../../cli/tests/fixtures/supabase-policy-too-broad/vulnerable");

describe("MCP SDK client smoke", () => {
  let client: Client;
  let transport: StdioClientTransport;

  beforeAll(async () => {
    expect(existsSync(serverJs), "packages/mcp/dist/index.js missing; npm test builds it first").toBe(true);
    transport = new StdioClientTransport({
      command: process.execPath,
      args: [serverJs],
      cwd: dirname(serverJs),
      stderr: "pipe",
    });
    client = new Client({ name: "ondelan-scan-mcp-smoke", version: "0.0.0" });
    await client.connect(transport);
  });

  afterAll(async () => {
    await client.close().catch(() => undefined);
  });

  it("lists the three read-only tools", async () => {
    const listed = await client.listTools();
    const names = listed.tools.map((t) => t.name).sort();
    expect(names).toEqual(["explain_finding", "get_fix_prompt", "scan_project"]);
    for (const t of listed.tools) {
      expect(t.annotations?.readOnlyHint ?? t.annotations?.readOnlyHint).not.toBe(false);
    }
  });

  it("calls scan_project on a fixture and returns structured findings", async () => {
    const result = await client.callTool({
      name: "scan_project",
      arguments: { path: fixture },
    });
    expect(result.isError).not.toBe(true);
    const structured = (result as { structuredContent?: Record<string, unknown> }).structuredContent;
    const text = JSON.stringify(result);
    expect(text).toMatch(/supabase-policy-too-broad/);
    expect(text.toLowerCase()).not.toMatch(/your app is secure/);
    if (structured) {
      expect(structured.disclaimer).toMatch(/not a statement that the app is secure/i);
      const findings = structured.findings as { checkId: string; id: string }[];
      expect(findings.some((f) => f.checkId === "supabase-policy-too-broad")).toBe(true);
    }
  });

  it("error path is isError, omits structuredContent, and error JSON fails outputSchema", async () => {
    const { failTool, scanOutputSchema } = await import("../src/server.js");
    const missing = resolve(here, "../../cli/tests/fixtures/does-not-exist-r7b");
    const result = await client.callTool({
      name: "scan_project",
      arguments: { path: missing },
    });
    expect(result.isError).toBe(true);
    expect((result as { structuredContent?: unknown }).structuredContent).toBeUndefined();
    const textBlock = (result.content as { type: string; text?: string }[]).find((c) => c.type === "text");
    expect(textBlock?.text).toBeTruthy();
    const payload = JSON.parse(textBlock!.text!) as { error: string };
    expect(payload.error).toMatch(/not found|not readable/i);
    expect(scanOutputSchema.safeParse(payload).success).toBe(false);
    const unit = failTool(new Error("inspector"));
    expect("structuredContent" in unit).toBe(false);
    expect(scanOutputSchema.safeParse(JSON.parse(unit.content[0]!.text)).success).toBe(false);
  });
});
