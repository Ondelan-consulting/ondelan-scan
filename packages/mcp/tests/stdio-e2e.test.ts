// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const here = fileURLToPath(new URL(".", import.meta.url));
const serverJs = resolve(here, "../dist/index.js");
const vulnerable = resolve(here, "../../cli/tests/fixtures/supabase-policy-too-broad/vulnerable");
const secretsVulnerable = resolve(here, "../../cli/tests/fixtures/secrets-client-exposure/vulnerable");
const clean = resolve(here, "../../cli/tests/fixtures/clean-app");

const ANSI = new RegExp(`${String.fromCharCode(27)}\\[[0-9;]*[A-Za-z]`);
const FAKE_STRIPE = "sk_test_FAKE0000000000000000000000000000";
const FAKE_OPENAI = "sk-proj-FAKESECRET_k1l2m3n4o5p6q7r8s9t0";

type Rpc = {
  jsonrpc: "2.0";
  id?: number | string | null;
  method?: string;
  params?: unknown;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
};

class McpStdio {
  readonly proc: ChildProcessWithoutNullStreams;
  stdoutRaw = "";
  stderrRaw = "";
  private buf = "";
  private queue: Rpc[] = [];
  private waiters: Array<(msg: Rpc) => void> = [];
  private closed = false;

  constructor(args: string[] = [], env: NodeJS.ProcessEnv = {}) {
    expect(existsSync(serverJs), "packages/mcp/dist/index.js missing; npm test builds it first").toBe(true);
    this.proc = spawn(process.execPath, [serverJs, ...args], {
      cwd: resolve(here, ".."),
      env: {
        ...process.env,
        ...env,
        NO_COLOR: "1",
        FORCE_COLOR: "0",
      },
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.proc.stdout.setEncoding("utf8");
    this.proc.stderr.setEncoding("utf8");
    this.proc.stdout.on("data", (chunk: string) => {
      this.stdoutRaw += chunk;
      this.buf += chunk;
      this.drain();
    });
    this.proc.stderr.on("data", (chunk: string) => {
      this.stderrRaw += chunk;
    });
  }

  private drain(): void {
    for (;;) {
      const nl = this.buf.indexOf("\n");
      if (nl < 0) break;
      const line = this.buf.slice(0, nl).replace(/\r$/, "");
      this.buf = this.buf.slice(nl + 1);
      if (!line.trim()) continue;
      let msg: Rpc;
      try {
        msg = JSON.parse(line) as Rpc;
      } catch {
        throw new Error(`stdout line is not JSON: ${JSON.stringify(line)}`);
      }
      if (msg.jsonrpc !== "2.0") {
        throw new Error(`stdout line is not JSON-RPC 2.0: ${JSON.stringify(line)}`);
      }
      const waiter = this.waiters.shift();
      if (waiter) waiter(msg);
      else this.queue.push(msg);
    }
  }

  send(msg: Rpc): void {
    this.proc.stdin.write(`${JSON.stringify(msg)}\n`);
  }

  notify(method: string, params?: unknown): void {
    this.send({ jsonrpc: "2.0", method, params });
  }

  async recv(timeoutMs = 45_000): Promise<Rpc> {
    if (this.queue.length) return this.queue.shift()!;
    return await new Promise((resolveMsg, reject) => {
      const t = setTimeout(() => {
        reject(
          new Error(
            `timeout waiting for MCP JSON-RPC. stderr=${this.stderrRaw.slice(0, 800)} stdout=${this.stdoutRaw.slice(0, 800)}`,
          ),
        );
      }, timeoutMs);
      this.waiters.push((msg) => {
        clearTimeout(t);
        resolveMsg(msg);
      });
    });
  }

  async request(id: number, method: string, params?: unknown): Promise<Rpc> {
    this.send({ jsonrpc: "2.0", id, method, params });
    for (;;) {
      const msg = await this.recv();
      if (msg.id === id) return msg;
    }
  }

  assertCleanStdout(): void {
    expect(this.stdoutRaw, "stdout must not contain ANSI").not.toMatch(ANSI);
    for (const line of this.stdoutRaw.split(/\n/)) {
      if (!line.trim()) continue;
      const msg = JSON.parse(line) as Rpc;
      expect(msg.jsonrpc).toBe("2.0");
      expect("method" in msg || "result" in msg || "error" in msg).toBe(true);
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.proc.stdin.end();
    this.proc.kill("SIGTERM");
  }
}

function spawnExit(args: string[]): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolveExit, reject) => {
    const proc = spawn(process.execPath, [serverJs, ...args], {
      cwd: resolve(here, ".."),
      env: { ...process.env, NO_COLOR: "1", FORCE_COLOR: "0" },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    proc.stdout.setEncoding("utf8");
    proc.stderr.setEncoding("utf8");
    proc.stdout.on("data", (c: string) => {
      stdout += c;
    });
    proc.stderr.on("data", (c: string) => {
      stderr += c;
    });
    const t = setTimeout(() => {
      proc.kill("SIGKILL");
      reject(new Error(`server did not exit for args ${args.join(" ")}`));
    }, 10_000);
    proc.on("close", (code) => {
      clearTimeout(t);
      resolveExit({ code, stdout, stderr });
    });
    proc.stdin.end();
  });
}

function toolText(msg: Rpc): string {
  const result = msg.result as { content?: { type: string; text?: string }[]; structuredContent?: unknown } | undefined;
  const block = result?.content?.find((c) => c.type === "text");
  return block?.text ?? "";
}

function toolJson(msg: Rpc): Record<string, unknown> {
  const result = msg.result as { structuredContent?: Record<string, unknown> } | undefined;
  if (result?.structuredContent && typeof result.structuredContent === "object") {
    return result.structuredContent;
  }
  return JSON.parse(toolText(msg)) as Record<string, unknown>;
}

describe("MCP stdio JSON-RPC E2E", () => {
  let mcp: McpStdio;

  beforeAll(async () => {
    mcp = new McpStdio([], {
      DATABASE_URL: "postgres://admin:SuperSecretPass123@db.example.com/app",
      ONDELAN_TEST_DATABASE_URL: "postgres://admin:SuperSecretPass123@db.example.com/app",
    });
    const init = await mcp.request(1, "initialize", {
      protocolVersion: "2024-11-05",
      capabilities: {},
      clientInfo: { name: "ondelan-scan-mcp-e2e", version: "0.0.0" },
    });
    expect(init.error).toBeUndefined();
    const result = init.result as {
      protocolVersion: string;
      serverInfo: { name: string; version: string };
      capabilities: { tools?: unknown };
    };
    expect(result.protocolVersion).toMatch(/^202[4-9]-/);
    expect(result.serverInfo.name).toBe("ondelan-scan");
    expect(result.serverInfo.version).toBe("0.3.2");
    expect(result.capabilities.tools).toBeTruthy();
    mcp.notify("notifications/initialized", {});
  });

  afterAll(() => {
    mcp?.assertCleanStdout();
    mcp?.close();
  });

  it("lists tools with names, descriptions, and JSON input schemas", async () => {
    const listed = await mcp.request(2, "tools/list", {});
    expect(listed.error).toBeUndefined();
    const tools = (listed.result as { tools: Record<string, unknown>[] }).tools;
    const names = tools.map((t) => t.name).sort();
    expect(names).toEqual(["explain_finding", "get_fix_prompt", "scan_project"]);
    for (const t of tools) {
      expect(String(t.description ?? t.title ?? "")).toMatch(/\S/);
      const schema = t.inputSchema as { type?: string; properties?: Record<string, unknown>; additionalProperties?: unknown };
      expect(schema.type).toBe("object");
      expect(schema.properties).toBeTruthy();
      if (t.name === "scan_project") {
        expect(schema.properties).toHaveProperty("path");
        expect(schema.properties).toHaveProperty("jwks");
        expect(schema.properties).toHaveProperty("supabaseUrl");
        expect(schema.properties).not.toHaveProperty("online");
        expect(schema.properties).not.toHaveProperty("active");
        expect(schema.properties).not.toHaveProperty("db");
        expect(schema.additionalProperties).toBe(false);
        const annotations = t.annotations as { readOnlyHint?: boolean } | undefined;
        expect(annotations?.readOnlyHint).not.toBe(false);
      }
    }
  });

  it("scan_project on a vulnerable fixture returns structured findings and no secrets", async () => {
    const res = await mcp.request(3, "tools/call", {
      name: "scan_project",
      arguments: { path: vulnerable },
    });
    expect(res.error).toBeUndefined();
    const result = res.result as { isError?: boolean };
    expect(result.isError).not.toBe(true);
    const body = toolJson(res);
    expect(String(body.disclaimer)).toMatch(/not a statement that the app is secure/i);
    const findings = body.findings as { checkId: string; id: string }[];
    expect(findings.some((f) => f.checkId === "supabase-policy-too-broad")).toBe(true);
    const blob = `${mcp.stdoutRaw}\n${toolText(res)}`;
    expect(blob.toLowerCase()).not.toMatch(/your app is secure/);
    expect(blob).not.toContain(FAKE_STRIPE);
    expect(blob).not.toContain(FAKE_OPENAI);
    expect(blob).not.toMatch(/SuperSecretPass123/);
  });

  it("scan_project on a secrets fixture redacts keys", async () => {
    const res = await mcp.request(4, "tools/call", {
      name: "scan_project",
      arguments: { path: secretsVulnerable },
    });
    expect(res.error).toBeUndefined();
    expect((res.result as { isError?: boolean }).isError).not.toBe(true);
    const text = toolText(res);
    expect(text).not.toContain(FAKE_STRIPE);
    expect(text).not.toContain(FAKE_OPENAI);
    expect(text).toMatch(/sk_test_/);
    expect(text.toLowerCase()).not.toMatch(/your app is secure/);
  });

  it("scan_project on a clean fixture returns 0 findings and an honest disclaimer", async () => {
    const res = await mcp.request(5, "tools/call", {
      name: "scan_project",
      arguments: { path: clean },
    });
    expect(res.error).toBeUndefined();
    expect((res.result as { isError?: boolean }).isError).not.toBe(true);
    const body = toolJson(res);
    const summary = body.summary as { total: number };
    expect(summary.total).toBe(0);
    expect(String(body.disclaimer)).toMatch(/no issues found by these checks/i);
    expect(String(body.disclaimer)).toMatch(/not a statement that the app is secure/i);
    expect(String(body.disclaimer).toLowerCase()).not.toMatch(/your app is secure/);
  });

  it("refuses --online/--active/--db equivalent tool inputs", async () => {
    for (const [id, extra] of [
      [6, { online: true }],
      [7, { active: true }],
      [8, { db: "postgres://admin:SuperSecretPass123@db.example.com/app" }],
    ] as const) {
      const res = await mcp.request(id, "tools/call", {
        name: "scan_project",
        arguments: { path: clean, ...extra },
      });
      const errText = `${res.error?.message ?? ""}\n${toolText(res)}`;
      const isRefused = Boolean(res.error) || (res.result as { isError?: boolean } | undefined)?.isError === true;
      expect(isRefused, `expected refusal for ${JSON.stringify(extra)}: ${errText}`).toBe(true);
      expect(errText.toLowerCase()).toMatch(/invalid|unrecognized|read-only|refused|additional/i);
      expect(errText).not.toContain("SuperSecretPass123");
    }
  });

  it("invalid and traversal paths fail with structured errors", async () => {
    const missing = await mcp.request(9, "tools/call", {
      name: "scan_project",
      arguments: { path: resolve(here, "../../cli/tests/fixtures/does-not-exist-mcp-e2e") },
    });
    expect((missing.result as { isError?: boolean }).isError).toBe(true);
    expect((missing.result as { structuredContent?: unknown }).structuredContent).toBeUndefined();
    const missingPayload = JSON.parse(toolText(missing)) as { error: string; disclaimer?: string };
    expect(missingPayload.error).toMatch(/not found|not readable/i);
    expect(missingPayload.disclaimer).toMatch(/only scan projects you own/i);

    const filePath = resolve(here, "../package.json");
    const asFile = await mcp.request(10, "tools/call", {
      name: "scan_project",
      arguments: { path: filePath },
    });
    expect((asFile.result as { isError?: boolean }).isError).toBe(true);
    expect(toolText(asFile)).toMatch(/not a directory|not found|not readable/i);

    const traversal = await mcp.request(11, "tools/call", {
      name: "scan_project",
      arguments: { path: join(clean, "..", "..", "..", "..", "..", "etc", "passwd") },
    });
    expect((traversal.result as { isError?: boolean }).isError).toBe(true);
    const trav = JSON.parse(toolText(traversal)) as { error: string };
    expect(trav.error).toMatch(/not found|not a directory|not readable|invalid/i);

    const empty = await mcp.request(12, "tools/call", {
      name: "scan_project",
      arguments: { path: "" },
    });
    expect((empty.result as { isError?: boolean }).isError).toBe(true);
    expect(toolText(empty)).toMatch(/path is required/i);
  });
});

describe("MCP argv offline guardrails", () => {
  it.each([
    ["--online"],
    ["--active"],
    ["--db", "postgres://admin:SuperSecretPass123@db.example.com/app"],
    ["--fix"],
  ])("refuses %s and writes nothing but an error to stderr", async (...args: string[]) => {
    const { code, stdout, stderr } = await spawnExit(args);
    expect(code).not.toBe(0);
    expect(stderr).toMatch(/read-only/i);
    expect(stdout.trim()).toBe("");
    expect(stdout).not.toMatch(ANSI);
    expect(stderr).not.toContain("SuperSecretPass123");
  });
});

describe("built bin", () => {
  it("starts with a node shebang and is executable", () => {
    const st = statSync(serverJs);
    expect(st.isFile()).toBe(true);
    expect(st.mode & 0o111, "dist/index.js must be executable").not.toBe(0);
    const head = readFileSync(serverJs, "utf8").slice(0, 32);
    expect(head.startsWith("#!/usr/bin/env node")).toBe(true);
  });
});
