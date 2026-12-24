#!/usr/bin/env node
// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

/**
 * Minimal MCP stdio server. Local scan only. No telemetry. No network unless
 * the caller passes --online / --db / --active through the tool arguments.
 */

import { runScan } from "./engine.js";
import { parseArgs } from "./parse-args.js";
import { redactText } from "./redact.js";

interface Rpc {
  jsonrpc: "2.0";
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

const TOOL = {
  name: "ondelan_scan",
  description:
    "Scan a project YOU OWN for common vibe-coded-app failures (secrets in the client, Stripe webhooks, LLM spend, Supabase RLS). Local only. A quiet report is not a security guarantee.",
  inputSchema: {
    type: "object",
    additionalProperties: false,
    required: ["path"],
    properties: {
      path: { type: "string", description: "Project directory to scan" },
      failOn: { type: "string", description: "critical|high|medium|low|none" },
      only: { type: "string", description: "Comma-separated check ids" },
    },
  },
};

function send(msg: unknown): void {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

async function handle(rpc: Rpc): Promise<void> {
  const id = rpc.id ?? null;
  if (!rpc.method) return;
  if (rpc.method === "notifications/initialized" || rpc.method === "notifications/cancelled") return;
  if (rpc.method === "initialize") {
    send({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        serverInfo: { name: "ondelan-scan", version: "0.1.0" },
        capabilities: { tools: {} },
      },
    });
    return;
  }
  if (rpc.method === "ping" || rpc.method === "tools/list") {
    if (rpc.method === "ping") {
      send({ jsonrpc: "2.0", id, result: {} });
      return;
    }
    send({ jsonrpc: "2.0", id, result: { tools: [TOOL] } });
    return;
  }
  if (rpc.method === "tools/call") {
    const params = rpc.params ?? {};
    const name = String(params.name ?? "");
    const args = (params.arguments ?? {}) as { path?: string; failOn?: string; only?: string };
    if (name !== TOOL.name) {
      send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${name}` } });
      return;
    }
    if (!args.path) {
      send({ jsonrpc: "2.0", id, error: { code: -32602, message: "path is required" } });
      return;
    }
    const argv = ["--path", args.path, "--format", "json", "--no-write"];
    if (args.failOn) argv.push("--fail-on", args.failOn);
    if (args.only) argv.push("--only", args.only);
    try {
      const opts = parseArgs(argv, {});
      const result = await runScan(opts);
      send({
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: result.stdout }],
          isError: false,
        },
      });
    } catch (err) {
      const text = redactText(err instanceof Error ? err.message : String(err));
      send({
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text }], isError: true },
      });
    }
    return;
  }
  send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown method: ${rpc.method}` } });
}

function isDirectRun(): boolean {
  const entry = process.argv[1]?.replace(/\\/g, "/") ?? "";
  return /\/mcp\.[cm]?js$/.test(entry) || /\/mcp\.ts$/.test(entry);
}

export { handle as handleMcp };

if (isDirectRun()) {
  let buf = "";
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", (chunk: string) => {
    buf += chunk;
    let nl;
    while ((nl = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (!line) continue;
      void handle(JSON.parse(line) as Rpc);
    }
  });
}
