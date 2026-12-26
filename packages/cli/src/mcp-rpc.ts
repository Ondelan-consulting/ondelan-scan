// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { runScan } from "./engine.js";
import { parseArgs } from "./parse-args.js";
import { redactText } from "./redact.js";
import { getVersion } from "./version.js";

export interface Rpc {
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

export async function handleMcp(rpc: Rpc): Promise<void> {
  const id = rpc.id ?? null;
  if (!rpc.method) return;
  if (rpc.method === "notifications/initialized" || rpc.method === "notifications/cancelled") return;
  if (rpc.method === "initialize") {
    send({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        serverInfo: { name: "ondelan-scan", version: getVersion() },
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
