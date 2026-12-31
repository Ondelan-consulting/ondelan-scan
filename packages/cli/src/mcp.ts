#!/usr/bin/env node
// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

/**
 * Legacy JSON-lines MCP handler kept for unit tests.
 * The official vendor-neutral stdio server is packages/mcp (`npx ondelan-scan-mcp`),
 * which speaks the MCP protocol via @modelcontextprotocol/sdk.
 * Local scan only. No telemetry. This handler does not enable --online / --db / --active.
 * Public JWKS is CLI/MCP opt-in only (`--jwks` / `--supabase-url`).
 */

import { handleMcp, type Rpc } from "./mcp-rpc.js";

let buf = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk: string) => {
  buf += chunk;
  let nl;
  while ((nl = buf.indexOf("\n")) >= 0) {
    const line = buf.slice(0, nl).trim();
    buf = buf.slice(nl + 1);
    if (!line) continue;
    void handleMcp(JSON.parse(line) as Rpc);
  }
});
