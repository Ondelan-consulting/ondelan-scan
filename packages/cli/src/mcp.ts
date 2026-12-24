#!/usr/bin/env node
// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

/**
 * Minimal MCP stdio server. Local scan only. No telemetry. No network unless
 * the caller passes --online / --db / --active through the tool arguments.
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
