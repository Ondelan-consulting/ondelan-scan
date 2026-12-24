// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { redactSecret } from "../../redact.js";
import { evidence } from "../../walk.js";
import { finding, type Check, type Finding } from "../types.js";

function isMcpConfig(rel: string): boolean {
  const n = rel.replace(/\\/g, "/").toLowerCase();
  return n.endsWith("mcp.json") || n.endsWith("claude_desktop_config.json") || n.endsWith(".mcp.json");
}

const KEY = /\b(sk_(?:live|test)_[A-Za-z0-9]+|sk-ant-[A-Za-z0-9\-_]+|sk-proj-[A-Za-z0-9\-_]+|gsk_[A-Za-z0-9]+|whsec_[A-Za-z0-9]+)\b/g;

const check: Check = {
  meta: {
    id: "mcp-inline-secrets",
    title: "Secrets inlined in MCP server config",
    severity: "critical",
    category: "mcp-agent",
    description: "API keys pasted into mcp.json env blocks are stolen if the config is committed or synced.",
    modes: ["static"],
    references: [
      {
        title: "CWE-798: Use of Hard-coded Credentials",
        url: "https://cwe.mitre.org/data/definitions/798.html",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      if (!isMcpConfig(file.relPath) && !/mcpServers/i.test(file.content)) continue;
      if (file.kind === "bundle") continue;
      const re = new RegExp(KEY.source, "g");
      let m: RegExpExecArray | null;
      while ((m = re.exec(file.content)) !== null) {
        findings.push(
          finding(check.meta, {
            title: "API key hardcoded in MCP config",
            evidence: evidence(file, m.index),
            message: `MCP config ${file.relPath} contains ${redactSecret(m[0])} inline. Treat MCP configs like .env files: they leak in git and in agent logs.`,
            fix: "Replace the value with an env var reference and keep the real key out of the repo. Rotate the leaked key.",
          }),
        );
      }
    }
    return findings;
  },
};

export default check;
