// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { finding, type Check, type Finding } from "../types.js";

function isMcpConfig(rel: string): boolean {
  const n = rel.replace(/\\/g, "/").toLowerCase();
  return (
    n.endsWith("mcp.json") ||
    n.endsWith("claude_desktop_config.json") ||
    n.endsWith(".mcp.json") ||
    n.includes("/mcp/") && n.endsWith(".json")
  );
}

const check: Check = {
  meta: {
    id: "mcp-dangerous-tools",
    title: "MCP / agent tools with shell, filesystem, or network access and no allowlist",
    severity: "high",
    category: "mcp-agent",
    description:
      "MCP servers that expose bash, a whole-disk filesystem, or unconstrained fetch, without an allowlist or confirmation step, are tool-abuse gadgets.",
    modes: ["static"],
    references: [
      {
        title: "MCP specification: security",
        url: "https://modelcontextprotocol.io/docs/concepts/transports",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      if (!isMcpConfig(file.relPath) && !/mcpServers|server-filesystem|server-shell/i.test(file.content)) continue;
      if (file.kind === "bundle") continue;

      const hasAllow =
        /allow(ed)?(Tools|List|Paths|Dirs)|confirmation|requireConfirmation|user.?approval/i.test(file.content);
      const dangerousCmd = /"command"\s*:\s*"(bash|sh|zsh|powershell|cmd|npx|uvx)"/i.test(file.content);
      const broadFs =
        /server-filesystem[\s\S]{0,400}("(?:\/|C:\\\\|\*|\$HOME|~)"|args"\s*:\s*\[[^\]]*"\/")/i.test(file.content) ||
        /"args"\s*:\s*\[[^\]]*"\/"\s*\]/.test(file.content);
      const shellServer = /server-shell|mcp-server-commands|dangerous-tools/i.test(file.content);

      if ((dangerousCmd || broadFs || shellServer) && !hasAllow) {
        const idx = file.content.search(/mcpServers|"command"/);
        findings.push(
          finding(check.meta, {
            title: "MCP server grants broad shell or filesystem access",
            evidence: evidence(file, idx >= 0 ? idx : 0),
            message:
              `${file.relPath} configures an MCP/agent tool with shell or filesystem scope and no allowlist or confirmation flag. A prompt-injected agent can read secrets or run commands.`,
            fix: "Pin args to a project subdirectory, set an explicit tool allowlist, require confirmation for exec/write, and never point filesystem servers at /.",
          }),
        );
      }
    }
    return findings;
  },
};

export default check;
