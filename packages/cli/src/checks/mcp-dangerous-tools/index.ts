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
    (n.includes("/mcp/") && n.endsWith(".json"))
  );
}

const SHELL_CMD = /"command"\s*:\s*"(bash|sh|zsh|powershell|cmd)"/i;
const DANGEROUS_SERVER = /server-shell|mcp-server-commands|dangerous-tools/i;
const BROAD_FS =
  /server-filesystem[\s\S]{0,500}("(?:\/|C:\\\\|~|\$HOME)"|args"\s*:\s*\[[^\]]*"(?:\/|~|\$HOME|C:\\\\))/i;

const check: Check = {
  meta: {
    id: "mcp-dangerous-tools",
    title: "MCP / agent tools with shell, filesystem, or network access and no allowlist",
    severity: "high",
    category: "mcp-agent",
    description:
      "MCP servers that expose bash, a whole-disk filesystem, or unconstrained fetch, without an allowlist or confirmation step, are tool-abuse gadgets. `npx`/`uvx` runners are not themselves dangerous.",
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
      const dangerous =
        SHELL_CMD.test(file.content) || BROAD_FS.test(file.content) || DANGEROUS_SERVER.test(file.content);
      if (!dangerous || hasAllow) continue;

      const idx = file.content.search(/mcpServers|"command"|server-filesystem|server-shell/);
      findings.push(
        finding(check.meta, {
          title: "MCP server grants broad shell or filesystem access",
          evidence: evidence(file, idx >= 0 ? idx : 0),
          message:
            `${file.relPath} configures an MCP/agent tool with a shell command or a filesystem root of /, ~, or a drive letter, and no allowlist or confirmation flag.`,
          fix: "Pin args to a project subdirectory, set an explicit tool allowlist, require confirmation for exec/write, and never point filesystem servers at /.",
        }),
      );
    }
    return findings;
  },
};

export default check;
