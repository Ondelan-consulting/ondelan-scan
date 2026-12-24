// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { CTA } from "./cta.js";

export const AGENT_KINDS = ["cursor", "claude", "copilot", "codex", "gemini", "all"] as const;
export type AgentKind = (typeof AGENT_KINDS)[number];

export function parseAgentKind(value: string): AgentKind {
  const v = value.trim().toLowerCase();
  if ((AGENT_KINDS as readonly string[]).includes(v)) return v as AgentKind;
  throw new Error(`--agent must be ${AGENT_KINDS.join("|")} (got ${value})`);
}

export interface InitFile {
  relativePath: string;
  contents: string;
  /** When the file already exists, print this snippet instead of overwriting. */
  snippet: string;
}

const MCP_STDIO = {
  command: "npx",
  args: ["-y", "ondelan-scan-mcp"],
} as const;

const MCP_SERVERS_JSON = JSON.stringify(
  {
    mcpServers: {
      "ondelan-scan": MCP_STDIO,
    },
  },
  null,
  2,
) + "\n";

const VSCODE_SERVERS_JSON = JSON.stringify(
  {
    servers: {
      "ondelan-scan": {
        type: "stdio",
        command: MCP_STDIO.command,
        args: [...MCP_STDIO.args],
      },
    },
  },
  null,
  2,
) + "\n";

const AGENTS_SECTION = `# Ondelan Scan

Free local scanner for vibe-coded apps (Supabase, Stripe, LLM APIs). Scan only projects you own.
A quiet report means: no issues found by these checks. It does not mean the app is secure.

## Commands

\`\`\`bash
npx ondelan-scan --path . --no-write
npx ondelan-scan --format prompt --no-write
npx ondelan-scan --fix
npx ondelan-scan --list-checks
\`\`\`

\`--fix\` prints suggested, unreviewed patches and does not change git. Do not auto-apply patches unless the user passed \`--fix\` or \`--fix-commit\` explicitly. Never push. Never apply SQL.

MCP (read-only local scan): \`npx ondelan-scan-mcp\`. Tools: \`scan_project\`, \`explain_finding\`, \`get_fix_prompt\`. Do not pass live-database or active-probe flags through MCP.

Human-signed review (paid, outside this tool): ${CTA.primary.url}
`;

const POINTER = `Follow the Ondelan Scan section in AGENTS.md. Scan only projects the user owns. Do not claim the app is secure. Do not auto-apply scanner patches unless the user explicitly asked for \`--fix\` or \`--fix-commit\`. Paste-ready prompt: \`npx ondelan-scan --format prompt --no-write\`.
`;

const CURSOR_RULE = `---
description: Ondelan Scan: local security checks for this repo
alwaysApply: true
---

${POINTER}`;

const CODEX_TOML = `[mcp_servers.ondelan-scan]
command = "npx"
args = ["-y", "ondelan-scan-mcp"]
`;

const GEMINI_SETTINGS = JSON.stringify(
  {
    mcpServers: {
      "ondelan-scan": MCP_STDIO,
    },
  },
  null,
  2,
) + "\n";

export function filesForAgent(kind: AgentKind): InitFile[] {
  const agents: InitFile = {
    relativePath: "AGENTS.md",
    contents: AGENTS_SECTION,
    snippet: AGENTS_SECTION,
  };
  const cursorRule: InitFile = {
    relativePath: ".cursor/rules/ondelan-scan.mdc",
    contents: CURSOR_RULE,
    snippet: CURSOR_RULE,
  };
  const cursorMcp: InitFile = {
    relativePath: ".cursor/mcp.json",
    contents: MCP_SERVERS_JSON,
    snippet: MCP_SERVERS_JSON,
  };
  const claudeMd: InitFile = {
    relativePath: "CLAUDE.md",
    contents: POINTER,
    snippet: POINTER,
  };
  const claudeMcp: InitFile = {
    relativePath: ".mcp.json",
    contents: MCP_SERVERS_JSON,
    snippet: MCP_SERVERS_JSON,
  };
  const copilotInstr: InitFile = {
    relativePath: ".github/copilot-instructions.md",
    contents: POINTER,
    snippet: POINTER,
  };
  const vscodeMcp: InitFile = {
    relativePath: ".vscode/mcp.json",
    contents: VSCODE_SERVERS_JSON,
    snippet: VSCODE_SERVERS_JSON,
  };
  const workspaceMcp: InitFile = {
    relativePath: ".mcp.json",
    contents: MCP_SERVERS_JSON,
    snippet: MCP_SERVERS_JSON,
  };
  const geminiMd: InitFile = {
    relativePath: "GEMINI.md",
    contents: POINTER,
    snippet: POINTER,
  };
  const geminiSettings: InitFile = {
    relativePath: ".gemini/settings.json",
    contents: GEMINI_SETTINGS,
    snippet: GEMINI_SETTINGS,
  };
  const codexToml: InitFile = {
    relativePath: ".codex/config.toml",
    contents: CODEX_TOML,
    snippet: CODEX_TOML,
  };

  switch (kind) {
    case "cursor":
      return [agents, cursorRule, cursorMcp];
    case "claude":
      return [agents, claudeMd, claudeMcp];
    case "copilot":
      return [agents, copilotInstr, vscodeMcp, workspaceMcp];
    case "codex":
      return [agents, codexToml];
    case "gemini":
      return [agents, geminiMd, geminiSettings];
    case "all":
      return dedupeFiles([
        agents,
        cursorRule,
        cursorMcp,
        claudeMd,
        copilotInstr,
        vscodeMcp,
        workspaceMcp,
        geminiMd,
        geminiSettings,
        codexToml,
      ]);
  }
}

function dedupeFiles(files: InitFile[]): InitFile[] {
  const seen = new Set<string>();
  const out: InitFile[] = [];
  for (const f of files) {
    if (seen.has(f.relativePath)) continue;
    seen.add(f.relativePath);
    out.push(f);
  }
  return out;
}

export interface InitResult {
  written: string[];
  skipped: { path: string; snippet: string }[];
  planned: string[];
}

export function initAgentFiles(opts: {
  root: string;
  agent: AgentKind;
  dryRun: boolean;
}): InitResult {
  const root = resolve(opts.root);
  const files = filesForAgent(opts.agent);
  const written: string[] = [];
  const skipped: { path: string; snippet: string }[] = [];
  const planned: string[] = [];

  for (const file of files) {
    const dest = join(root, file.relativePath);
    planned.push(dest);
    if (existsSync(dest)) {
      skipped.push({ path: dest, snippet: file.snippet });
      continue;
    }
    if (opts.dryRun) continue;
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, file.contents, "utf8");
    written.push(dest);
  }

  return { written, skipped, planned };
}

export { MCP_SERVERS_JSON, VSCODE_SERVERS_JSON, AGENTS_SECTION, POINTER, CODEX_TOML, GEMINI_SETTINGS };
