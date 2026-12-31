// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { lstatSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { CTA } from "./cta.js";
import { listCanonicalSkills } from "./skills-dir.js";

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

\`ondelan-scan\` is on npm (\`npx ondelan-scan\`). \`ondelan-scan-mcp\` is not yet on npm: use from source (\`node packages/mcp/dist/index.js\`).

\`--fix\` prints suggested, unreviewed patches and does not change git. Do not auto-apply patches unless the user passed \`--fix\` or \`--fix-commit\` explicitly. Never push. Never apply SQL.

MCP (read-only local scan): \`npx ondelan-scan-mcp\`. Tools: \`scan_project\`, \`explain_finding\`, \`get_fix_prompt\`. Do not pass live-database or active-probe flags through MCP. Optional \`jwks\` / \`supabaseUrl\` on \`scan_project\` is a public JWKS HTTPS GET (off by default).

${CTA.heading}. ${CTA.blurb} ${CTA.site} · ${CTA.email}
`;

const POINTER = `Follow the Ondelan Scan section in AGENTS.md. Canonical security skills are installed under \`.cursor/skills/\` (Cursor) and \`.claude/skills/\` (Claude Code) from the same SKILL.md bodies. Scan only projects the user owns. Do not claim the app is secure. Do not auto-apply scanner patches unless the user explicitly asked for \`--fix\` or \`--fix-commit\`. Paste-ready prompt: \`npx ondelan-scan --format prompt --no-write\`.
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
      return [...skillFilesFor([".cursor/skills"]), agents, cursorRule, cursorMcp];
    case "claude":
      return [...skillFilesFor([".claude/skills"]), agents, claudeMd, claudeMcp];
    case "copilot":
      return [agents, copilotInstr, vscodeMcp, workspaceMcp];
    case "codex":
      return [agents, codexToml];
    case "gemini":
      return [agents, geminiMd, geminiSettings];
    case "all":
      return dedupeFiles([
        ...skillFilesFor([".cursor/skills", ".claude/skills"]),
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

/** Same canonical SKILL.md body under each dest prefix (Cursor and/or Claude Code). */
export function skillFilesFor(destRoots: string[]): InitFile[] {
  const skills = listCanonicalSkills();
  const out: InitFile[] = [];
  for (const dest of destRoots) {
    for (const skill of skills) {
      const relativePath = `${dest}/${skill.slug}/SKILL.md`;
      out.push({
        relativePath,
        contents: skill.contents,
        snippet: skill.contents,
      });
    }
  }
  return out;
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

export class InitJailError extends Error {
  readonly exitCode = 2;
  constructor(message: string) {
    super(message);
    this.name = "InitJailError";
  }
}

function nodeErrno(err: unknown): string | undefined {
  if (typeof err === "object" && err !== null && "code" in err && typeof (err as { code: unknown }).code === "string") {
    return (err as { code: string }).code;
  }
  return undefined;
}

function refuseExisting(rel: string): never {
  throw new InitJailError(
    `init --agent refuses existing path (including a dangling symlink): ${rel}`,
  );
}

function isInsideRoot(rootAbs: string, targetAbs: string): boolean {
  const prefix = rootAbs.endsWith(sep) ? rootAbs : rootAbs + sep;
  return targetAbs === rootAbs || targetAbs.startsWith(prefix);
}

/** lstat every path segment from root to dest. Refuse symlinks and paths outside root. */
export function assertSafeInitDest(root: string, relativePath: string): { dest: string; exists: boolean } {
  const rootAbs = resolve(root);
  const parts = relativePath.split(/[/\\]/).filter((p) => p && p !== ".");
  if (!parts.length || parts.includes("..")) {
    throw new InitJailError(`init --agent refuses path outside the project root: ${relativePath}`);
  }
  const dest = resolve(rootAbs, ...parts);
  if (!isInsideRoot(rootAbs, dest)) {
    throw new InitJailError(`init --agent refuses path outside the project root: ${relativePath}`);
  }

  let cur = rootAbs;
  for (let i = 0; i < parts.length; i++) {
    cur = join(cur, parts[i]!);
    let st;
    try {
      st = lstatSync(cur);
    } catch (err) {
      if (nodeErrno(err) === "ENOENT") {
        return { dest, exists: false };
      }
      throw new InitJailError(`init --agent cannot lstat ${relative(rootAbs, cur) || cur}`);
    }
    if (st.isSymbolicLink()) {
      throw new InitJailError(`init --agent refuses symlink: ${relative(rootAbs, cur) || cur}`);
    }
    const last = i === parts.length - 1;
    if (!last && !st.isDirectory()) {
      throw new InitJailError(`init --agent refuses path that is not a directory: ${relative(rootAbs, cur)}`);
    }
  }
  return { dest, exists: true };
}

function mkdirParentsSafe(rootAbs: string, dest: string): void {
  const parent = dirname(dest);
  if (!isInsideRoot(rootAbs, parent) && parent !== rootAbs) {
    throw new InitJailError(`init --agent refuses path outside the project root: ${relative(rootAbs, parent)}`);
  }
  const rel = relative(rootAbs, parent);
  if (parent === rootAbs || rel === "") return;
  const parts = rel.split(sep).filter(Boolean);
  let cur = rootAbs;
  for (const part of parts) {
    cur = join(cur, part);
    let st;
    try {
      st = lstatSync(cur);
    } catch (err) {
      if (nodeErrno(err) !== "ENOENT") {
        throw new InitJailError(`init --agent cannot lstat ${relative(rootAbs, cur) || cur}`);
      }
      try {
        mkdirSync(cur);
      } catch (mkdirErr) {
        if (nodeErrno(mkdirErr) === "EEXIST") {
          refuseExisting(relative(rootAbs, cur) || cur);
        }
        throw new InitJailError(`init --agent cannot create directory ${relative(rootAbs, cur) || cur}`);
      }
      st = lstatSync(cur);
    }
    if (st.isSymbolicLink()) {
      throw new InitJailError(`init --agent refuses symlink: ${relative(rootAbs, cur) || cur}`);
    }
    if (!st.isDirectory()) {
      throw new InitJailError(`init --agent refuses path that is not a directory: ${relative(rootAbs, cur)}`);
    }
  }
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

  const plans = files.map((file) => {
    const safe = assertSafeInitDest(root, file.relativePath);
    return { file, dest: safe.dest, exists: safe.exists };
  });

  for (const plan of plans) {
    planned.push(plan.dest);
    if (plan.exists) {
      skipped.push({ path: plan.dest, snippet: plan.file.snippet });
      continue;
    }
    if (opts.dryRun) continue;
    mkdirParentsSafe(root, plan.dest);
    try {
      writeFileSync(plan.dest, plan.file.contents, { encoding: "utf8", flag: "wx" });
    } catch (err) {
      if (nodeErrno(err) === "EEXIST") {
        refuseExisting(plan.file.relativePath);
      }
      throw new InitJailError(`init --agent cannot write ${plan.file.relativePath}`);
    }
    written.push(plan.dest);
  }

  return { written, skipped, planned };
}

export { MCP_SERVERS_JSON, VSCODE_SERVERS_JSON, AGENTS_SECTION, POINTER, CODEX_TOML, GEMINI_SETTINGS };
