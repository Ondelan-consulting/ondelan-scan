// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { finding, type Check, type Finding } from "../types.js";

const ROOTS = [".claude/skills", ".claude/plugins", ".cursor/skills", ".cursor/plugins", "skills"];
const BAD = /\.(dll|exe|so|dylib|bat|cmd|ps1|scr)$/i;

function walkFiles(dir: string, relBase: string, out: string[]): void {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    const abs = join(dir, entry.name);
    const rel = relBase ? `${relBase}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      walkFiles(abs, rel, out);
      continue;
    }
    if (entry.isFile() && BAD.test(entry.name)) {
      try {
        if (statSync(abs).isFile()) out.push(rel.replace(/\\/g, "/"));
      } catch {
        /* skip */
      }
    }
  }
}

const check: Check = {
  meta: {
    id: "skill-binaries",
    skill: "S17",
    title: "Agent skill folders that ship binaries or scripts",
    severity: "critical",
    category: "mcp-agent",
    description: "Inventories .claude/skills and .cursor/skills for bundled DLLs, EXEs, and script droppers (TrojanPony class).",
    modes: ["static"],
    references: [
      {
        title: "TrojanPony fake Claude Code skills",
        url: "https://webcode.tools/news/fake-claude-code-skills-spread-mopsstealer-malware-across-487-github-repos/",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const root of ROOTS) {
      const hits: string[] = [];
      walkFiles(join(ctx.root, root), root, hits);
      for (const rel of hits) {
        findings.push(
          finding(check.meta, {
            title: `Skill folder contains ${rel}`,
            evidence: rel,
            message: "Agent skills should be markdown instructions, not binaries. This is the TrojanPony dropper pattern.",
            fix: "Delete the binary, rotate credentials, reinstall the skill from a person you trust. Suggested, unreviewed.",
          }),
        );
      }
    }
    return findings;
  },
};

export default check;
