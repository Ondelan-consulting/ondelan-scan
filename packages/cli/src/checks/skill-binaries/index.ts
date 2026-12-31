// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { collectSkillFiles, skillEvidence } from "../_shared/skill-scan.js";
import { finding, type Check, type Finding } from "../types.js";

const KIND_LABEL: Record<string, string> = {
  elf: "ELF",
  macho: "Mach-O",
  pe: "PE",
};

const check: Check = {
  meta: {
    id: "skill-binaries",
    skill: "S17",
    title: "Native executables bundled in agent skill folders",
    severity: "high",
    category: "mcp-agent",
    description:
      "Flags ELF, Mach-O, or PE files inside any directory that contains SKILL.md (including the scan root) and under conventional skill trees. Detection uses file headers, not extensions. Evidence of a bundled executable, not a malware verdict.",
    modes: ["static"],
    references: [
      {
        title: "Snyk: Re-Assessing the Security of the Agent Skill Ecosystem",
        url: "https://research.snyk.io/blog/skill-analysis/",
      },
      {
        title: "TrojanPony fake Claude Code skills",
        url: "https://webcode.tools/news/fake-claude-code-skills-spread-mopsstealer-malware-across-487-github-repos/",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    const files = await collectSkillFiles(ctx.root, {
      maxFiles: ctx.files.length > 0 ? Math.max(4000, ctx.files.length) : 4000,
      indexed: ctx.files,
    });
    for (const file of files) {
      if (file.kind !== "native" || !file.nativeKind) continue;
      const label = KIND_LABEL[file.nativeKind] ?? file.nativeKind;
      findings.push(
        finding(check.meta, {
          ruleId: `native-${file.nativeKind}`,
          severity: "high",
          title: `Skill folder contains a ${label} executable`,
          evidence: skillEvidence(file),
          message: `${file.relPath.replace(/\\/g, "/")} starts with a ${label} header. Agent skills that ship native binaries can run code the user cannot review from the markdown. This is evidence of a bundled executable, not a verdict that the file is malware.`,
          fix: "Remove the binary from the skill, or replace it with reviewed source. Reinstall the skill from a publisher you trust. Suggested, unreviewed.",
        }),
      );
    }
    return findings;
  },
};

export default check;
