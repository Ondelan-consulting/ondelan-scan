// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { evidence } from "../walk.js";
import { matchGlob } from "../glob.js";
import { finding, type Category, type Check, type CheckMode, type Finding } from "../checks/types.js";
import { asRule, parseSimpleYaml, type YamlRule } from "./parse.js";
import { findSkillsDir } from "../skills-dir.js";

const CATEGORIES = new Set<Category>([
  "exposed-keys",
  "rls-leaks",
  "stripe",
  "llm-spend",
  "prompt-injection",
  "mcp-agent",
  "unauthenticated-routes",
  "cors",
  "live-db",
  "active",
  "firebase",
  "supply-chain",
  "checklist",
]);

function toCheck(rule: YamlRule): Check {
  const category = CATEGORIES.has(rule.category as Category) ? (rule.category as Category) : "exposed-keys";
  const mode = (rule.mode === "live-db" || rule.mode === "db-readonly" ? "live-db" : rule.mode === "active" ? "active" : "static") as CheckMode;
  const meta = {
    id: rule.id,
    title: rule.title,
    severity: rule.severity,
    category,
    description: rule.description ?? rule.title,
    modes: [mode],
    skill: rule.skill || undefined,
    references: rule.source_url ? [{ title: rule.source_title || rule.skill, url: rule.source_url }] : [],
  };
  const compiled = rule.patterns.flatMap((pat) => {
    if (!pat.regex) return [];
    try {
      const flags = pat.flags?.includes("g") ? pat.flags : `${pat.flags ?? ""}g`;
      return [{ glob: pat.glob, message: pat.message, re: new RegExp(pat.regex, flags) }];
    } catch {
      return [];
    }
  });
  const check: Check = {
    meta,
    async detect(ctx) {
      const findings: Finding[] = [];
      for (const file of ctx.files) {
        if (file.kind === "bundle") continue;
        for (const pat of compiled) {
          if (!matchGlob(file.relPath, pat.glob)) continue;
          const re = pat.re;
          re.lastIndex = 0;
          let m: RegExpExecArray | null;
          while ((m = re.exec(file.content)) !== null) {
            findings.push(
              finding(meta, {
                title: rule.title,
                evidence: evidence(file, m.index),
                message: pat.message || rule.title,
                fix: `${rule.fix} (suggested, unreviewed)`,
              }),
            );
            if (m[0].length === 0) re.lastIndex++;
            if (findings.length > 20) break;
          }
        }
      }
      return findings;
    },
  };
  return check;
}

export function loadYamlChecks(): Check[] {
  const dir = findSkillsDir();
  if (!dir) return [];
  let names: string[] = [];
  try {
    names = readdirSync(dir).filter((n) => n.endsWith(".yaml") || n.endsWith(".yml"));
  } catch {
    return [];
  }
  const out: Check[] = [];
  for (const name of names) {
    try {
      const text = readFileSync(join(dir, name), "utf8");
      const rule = asRule(parseSimpleYaml(text));
      if (!rule.id || !rule.patterns.length) continue;
      out.push(toCheck(rule));
    } catch {
      /* skip broken rule files */
    }
  }
  return out;
}
