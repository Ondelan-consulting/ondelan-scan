// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

function isYamlName(name: string): boolean {
  return name.endsWith(".yaml") || name.endsWith(".yml");
}

function hasYaml(dir: string, depth = 0): boolean {
  if (depth > 3) return false;
  try {
    const names = readdirSync(dir, { withFileTypes: true });
    if (names.some((n) => n.isFile() && isYamlName(n.name))) return true;
    return names.some((n) => n.isDirectory() && !n.name.startsWith(".") && hasYaml(join(dir, n.name), depth + 1));
  } catch {
    return false;
  }
}

function pkgName(dir: string): string | undefined {
  try {
    const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8")) as { name?: string };
    return pkg.name;
  } catch {
    return undefined;
  }
}

/** Locate packaged or repo `skills/*.yaml`. Prefer the monorepo root over a generated copy. */
export function findSkillsDir(from: string = fileURLToPath(import.meta.url)): string | undefined {
  let dir = dirname(from);
  let nearest: string | undefined;
  for (let i = 0; i < 10; i++) {
    const skills = join(dir, "skills");
    if (hasYaml(skills)) {
      nearest ??= skills;
      if (pkgName(dir) === "ondelan-scan-monorepo") return skills;
    }
    dir = dirname(dir);
  }
  return nearest;
}

export interface CanonicalSkill {
  slug: string;
  contents: string;
}

/** Every `skills/<slug>/SKILL.md`. This is the single source of truth for Cursor and Claude Code. */
export function listCanonicalSkills(from?: string): CanonicalSkill[] {
  const dir = findSkillsDir(from);
  if (!dir) return [];
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return [];
  }
  const out: CanonicalSkill[] = [];
  for (const entry of entries) {
    if (!entry.isDirectory() || entry.name.startsWith(".")) continue;
    const skillMd = join(dir, entry.name, "SKILL.md");
    try {
      if (!statSync(skillMd).isFile()) continue;
      out.push({ slug: entry.name, contents: readFileSync(skillMd, "utf8") });
    } catch {
      /* skip dirs without SKILL.md */
    }
  }
  out.sort((a, b) => a.slug.localeCompare(b.slug));
  return out;
}

/** YAML detector rules at `skills/*.yaml` and co-located `skills/<id>/*.yaml`. */
export function listYamlRuleFiles(dir: string): string[] {
  const out: string[] = [];
  function walk(current: string, depth: number): void {
    if (depth > 3) return;
    let names;
    try {
      names = readdirSync(current, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of names) {
      if (entry.isDirectory() && !entry.name.startsWith(".")) {
        walk(join(current, entry.name), depth + 1);
      } else if (entry.isFile() && isYamlName(entry.name)) {
        out.push(join(current, entry.name));
      }
    }
  }
  walk(dir, 0);
  out.sort((a, b) => a.localeCompare(b));
  return out;
}
