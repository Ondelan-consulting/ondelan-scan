// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

function hasYaml(dir: string): boolean {
  try {
    return readdirSync(dir).some((n) => n.endsWith(".yaml") || n.endsWith(".yml"));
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
