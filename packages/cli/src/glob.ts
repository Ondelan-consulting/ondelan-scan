// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

/** Minimal glob: `**`, `*`, and `{a,b}` braces. Paths use `/`. */
const GLOB_CACHE = new Map<string, RegExp[]>();

export function matchGlob(relPath: string, glob: string): boolean {
  const path = relPath.replace(/\\/g, "/");
  let compiled = GLOB_CACHE.get(glob);
  if (!compiled) {
    compiled = expandBraces(glob).map((g) => globToRegExp(g));
    GLOB_CACHE.set(glob, compiled);
  }
  return compiled.some((re) => re.test(path));
}

function expandBraces(glob: string): string[] {
  const m = /\{([^}]+)\}/.exec(glob);
  if (!m || m.index === undefined) return [glob];
  const parts = m[1]!.split(",");
  const out: string[] = [];
  for (const p of parts) {
    const next = glob.slice(0, m.index) + p + glob.slice(m.index + m[0].length);
    out.push(...expandBraces(next));
  }
  return out;
}

function globToRegExp(glob: string): RegExp {
  let i = 0;
  let re = "^";
  while (i < glob.length) {
    if (glob.startsWith("**/", i)) {
      re += "(?:.*/)?";
      i += 3;
      continue;
    }
    if (glob[i] === "*" && glob[i + 1] === "*") {
      re += ".*";
      i += 2;
      continue;
    }
    if (glob[i] === "*") {
      re += "[^/]*";
      i += 1;
      continue;
    }
    if (glob[i] === "?") {
      re += "[^/]";
      i += 1;
      continue;
    }
    re += glob[i]!.replace(/[.+^${}()|[\]\\]/g, "\\$&");
    i += 1;
  }
  re += "$";
  return new RegExp(re, "i");
}
