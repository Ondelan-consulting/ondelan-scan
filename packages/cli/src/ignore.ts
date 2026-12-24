// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { matchGlob } from "./glob.js";

export interface IgnoreRule {
  glob: string;
  reason: string;
}

const IGNORE_FILE = ".ondelan-scanignore";

export function loadScanIgnore(root: string): IgnoreRule[] {
  const p = join(root, IGNORE_FILE);
  if (!existsSync(p)) return [];
  const rules: IgnoreRule[] = [];
  let pendingReason: string | undefined;
  for (const raw of readFileSync(p, "utf8").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) {
      pendingReason = undefined;
      continue;
    }
    if (line.startsWith("#")) {
      const r = /reason:\s*(.+)$/i.exec(line);
      if (r?.[1]) pendingReason = r[1].trim();
      continue;
    }
    const inline = /^(.*?)\s+#\s*(?:reason:\s*)?(.+)$/i.exec(line);
    const glob = (inline?.[1] ?? line).trim();
    const reason = (inline?.[2] ?? pendingReason ?? "").trim();
    if (!glob || !reason) continue;
    rules.push({ glob, reason });
  }
  return rules;
}

export function matchingIgnore(relPath: string, rules: IgnoreRule[]): IgnoreRule | undefined {
  const n = relPath.replace(/\\/g, "/");
  return rules.find((r) => matchGlob(n, r.glob) || (r.glob.endsWith("/**") && matchGlob(n, `${r.glob}*`)));
}

export function evidencePath(evidence: string): string {
  const cut = evidence.split(" (commit")[0] ?? evidence;
  const idx = cut.lastIndexOf(":");
  if (idx <= 0) return cut.replace(/\\/g, "/");
  const maybeLine = cut.slice(idx + 1);
  if (/^\d+$/.test(maybeLine)) return cut.slice(0, idx).replace(/\\/g, "/");
  return cut.replace(/\\/g, "/");
}
