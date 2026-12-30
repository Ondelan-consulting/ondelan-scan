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

/** True when `.gitignore` already lists `.ondelan` (with or without leading/trailing slash). */
export function gitignoreIgnoresOndelan(root: string): boolean {
  const p = join(root, ".gitignore");
  if (!existsSync(p)) return false;
  try {
    for (const raw of readFileSync(p, "utf8").split(/\r?\n/)) {
      const hash = raw.indexOf("#");
      const line = (hash === -1 ? raw : raw.slice(0, hash)).trim();
      if (!line) continue;
      const n = line.replace(/\\/g, "/").replace(/\/+$/, "");
      if (n === ".ondelan" || n === "/.ondelan" || n === "**/.ondelan") return true;
      if (n === ".ondelan/**" || n === "/.ondelan/**") return true;
      if (n.endsWith("/.ondelan")) return true;
    }
  } catch {
    return false;
  }
  return false;
}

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
  let n = relPath.replace(/\\/g, "/").trim();
  if (n.startsWith("./")) n = n.slice(2);
  return rules.find((r) => matchGlob(n, r.glob) || (r.glob.endsWith("/**") && matchGlob(n, `${r.glob}*`)));
}

/** Directory prune only for explicit prefix globs. A star-star glob must not skip the whole tree. */
export function matchingDirIgnore(relDir: string, rules: IgnoreRule[]): IgnoreRule | undefined {
  const n = relDir.replace(/\\/g, "/").replace(/\/$/, "");
  if (!n || n === ".") return undefined;
  const base = n.split("/").pop() ?? n;
  return rules.find((r) => {
    const g = r.glob.replace(/\\/g, "/").replace(/\/$/, "");
    if (g === n || g === `${n}/**` || g === `${n}/**/*`) return true;
    if (g === `**/${base}` || g === `**/${base}/**` || g === `**/${base}/**/*`) return true;
    return false;
  });
}

export function evidencePath(evidence: string): string {
  const cut = evidence.split(" (commit")[0] ?? evidence;
  const idx = cut.lastIndexOf(":");
  if (idx <= 0) return cut.replace(/\\/g, "/");
  const maybeLine = cut.slice(idx + 1);
  if (/^\d+$/.test(maybeLine)) return cut.slice(0, idx).replace(/\\/g, "/");
  return cut.replace(/\\/g, "/");
}

export function evidenceLine(evidence: string): number | undefined {
  const cut = evidence.split(" (commit")[0] ?? evidence;
  const idx = cut.lastIndexOf(":");
  if (idx <= 0) return undefined;
  const maybeLine = cut.slice(idx + 1);
  if (/^\d+$/.test(maybeLine)) return Number(maybeLine);
  return undefined;
}

const FILE_EXT =
  /\.(ts|tsx|js|jsx|mjs|cjs|json|sql|html|htm|md|mdx|toml|yml|yaml|env|vue|svelte|astro|map|txt|css|scss|rules)$/i;
const KNOWN_FILE = /^(package\.json|Dockerfile|Makefile|LICENSE|NOTICE|SKILL\.md|\.gitignore|\.env|\.env\..+)$/i;

export type EvidenceLocation =
  | { kind: "file"; uri: string; startLine?: number }
  | { kind: "logical"; name: string; logicalKind: string };

/** Relative file paths only. Evidence that is a DB/HTTP/missing/dependency string is logical. */
export function isCleanRelativeFilePath(path: string): boolean {
  if (!path || path.length > 512) return false;
  if (/[\s()<>[\]{}]/.test(path)) return false;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(path)) return false;
  if (path.startsWith("/") || path.startsWith("\\")) return false;
  if (path.split(/[/\\]/).includes("..")) return false;
  const norm = path.replace(/\\/g, "/");
  const base = norm.split("/").pop() ?? norm;
  if (base.startsWith(".") && !base.includes(" ")) return true;
  if (KNOWN_FILE.test(base)) return true;
  return FILE_EXT.test(base);
}

export function evidenceLocation(evidence: string): EvidenceLocation {
  const blob = evidence.trim();
  const rawPath = evidencePath(evidence);
  const line = evidenceLine(evidence);
  if (/\(missing\)/i.test(blob)) {
    return { kind: "logical", name: blob, logicalKind: "missingFile" };
  }
  if (/^GET\s+/i.test(blob) || /^HEAD\s+/i.test(blob) || /^https?:\/\//i.test(blob) || /\bHTTP\s+\d{3}\b/.test(blob)) {
    return { kind: "logical", name: blob, logicalKind: "url" };
  }
  if (/\bdependency\s+/i.test(blob)) {
    return { kind: "logical", name: blob, logicalKind: "dependency" };
  }
  if (
    /\b(pg_class|pg_policies|role_table_grants|prosecdef|relrowsecurity|storage\.(buckets|objects)|reloptions)\b/i.test(
      blob,
    )
  ) {
    return { kind: "logical", name: blob, logicalKind: "database" };
  }
  const clean = rawPath.split(" (")[0]!.trim();
  if (isCleanRelativeFilePath(clean)) {
    return { kind: "file", uri: encodeURI(clean.replace(/\\/g, "/")), startLine: line };
  }
  return { kind: "logical", name: blob, logicalKind: "resource" };
}

const INLINE_IGNORE =
  /ondelan-ignore(?:-next-line)?(?:\s*:)?\s+([a-z0-9-]+)(?:\s+(?:--\s*)?(?:reason:\s*)?(.+))?/i;

export interface InlineIgnore {
  checkId: string;
  reason: string;
  nextLine: boolean;
}

export function parseInlineIgnore(line: string): InlineIgnore | undefined {
  const m = INLINE_IGNORE.exec(line);
  if (!m?.[1]) return undefined;
  const reason = (m[2] ?? "").trim().replace(/\*\/\s*$/, "").trim();
  if (reason.length < 3) return undefined;
  return {
    checkId: m[1],
    reason,
    nextLine: /ondelan-ignore-next-line/i.test(line),
  };
}

export function inlineIgnoreFor(content: string, checkId: string, line?: number): InlineIgnore | undefined {
  if (!line || line < 1) return undefined;
  const lines = content.split(/\r?\n/);
  const current = lines[line - 1] ?? "";
  const prev = line > 1 ? (lines[line - 2] ?? "") : "";
  const onThis = parseInlineIgnore(current);
  if (onThis && onThis.checkId === checkId) return onThis;
  const onPrev = parseInlineIgnore(prev);
  if (onPrev && onPrev.checkId === checkId) return onPrev;
  return undefined;
}

/** Same-line or previous-line `ondelan-ignore <checkId> -- reason: …`. No reason → not applied. */
export function findingIgnoredInline(content: string, checkId: string, line?: number): boolean {
  return Boolean(inlineIgnoreFor(content, checkId, line));
}

/**
 * Skill content is untrusted. An `ondelan-ignore` comment inside a skill must not
 * hide S17 findings. Project-root `.ondelan-scanignore` still applies (the owner wrote it).
 */
export const UNTRUSTED_SKILL_CHECK_IDS = new Set([
  "skill-binaries",
  "s17-malicious-skill-text",
  "skill-untrusted-code",
]);

export function skillCheckRefusesInlineIgnore(checkId: string): boolean {
  return UNTRUSTED_SKILL_CHECK_IDS.has(checkId);
}
