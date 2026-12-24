// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { readdir, readFile, stat } from "node:fs/promises";
import { join, relative, sep } from "node:path";

export type FileKind =
  | "client"
  | "server"
  | "bundle"
  | "migration"
  | "env"
  | "config"
  | "other";

export interface IndexedFile {
  absPath: string;
  relPath: string;
  kind: FileKind;
  content: string;
}

const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  "coverage",
  ".turbo",
  ".cache",
  ".pnpm-store",
  "ondelan-scan-patches",
  ".firebase",
]);

const SKIP_FILES = new Set([
  "ondelan-scan-report.md",
  "ondelan-scan-report.html",
  "ondelan-scan-report.json",
  ".ondelan-scan-ownership",
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml",
]);

const TEXT_EXT = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".json",
  ".sql",
  ".html",
  ".htm",
  ".env",
  ".vue",
  ".svelte",
  ".astro",
  ".toml",
  ".yml",
  ".yaml",
  ".mdx",
  ".md",
  ".rules",
]);

const MAX_BYTES = 2_000_000;

function extOf(name: string): string {
  const i = name.lastIndexOf(".");
  return i >= 0 ? name.slice(i).toLowerCase() : "";
}

export function classify(relPath: string, content: string): FileKind {
  const norm = relPath.split(sep).join("/");
  const base = norm.split("/").pop() ?? "";

  if (/(^|\/)supabase\/migrations\/.+\.sql$/i.test(norm)) return "migration";
  if (base.startsWith(".env") || base === ".env") return "env";
  if (
    /(^|\/)(mcp\.json|claude_desktop_config\.json|\.mcp\.json)$/i.test(norm) ||
    /(^|\/)\.cursor\/mcp\.json$/i.test(norm)
  ) {
    return "config";
  }

  if (
    /(^|\/)(\.next\/static|dist|build|out)\//i.test(norm) ||
    /(^|\/)public\//i.test(norm)
  ) {
    return "bundle";
  }

  if (/(^|\/)\.next\/server\//i.test(norm)) return "server";

  if (
    /(^|\/)(app|pages)\/api\//i.test(norm) ||
    /(^|\/)supabase\/functions\//i.test(norm) ||
    /(^|\/)server\//i.test(norm) ||
    /\.server\.(t|j)sx?$/i.test(base) ||
    /(^|\/)route\.(t|j)sx?$/i.test(norm)
  ) {
    return "server";
  }

  if (/^["']use server["']/.test(content.trim())) return "server";
  if (/^["']use client["']/.test(content.trim())) return "client";

  if (/\.(tsx|jsx|vue|svelte|astro)$/i.test(base)) return "client";
  if (/\.(html|htm)$/i.test(base)) return "client";

  return "other";
}

export async function indexProject(root: string): Promise<IndexedFile[]> {
  const out: IndexedFile[] = [];

  async function walk(dir: string): Promise<void> {
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const abs = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        if (entry.name === ".next") {
          await walk(join(abs, "static")).catch(() => undefined);
          await walk(join(abs, "server")).catch(() => undefined);
          continue;
        }
        await walk(abs);
        continue;
      }
      if (!entry.isFile()) continue;
      if (SKIP_FILES.has(entry.name)) continue;
      if (entry.name.startsWith("ondelan-scan-report.")) continue;
      const ext = extOf(entry.name);
      const isEnv = entry.name === ".env" || entry.name.startsWith(".env.");
      const specialName =
        entry.name === "SKILL.md" ||
        entry.name === ".gitignore" ||
        entry.name === "config.toml" ||
        entry.name.endsWith(".rules") ||
        entry.name === "settings.json" ||
        entry.name === "settings.local.json";
      if (!TEXT_EXT.has(ext) && !isEnv && !entry.name.endsWith(".map") && !specialName) continue;

      let st;
      try {
        st = await stat(abs);
      } catch {
        continue;
      }
      if (st.size > MAX_BYTES) continue;

      let content: string;
      try {
        content = await readFile(abs, "utf8");
      } catch {
        continue;
      }
      if (content.includes("\u0000")) continue;

      const relPath = relative(root, abs);
      out.push({
        absPath: abs,
        relPath,
        kind: classify(relPath, content),
        content,
      });
    }
  }

  await walk(root);
  return out;
}

export function lineAt(content: string, index: number): number {
  if (index <= 0) return 1;
  let line = 1;
  for (let i = 0; i < index && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

export function evidence(file: IndexedFile, index: number): string {
  return `${file.relPath.split(sep).join("/")}:${lineAt(file.content, index)}`;
}
