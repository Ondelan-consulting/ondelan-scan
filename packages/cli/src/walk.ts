// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { accessSync, constants, existsSync, lstatSync, statSync } from "node:fs";
import { lstat, readdir, readFile, realpath, stat } from "node:fs/promises";
import { join, relative, resolve, sep } from "node:path";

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

export interface WalkSkip {
  relPath: string;
  reason: string;
}

export interface WalkLimits {
  maxFiles: number;
  maxBytes: number;
  maxFileBytes: number;
}

export interface IndexOptions extends Partial<WalkLimits> {
  /** Count of indexed files only. Never a path or file body. */
  onIndexed?: (count: number) => void;
  /** Return a skip reason to not index a file or not descend into a directory. */
  skipPath?: (relPath: string, type: "file" | "dir") => string | undefined;
}

export const DEFAULT_MAX_FILES = 8000;
export const DEFAULT_MAX_BYTES = 50 * 1024 * 1024;
export const DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024;

export const DEFAULT_WALK_LIMITS: WalkLimits = {
  maxFiles: DEFAULT_MAX_FILES,
  maxBytes: DEFAULT_MAX_BYTES,
  maxFileBytes: DEFAULT_MAX_FILE_BYTES,
};

export interface ProjectIndex {
  files: IndexedFile[];
  skipped: WalkSkip[];
  /** Set when the walk stopped because a cap was reached. Starts with "Scan truncated". */
  truncated?: string;
}

export class ScanPathError extends Error {
  readonly exitCode = 2;
  constructor(message: string) {
    super(message);
    this.name = "ScanPathError";
  }
}

/**
 * Prune these before readdir of their children. `dist` / `build` / `out` and
 * `.next/static` are NOT skipped: client bundles are where leaked `sk_` keys show up.
 */
export const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  "coverage",
  ".turbo",
  ".cache",
  ".pnpm-store",
  "ondelan-scan-patches",
  ".ondelan",
  ".firebase",
  ".venv",
  "venv",
  "vendor",
  "target",
  ".nuxt",
  ".svelte-kit",
  ".expo",
  ".vercel",
  ".output",
  "__pycache__",
  "Pods",
  "DerivedData",
  "bower_components",
  ".parcel-cache",
  ".vite",
  ".nyc_output",
  ".mypy_cache",
  ".pytest_cache",
  ".ruff_cache",
  ".tox",
  "jspm_packages",
  ".gradle",
  ".yarn",
  "site-packages",
]);

const SKIP_FILES = new Set([
  "ondelan-scan-report.md",
  "ondelan-scan-report.html",
  "ondelan-scan-report.json",
  ".ondelan-scan-ownership",
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "Cargo.lock",
  "poetry.lock",
  "composer.lock",
  "Gemfile.lock",
  "bun.lock",
  "bun.lockb",
  "go.sum",
  "Pipfile.lock",
  "uv.lock",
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
  // Indexed for crypto and similar checks. LLM spend/rate checks must not
  // treat these as JS surfaces (filter with AUX_INDEXED_LANG / CODE_FILE).
  ".py",
  ".go",
  ".sh",
  ".bash",
  ".zsh",
]);

export function scanTruncatedNote(flag: "--max-files" | "--max-bytes", limit: number): string {
  return `Scan truncated: reached ${flag} (${limit}). Remaining paths were not indexed.`;
}

function extOf(name: string): string {
  const i = name.lastIndexOf(".");
  return i >= 0 ? name.slice(i).toLowerCase() : "";
}

function isInsideRoot(rootReal: string, targetReal: string): boolean {
  const prefix = rootReal.endsWith(sep) ? rootReal : rootReal + sep;
  return targetReal === rootReal || targetReal.startsWith(prefix);
}

export function assertProjectRoot(path: string): string {
  const abs = resolve(path);
  if (!existsSync(abs)) {
    throw new ScanPathError(`--path not found: ${abs}`);
  }
  let st;
  try {
    st = statSync(abs);
  } catch {
    throw new ScanPathError(`--path is not readable: ${abs}`);
  }
  if (!st.isDirectory()) {
    throw new ScanPathError(`--path is a file, not a directory: ${abs}`);
  }
  try {
    accessSync(abs, constants.R_OK | constants.X_OK);
  } catch {
    throw new ScanPathError(`--path is not readable: ${abs}`);
  }
  try {
    lstatSync(abs);
  } catch {
    throw new ScanPathError(`--path is not readable: ${abs}`);
  }
  return abs;
}

/** Strip BOM, blank lines, and leading // or /* comments so `"use client"` after a comment still counts. */
export function stripLeadingTrivia(content: string): string {
  let s = content.replace(/^\uFEFF/, "");
  for (;;) {
    s = s.replace(/^[ \t\r\f\v]+/, "");
    if (s.startsWith("\n")) {
      s = s.slice(1);
      continue;
    }
    if (s.startsWith("//")) {
      const nl = s.indexOf("\n");
      s = nl === -1 ? "" : s.slice(nl + 1);
      continue;
    }
    if (s.startsWith("/*")) {
      const end = s.indexOf("*/");
      s = end === -1 ? "" : s.slice(end + 2);
      continue;
    }
    break;
  }
  return s;
}

export function leadingUseDirective(content: string): "client" | "server" | undefined {
  const s = stripLeadingTrivia(content);
  if (/^["']use client["']/.test(s)) return "client";
  if (/^["']use server["']/.test(s)) return "server";
  return undefined;
}

export function classify(relPath: string, content: string): FileKind {
  const norm = relPath.split(sep).join("/");
  const base = norm.split("/").pop() ?? "";

  if (/\.min\.(js|mjs|cjs)$/i.test(base) || /\.bundle\.js$/i.test(base)) return "bundle";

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

  if (/\b(?:from|import)\s+["']server-only["']/.test(content)) return "server";

  const directive = leadingUseDirective(content);
  if (directive === "server") return "server";
  if (directive === "client") return "client";

  if (/\.(tsx|jsx|vue|svelte|astro)$/i.test(base)) return "client";
  if (/\.(html|htm)$/i.test(base)) return "client";

  return "other";
}

function shouldIndexFile(name: string): boolean {
  if (SKIP_FILES.has(name)) return false;
  if (name.startsWith("ondelan-scan-report.")) return false;
  if (name.endsWith(".map")) return false;
  if (/\.min\.css$/i.test(name)) return false;
  const ext = extOf(name);
  const isEnv = name === ".env" || name.startsWith(".env.");
  const specialName =
    name === "SKILL.md" ||
    name === ".gitignore" ||
    name === "config.toml" ||
    name.endsWith(".rules") ||
    name === "settings.json" ||
    name === "settings.local.json";
  return TEXT_EXT.has(ext) || isEnv || specialName;
}

export async function indexProject(root: string, limits: IndexOptions = {}): Promise<ProjectIndex> {
  const maxFiles = limits.maxFiles ?? DEFAULT_MAX_FILES;
  const maxBytes = limits.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxFileBytes = limits.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const rootAbs = resolve(root);
  const files: IndexedFile[] = [];
  const skipped: WalkSkip[] = [];
  let truncated: string | undefined;
  let totalBytes = 0;
  let rootReal: string;
  try {
    rootReal = await realpath(rootAbs);
  } catch {
    throw new ScanPathError(`--path is not readable: ${rootAbs}`);
  }
  const seenDirs = new Set<string>();

  const relOf = (abs: string) => relative(rootAbs, abs).split(sep).join("/") || ".";

  const skip = (abs: string, reason: string) => {
    skipped.push({ relPath: relOf(abs), reason });
  };

  async function addFile(abs: string): Promise<void> {
    if (truncated) return;
    let st;
    try {
      st = await stat(abs);
    } catch {
      skip(abs, "unreadable");
      return;
    }
    if (st.size > maxFileBytes) {
      skip(abs, "too large");
      return;
    }
    if (files.length >= maxFiles) {
      truncated = scanTruncatedNote("--max-files", maxFiles);
      skip(abs, "scan truncated (--max-files)");
      return;
    }
    if (totalBytes + st.size > maxBytes) {
      truncated = scanTruncatedNote("--max-bytes", maxBytes);
      skip(abs, "scan truncated (--max-bytes)");
      return;
    }
    limits.onIndexed?.(files.length + 1);
    let content: string;
    try {
      content = await readFile(abs, "utf8");
    } catch {
      skip(abs, "unreadable");
      return;
    }
    if (content.includes("\u0000")) return;
    const relPath = relative(rootAbs, abs);
    files.push({
      absPath: abs,
      relPath,
      kind: classify(relPath, content),
      content,
    });
    totalBytes += st.size;
  }

  async function walk(dir: string): Promise<void> {
    if (truncated) return;
    let dirReal: string;
    try {
      dirReal = await realpath(dir);
    } catch {
      skip(dir, "unreadable");
      return;
    }
    if (!isInsideRoot(rootReal, dirReal)) {
      skip(dir, "symlink escapes project root");
      return;
    }
    if (seenDirs.has(dirReal)) {
      if (relOf(dir) !== relOf(dirReal)) skip(dir, "symlink cycle");
      return;
    }
    seenDirs.add(dirReal);

    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      skip(dir, "unreadable");
      return;
    }

    for (const entry of entries) {
      if (truncated) break;
      const abs = join(dir, entry.name);
      let isLink = entry.isSymbolicLink();
      let isDir = entry.isDirectory();
      let isFile = entry.isFile();
      // Dirent is enough on local disks. lstat only when the type is unknown.
      if (!isLink && !isDir && !isFile) {
        try {
          const st = await lstat(abs);
          isLink = st.isSymbolicLink();
          isDir = st.isDirectory();
          isFile = st.isFile();
        } catch {
          skip(abs, "unreadable");
          continue;
        }
      }

      if (isLink) {
        let followed;
        try {
          followed = await stat(abs);
        } catch {
          skip(abs, "unreadable symlink");
          continue;
        }
        if (followed.isDirectory()) {
          if (SKIP_DIRS.has(entry.name)) continue;
          const dirSkip = limits.skipPath?.(relOf(abs), "dir");
          if (dirSkip) {
            skip(abs, dirSkip);
            continue;
          }
          await walk(abs);
          continue;
        }
        if (followed.isFile()) {
          if (!shouldIndexFile(entry.name)) continue;
          const fileSkip = limits.skipPath?.(relOf(abs), "file");
          if (fileSkip) {
            skip(abs, fileSkip);
            continue;
          }
          let targetReal: string;
          try {
            targetReal = await realpath(abs);
          } catch {
            skip(abs, "unreadable symlink");
            continue;
          }
          if (!isInsideRoot(rootReal, targetReal)) {
            skip(abs, "symlink escapes project root");
            continue;
          }
          await addFile(abs);
        }
        continue;
      }

      if (isDir) {
        if (SKIP_DIRS.has(entry.name)) continue;
        const dirSkip = limits.skipPath?.(relOf(abs), "dir");
        if (dirSkip) {
          skip(abs, dirSkip);
          continue;
        }
        if (entry.name === ".next") {
          // Client leak surface only. Compiled `.next/server` is not shipped to the browser;
          // source is still scanned. `.next/cache` and the rest are skipped.
          await walk(join(abs, "static"));
          continue;
        }
        await walk(abs);
        continue;
      }
      if (!isFile) continue;
      if (!shouldIndexFile(entry.name)) continue;
      const fileSkip = limits.skipPath?.(relOf(abs), "file");
      if (fileSkip) {
        skip(abs, fileSkip);
        continue;
      }
      await addFile(abs);
    }
  }

  await walk(rootAbs);
  return { files, skipped, truncated };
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
