// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { existsSync } from "node:fs";
import { lstat, open, readdir, readFile, realpath, stat } from "node:fs/promises";
import { dirname, join, relative, resolve, sep } from "node:path";
import { SKIP_DIRS, type IndexedFile } from "../../walk.js";

/** Conventional trees that already shipped binaries before SKILL.md discovery. */
export const CONVENTIONAL_SKILL_ROOTS = [
  ".claude/skills",
  ".claude/plugins",
  ".cursor/skills",
  ".cursor/plugins",
  ".agents/skills",
  "skills",
] as const;

/** Coverage trees are not skill payload. dist/build/out inside a skill package are inspected. */
const SKILL_SKIP_DIRS = new Set(["coverage"]);

const MAGIC_BYTES = 4096;
const DEFAULT_MAX_FILES = 4000;
const DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_WALK_DIRS = 8000;

export const SCRIPT_EXT = new Set([
  ".py",
  ".sh",
  ".bash",
  ".zsh",
  ".ps1",
  ".bat",
  ".cmd",
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".jsx",
  ".tsx",
  ".rb",
  ".pl",
  ".php",
]);

const TEXT_EXT = new Set([
  ...SCRIPT_EXT,
  ".md",
  ".mdx",
  ".txt",
  ".json",
  ".yml",
  ".yaml",
  ".toml",
  ".html",
  ".htm",
  ".xml",
  ".env",
  ".cfg",
  ".ini",
  ".rules",
]);

export type NativeKind = "elf" | "macho" | "pe";

export interface SkillPackage {
  absPath: string;
  relPath: string;
}

export interface SkillFile {
  absPath: string;
  relPath: string;
  /** Skill package rel, or a conventional root when the file is not under a SKILL.md dir. */
  packageRel: string;
  kind: "text" | "native" | "other";
  nativeKind?: NativeKind;
  /** Present for text files only. Never a binary dump. */
  content?: string;
}

export interface SkillScanLimits {
  maxFiles?: number;
  maxFileBytes?: number;
  /**
   * Walker-indexed text files. When present, .py/.go/.sh and other walk.ts
   * extensions are reused instead of being read a second time. Natives and
   * extensions the walker does not index are still collected here.
   */
  indexed?: IndexedFile[];
}

function isInsideRoot(rootReal: string, targetReal: string): boolean {
  const prefix = rootReal.endsWith(sep) ? rootReal : rootReal + sep;
  return targetReal === rootReal || targetReal.startsWith(prefix);
}

function extOf(name: string): string {
  const i = name.lastIndexOf(".");
  return i >= 0 ? name.slice(i).toLowerCase() : "";
}

function relOf(rootAbs: string, abs: string): string {
  return relative(rootAbs, abs).split(sep).join("/") || ".";
}

function isTextName(name: string): boolean {
  if (name === "SKILL.md" || name === ".env" || name.startsWith(".env.")) return true;
  if (name === "CLAUDE.md" || name === "AGENTS.md" || name.endsWith(".rules")) return true;
  return TEXT_EXT.has(extOf(name));
}

function isScriptName(name: string): boolean {
  return SCRIPT_EXT.has(extOf(name));
}

/** ELF / Mach-O / PE from a bounded prefix. Never executes the buffer. */
export function nativeKindFromPrefix(buf: Buffer): NativeKind | undefined {
  if (buf.length < 4) return undefined;

  if (buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
    return "elf";
  }

  const machoLe = buf.readUInt32LE(0);
  if (machoLe === 0xfeedface || machoLe === 0xfeedfacf || machoLe === 0xcefaedfe || machoLe === 0xcffaedfe) {
    return "macho";
  }
  // Fat Mach-O is CAFEBABE; Java class files use the same magic. nfat_arch is small.
  if (buf.length >= 8 && buf.readUInt32BE(0) === 0xcafebabe) {
    const nFat = buf.readUInt32BE(4);
    if (nFat >= 1 && nFat <= 16) return "macho";
  }
  if (buf.length >= 8 && buf.readUInt32BE(0) === 0xbebafeca) {
    const nFat = buf.readUInt32LE(4);
    if (nFat >= 1 && nFat <= 16) return "macho";
  }

  if (buf[0] === 0x4d && buf[1] === 0x5a && buf.length >= 0x40) {
    const eLfanew = buf.readUInt32LE(0x3c);
    if (eLfanew >= 0x40 && eLfanew + 4 <= buf.length && eLfanew <= 0x400) {
      if (buf[eLfanew] === 0x50 && buf[eLfanew + 1] === 0x45 && buf[eLfanew + 2] === 0 && buf[eLfanew + 3] === 0) {
        return "pe";
      }
    }
  }

  return undefined;
}

/** Inert headers for tests. Not valid programs. */
export function syntheticNativeHeader(kind: NativeKind): Buffer {
  if (kind === "elf") {
    const b = Buffer.alloc(64, 0);
    b[0] = 0x7f;
    b[1] = 0x45;
    b[2] = 0x4c;
    b[3] = 0x46;
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    return b;
  }
  if (kind === "macho") {
    const b = Buffer.alloc(32, 0);
    b.writeUInt32LE(0xfeedfacf, 0);
    return b;
  }
  const b = Buffer.alloc(0x80, 0);
  b[0] = 0x4d;
  b[1] = 0x5a;
  b.writeUInt32LE(0x40, 0x3c);
  b[0x40] = 0x50;
  b[0x41] = 0x45;
  b[0x42] = 0;
  b[0x43] = 0;
  return b;
}

async function readPrefix(abs: string, n: number): Promise<Buffer | undefined> {
  let fh;
  try {
    fh = await open(abs, "r");
    const buf = Buffer.alloc(n);
    const { bytesRead } = await fh.read(buf, 0, n, 0);
    return buf.subarray(0, bytesRead);
  } catch {
    return undefined;
  } finally {
    if (fh) await fh.close().catch(() => undefined);
  }
}

async function safeReal(abs: string, rootReal: string): Promise<string | undefined> {
  try {
    const real = await realpath(abs);
    if (!isInsideRoot(rootReal, real)) return undefined;
    return real;
  } catch {
    return undefined;
  }
}

/**
 * Every directory that directly contains SKILL.md, including the scan root.
 * Conventional skill trees are not packages unless they have SKILL.md.
 */
export async function findSkillPackages(root: string): Promise<SkillPackage[]> {
  const rootAbs = resolve(root);
  let rootReal: string;
  try {
    rootReal = await realpath(rootAbs);
  } catch {
    return [];
  }
  const out: SkillPackage[] = [];
  const seen = new Set<string>();
  let dirs = 0;

  const add = (abs: string) => {
    const rel = relOf(rootAbs, abs);
    if (seen.has(rel)) return;
    seen.add(rel);
    out.push({ absPath: abs, relPath: rel });
  };

  if (existsSync(join(rootAbs, "SKILL.md"))) add(rootAbs);

  async function walk(dir: string): Promise<void> {
    if (dirs >= MAX_WALK_DIRS) return;
    dirs += 1;
    const dirReal = await safeReal(dir, rootReal);
    if (!dirReal) return;
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (dirs >= MAX_WALK_DIRS) return;
      const abs = join(dir, entry.name);
      let isLink = entry.isSymbolicLink();
      let isDir = entry.isDirectory();
      let isFile = entry.isFile();
      if (!isLink && !isDir && !isFile) {
        try {
          const st = await lstat(abs);
          isLink = st.isSymbolicLink();
          isDir = st.isDirectory();
          isFile = st.isFile();
        } catch {
          continue;
        }
      }
      if (isLink) {
        let followed;
        try {
          followed = await stat(abs);
        } catch {
          continue;
        }
        if (followed.isDirectory()) {
          if (SKIP_DIRS.has(entry.name) || SKILL_SKIP_DIRS.has(entry.name)) continue;
          await walk(abs);
        } else if (followed.isFile() && entry.name === "SKILL.md") {
          add(dirname(abs));
        }
        continue;
      }
      if (isDir) {
        if (SKIP_DIRS.has(entry.name) || SKILL_SKIP_DIRS.has(entry.name)) continue;
        await walk(abs);
        continue;
      }
      if (isFile && entry.name === "SKILL.md") add(dirname(abs));
    }
  }

  await walk(rootAbs);
  out.sort((a, b) => a.relPath.localeCompare(b.relPath));
  return out;
}

function packageFor(rel: string, packages: SkillPackage[]): SkillPackage | undefined {
  const n = rel.replace(/\\/g, "/");
  let best: SkillPackage | undefined;
  for (const p of packages) {
    if (p.relPath === ".") {
      best ??= p;
      continue;
    }
    if (n === p.relPath || n.startsWith(`${p.relPath}/`)) {
      if (!best || best.relPath === "." || p.relPath.length > best.relPath.length) best = p;
    }
  }
  return best;
}

export function isUnderSkillPackage(rel: string, packages: SkillPackage[]): boolean {
  return Boolean(packageFor(rel, packages));
}

export function isScriptPath(rel: string): boolean {
  const base = rel.replace(/\\/g, "/").split("/").pop() ?? rel;
  return isScriptName(base);
}

async function collectFromDir(
  dir: string,
  rootAbs: string,
  rootReal: string,
  packageRel: string,
  packages: SkillPackage[],
  out: SkillFile[],
  seen: Set<string>,
  limits: { maxFiles: number; maxFileBytes: number },
  nativesOnly: boolean,
): Promise<void> {
  if (out.length >= limits.maxFiles) return;
  const dirReal = await safeReal(dir, rootReal);
  if (!dirReal) return;
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (out.length >= limits.maxFiles) return;
    const abs = join(dir, entry.name);
    let isLink = entry.isSymbolicLink();
    let isDir = entry.isDirectory();
    let isFile = entry.isFile();
    if (!isLink && !isDir && !isFile) {
      try {
        const st = await lstat(abs);
        isLink = st.isSymbolicLink();
        isDir = st.isDirectory();
        isFile = st.isFile();
      } catch {
        continue;
      }
    }
    if (isLink) {
      let followed;
      try {
        followed = await stat(abs);
      } catch {
        continue;
      }
        if (followed.isDirectory()) {
          if (SKIP_DIRS.has(entry.name) || SKILL_SKIP_DIRS.has(entry.name)) continue;
          await collectFromDir(abs, rootAbs, rootReal, packageRel, packages, out, seen, limits, nativesOnly);
      } else if (followed.isFile()) {
        const targetReal = await safeReal(abs, rootReal);
        if (!targetReal) continue;
        await addFile(abs, rootAbs, packageRel, packages, out, seen, limits, nativesOnly);
      }
      continue;
    }
    if (isDir) {
      if (SKIP_DIRS.has(entry.name) || SKILL_SKIP_DIRS.has(entry.name)) continue;
      await collectFromDir(abs, rootAbs, rootReal, packageRel, packages, out, seen, limits, nativesOnly);
      continue;
    }
    if (isFile) await addFile(abs, rootAbs, packageRel, packages, out, seen, limits, nativesOnly);
  }
}

async function addFile(
  abs: string,
  rootAbs: string,
  packageRel: string,
  packages: SkillPackage[],
  out: SkillFile[],
  seen: Set<string>,
  limits: { maxFiles: number; maxFileBytes: number },
  nativesOnly: boolean,
): Promise<void> {
  const rel = relOf(rootAbs, abs);
  if (seen.has(rel)) return;
  if (out.length >= limits.maxFiles) return;
  let st;
  try {
    st = await stat(abs);
  } catch {
    return;
  }
  if (!st.isFile()) return;

  const prefix = await readPrefix(abs, MAGIC_BYTES);
  if (!prefix) return;
  const native = nativeKindFromPrefix(prefix);
  if (native) {
    seen.add(rel);
    out.push({
      absPath: abs,
      relPath: rel,
      packageRel,
      kind: "native",
      nativeKind: native,
    });
    return;
  }
  if (nativesOnly) return;
  const base = rel.split("/").pop() ?? rel;
  if (!isTextName(base)) return;
  if (prefix.includes(0)) return;
  if (st.size > limits.maxFileBytes) return;
  let content: string;
  try {
    content = await readFile(abs, "utf8");
  } catch {
    return;
  }
  if (content.includes("\u0000")) return;
  seen.add(rel);
  const pkg = packageFor(rel, packages);
  out.push({
    absPath: abs,
    relPath: rel,
    packageRel: pkg?.relPath ?? packageRel,
    kind: "text",
    content,
  });
}

/**
 * Text files inside SKILL.md packages, plus native executables there and under
 * conventional skill roots. Other checks keep using walk.ts; this does not
 * duplicate walker reads of .py/.go/.sh when `indexed` is passed.
 */
export async function collectSkillFiles(root: string, limits: SkillScanLimits = {}): Promise<SkillFile[]> {
  const maxFiles = limits.maxFiles ?? DEFAULT_MAX_FILES;
  const maxFileBytes = limits.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const rootAbs = resolve(root);
  let rootReal: string;
  try {
    rootReal = await realpath(rootAbs);
  } catch {
    return [];
  }
  const packages = await findSkillPackages(rootAbs);
  const out: SkillFile[] = [];
  const seen = new Set<string>();
  const cap = { maxFiles, maxFileBytes };

  const indexed = limits.indexed;
  if (indexed && indexed.length > 0) {
    for (const f of indexed) {
      if (out.length >= maxFiles) break;
      const rel = f.relPath.replace(/\\/g, "/");
      if (seen.has(rel)) continue;
      if (!isUnderSkillPackage(rel, packages)) continue;
      seen.add(rel);
      const pkg = packageFor(rel, packages);
      out.push({
        absPath: f.absPath,
        relPath: rel,
        packageRel: pkg?.relPath ?? ".",
        kind: "text",
        content: f.content,
      });
    }
  }

  for (const pkg of packages) {
    await collectFromDir(pkg.absPath, rootAbs, rootReal, pkg.relPath, packages, out, seen, cap, false);
  }

  for (const conv of CONVENTIONAL_SKILL_ROOTS) {
    const abs = join(rootAbs, conv);
    if (!existsSync(abs)) continue;
    await collectFromDir(abs, rootAbs, rootReal, conv, packages, out, seen, cap, true);
  }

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

export function skillEvidence(file: SkillFile, index?: number): string {
  const rel = file.relPath.replace(/\\/g, "/");
  if (index === undefined || file.content === undefined) return rel;
  return `${rel}:${lineAt(file.content, index)}`;
}

export function isMinifiedJsName(rel: string): boolean {
  const base = rel.replace(/\\/g, "/").split("/").pop() ?? rel;
  return /\.min\.(js|mjs|cjs)$/i.test(base) || /\.bundle\.js$/i.test(base);
}
