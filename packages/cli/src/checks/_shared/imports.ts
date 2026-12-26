// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import type { IndexedFile } from "../../walk.js";

const IMPORT_SPEC =
  /\bfrom\s*["']([^"']+)["']|\bimport\s*\(\s*["']([^"']+)["']\s*\)|\brequire\s*\(\s*["']([^"']+)["']\s*\)|\bimport\s+["']([^"']+)["']/g;

function posixJoin(...parts: string[]): string {
  const out: string[] = [];
  for (const part of parts) {
    for (const p of part.replace(/\\/g, "/").split("/")) {
      if (!p || p === ".") continue;
      if (p === "..") {
        out.pop();
        continue;
      }
      out.push(p);
    }
  }
  return out.join("/");
}

function importerDir(rel: string): string {
  const n = rel.replace(/\\/g, "/");
  const i = n.lastIndexOf("/");
  return i === -1 ? "" : n.slice(0, i);
}

function importSpecs(content: string): string[] {
  const out: string[] = [];
  for (const m of content.matchAll(IMPORT_SPEC)) {
    const spec = m[1] ?? m[2] ?? m[3] ?? m[4];
    if (spec) out.push(spec);
  }
  return out;
}

function candidateRels(fromRel: string, spec: string): string[] {
  const n = spec.replace(/\\/g, "/");
  if (!(n.startsWith("./") || n.startsWith("../"))) return [];
  const base = posixJoin(importerDir(fromRel), n);
  const stripped = base.replace(/\.(tsx?|jsx?|mjs|cjs)$/i, "");
  const exts = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"];
  const out: string[] = [base, stripped];
  for (const ext of exts) {
    out.push(`${stripped}${ext}`, `${stripped}/index${ext}`);
  }
  return out;
}

/** Resolve one level of local `./` / `../` imports. Does not recurse. */
export function resolveOneLevelImports(file: IndexedFile, files: IndexedFile[]): IndexedFile[] {
  const byRel = new Map(files.map((f) => [f.relPath.replace(/\\/g, "/"), f]));
  const out: IndexedFile[] = [];
  const seen = new Set<string>();
  for (const spec of importSpecs(file.content)) {
    for (const cand of candidateRels(file.relPath, spec)) {
      const hit = byRel.get(cand);
      if (!hit) continue;
      const key = hit.relPath.replace(/\\/g, "/");
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(hit);
      break;
    }
  }
  return out;
}

export function contentWithOneImportLevel(file: IndexedFile, files: IndexedFile[]): string {
  const imported = resolveOneLevelImports(file, files);
  if (!imported.length) return file.content;
  return [file.content, ...imported.map((f) => f.content)].join("\n");
}
