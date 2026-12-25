// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { existsSync } from "node:fs";
import { readdir } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { loadYamlChecks } from "../yaml-rules/load.js";
import { rememberCheckMeta } from "./registry.js";
import type { Check } from "./types.js";

function isCheck(value: unknown): value is Check {
  if (!value || typeof value !== "object") return false;
  const v = value as Check;
  return Boolean(v.meta?.id && typeof v.detect === "function");
}

function flattenExport(mod: Record<string, unknown>): Check[] {
  const out: Check[] = [];
  const candidates = [mod.default, mod.check, ...Object.values(mod)];
  for (const c of candidates) {
    if (isCheck(c)) out.push(c);
    if (Array.isArray(c)) {
      for (const item of c) {
        if (isCheck(item)) out.push(item);
      }
    }
  }
  const seen = new Set<string>();
  return out.filter((c) => {
    if (seen.has(c.meta.id)) return false;
    seen.add(c.meta.id);
    return true;
  });
}

let cachedChecks: Check[] | undefined;

export async function loadChecks(): Promise<Check[]> {
  if (cachedChecks) return cachedChecks;
  const here = dirname(fileURLToPath(import.meta.url));
  const entries = await readdir(here, { withFileTypes: true });
  const checks: Check[] = [];
  const seen = new Set<string>();

  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    if (entry.name.startsWith("_")) continue;
    const dir = join(here, entry.name);
    let imported: Record<string, unknown> | undefined;
    for (const name of ["index.js", "index.ts", "index.mjs"]) {
      const file = join(dir, name);
      if (!existsSync(file)) continue;
      imported = (await import(pathToFileURL(file).href)) as Record<string, unknown>;
      break;
    }
    if (!imported) continue;
    for (const check of flattenExport(imported)) {
      if (seen.has(check.meta.id)) continue;
      seen.add(check.meta.id);
      rememberCheckMeta(check.meta);
      checks.push(check);
    }
  }

  for (const check of loadYamlChecks()) {
    if (seen.has(check.meta.id)) continue;
    seen.add(check.meta.id);
    rememberCheckMeta(check.meta);
    checks.push(check);
  }

  checks.sort((a, b) => a.meta.id.localeCompare(b.meta.id));
  cachedChecks = checks;
  return checks;
}

export function formatCheckList(checks: Check[]): string {
  const header = [
    "id".padEnd(34),
    "mode".padEnd(10),
    "severity".padEnd(10),
    "category".padEnd(24),
    "title",
  ].join("");
  const rows = checks.map((c) =>
    [
      c.meta.id.padEnd(34),
      c.meta.modes.join(",").padEnd(10),
      c.meta.severity.padEnd(10),
      c.meta.category.padEnd(24),
      c.meta.title,
    ].join(""),
  );
  return [header, ...rows].join("\n");
}
