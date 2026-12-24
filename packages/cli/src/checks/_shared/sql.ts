// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import type { IndexedFile } from "../../walk.js";

const SKIP_SCHEMAS = new Set([
  "auth",
  "extensions",
  "realtime",
  "vault",
  "cron",
  "net",
  "graphql",
  "pgbouncer",
  "_realtime",
  "information_schema",
  "pg_catalog",
]);

export interface CreatedTable {
  schema: string;
  name: string;
  evidence: string;
  file: IndexedFile;
}

export function parseCreatedTables(files: IndexedFile[]): CreatedTable[] {
  const re =
    /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:([a-zA-Z_][\w]*)\.)?([a-zA-Z_][\w]*)/gi;
  const out: CreatedTable[] = [];
  for (const file of files) {
    if (file.kind !== "migration" && !file.relPath.replace(/\\/g, "/").endsWith(".sql")) continue;
    let m: RegExpExecArray | null;
    const content = file.content;
    while ((m = re.exec(content)) !== null) {
      const schema = (m[1] ?? "public").toLowerCase();
      const name = m[2]!.toLowerCase();
      if (SKIP_SCHEMAS.has(schema)) continue;
      const line = content.slice(0, m.index).split("\n").length;
      out.push({
        schema,
        name,
        evidence: `${file.relPath.replace(/\\/g, "/")}:${line}`,
        file,
      });
    }
  }
  return out;
}

export function rlsEnabledTables(files: IndexedFile[]): Set<string> {
  const re =
    /ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:([a-zA-Z_][\w]*)\.)?([a-zA-Z_][\w]*)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/gi;
  const out = new Set<string>();
  for (const file of files) {
    if (!file.relPath.endsWith(".sql")) continue;
    let m: RegExpExecArray | null;
    while ((m = re.exec(file.content)) !== null) {
      const schema = (m[1] ?? "public").toLowerCase();
      const name = m[2]!.toLowerCase();
      out.add(`${schema}.${name}`);
    }
  }
  return out;
}

export interface ParsedPolicy {
  name: string;
  table: string;
  schema: string;
  roles: string;
  using: string;
  withCheck: string;
  evidence: string;
}

export function parsePolicies(files: IndexedFile[]): ParsedPolicy[] {
  const re =
    /CREATE\s+POLICY\s+"?([^"\s]+)"?\s+ON\s+(?:([a-zA-Z_][\w]*)\.)?([a-zA-Z_][\w]*)([\s\S]*?)(?:;)/gi;
  const out: ParsedPolicy[] = [];
  for (const file of files) {
    if (!file.relPath.endsWith(".sql")) continue;
    let m: RegExpExecArray | null;
    while ((m = re.exec(file.content)) !== null) {
      const body = m[4] ?? "";
      const rolesMatch = /TO\s+([^\n(]+)/i.exec(body);
      const usingMatch = /USING\s*\(([\s\S]*?)\)/i.exec(body);
      const checkMatch = /WITH\s+CHECK\s*\(([\s\S]*?)\)/i.exec(body);
      const line = file.content.slice(0, m.index).split("\n").length;
      out.push({
        name: m[1]!,
        schema: (m[2] ?? "public").toLowerCase(),
        table: m[3]!.toLowerCase(),
        roles: (rolesMatch?.[1] ?? "public").trim(),
        using: (usingMatch?.[1] ?? "").trim(),
        withCheck: (checkMatch?.[1] ?? "").trim(),
        evidence: `${file.relPath.replace(/\\/g, "/")}:${line}`,
      });
    }
  }
  return out;
}

export function isAlwaysTrue(expr: string): boolean {
  return /^\s*\(?\s*true\s*\)?\s*$/i.test(expr);
}
