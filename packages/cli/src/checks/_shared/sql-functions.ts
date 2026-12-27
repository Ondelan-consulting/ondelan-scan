// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import type { IndexedFile } from "../../walk.js";
import { evidence } from "../../walk.js";
import { isNonProductionPath } from "./skip-paths.js";
import { extractBalanced, stripSqlComments } from "./sql.js";

/**
 * Last-CREATE-wins replay of SQL functions and EXECUTE grants across ordered
 * migrations. GRANT/REVOKE accumulate (CREATE OR REPLACE keeps ACLs). DROP
 * removes the signature. Comments, tests, docs, and seed files are ignored.
 */

export interface SqlArg {
  name: string;
  type: string;
}

export interface SqlFunction {
  schema: string;
  name: string;
  argTypes: string[];
  args: SqlArg[];
  /** `schema.name(arg,types)` */
  signature: string;
  securityDefiner: boolean;
  searchPath: string | undefined;
  body: string;
  grants: Set<string>;
  file: IndexedFile;
  /** Index of CREATE in the original file (for evidence). */
  createIndex: number;
  evidence: string;
}

export function isIgnoredSqlPath(rel: string): boolean {
  const n = rel.replace(/\\/g, "/");
  if (isNonProductionPath(n)) return true;
  if (/(^|\/)seeds?\//i.test(n)) return true;
  if (/(^|\/)seed\.sql$/i.test(n)) return true;
  return false;
}

function isMigrationRel(rel: string): boolean {
  return /(^|\/)supabase\/migrations\/.+\.sql$/i.test(rel.replace(/\\/g, "/"));
}

export function sqlSourceFiles(files: IndexedFile[]): IndexedFile[] {
  const out: IndexedFile[] = [];
  for (const file of files) {
    const rel = file.relPath.replace(/\\/g, "/");
    if (isIgnoredSqlPath(rel)) continue;
    if (file.kind !== "migration" && !rel.endsWith(".sql")) continue;
    out.push(file);
  }
  out.sort((a, b) => {
    const ar = a.relPath.replace(/\\/g, "/");
    const br = b.relPath.replace(/\\/g, "/");
    const am = isMigrationRel(ar);
    const bm = isMigrationRel(br);
    if (am && bm) {
      const an = ar.split("/").pop() ?? ar;
      const bn = br.split("/").pop() ?? br;
      return an.localeCompare(bn);
    }
    if (am && !bm) return -1;
    if (!am && bm) return 1;
    return ar.localeCompare(br);
  });
  return out;
}

function skipWs(sql: string, i: number): number {
  while (i < sql.length && /\s/.test(sql[i]!)) i += 1;
  return i;
}

function parseDollarBody(sql: string, from: number): { body: string; end: number } {
  const slice = sql.slice(from);
  const tag = /^(\$[a-zA-Z_]*\$)/.exec(slice);
  if (tag?.[1]) {
    const closer = slice.indexOf(tag[1], tag[1].length);
    if (closer === -1) return { body: slice.slice(tag[1].length), end: sql.length };
    return { body: slice.slice(tag[1].length, closer), end: from + closer + tag[1].length };
  }
  if (slice.startsWith("'")) {
    let i = 1;
    while (i < slice.length) {
      if (slice[i] === "'" && slice[i + 1] === "'") {
        i += 2;
        continue;
      }
      if (slice[i] === "'") return { body: slice.slice(1, i), end: from + i + 1 };
      i += 1;
    }
  }
  return { body: "", end: from };
}

function splitTopLevel(list: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  let inS = false;
  let inD = false;
  for (let i = 0; i <= list.length; i++) {
    const c = i < list.length ? list[i] : ",";
    if (inS) {
      if (c === "'" && list[i + 1] === "'") {
        i += 1;
        continue;
      }
      if (c === "'") inS = false;
      continue;
    }
    if (inD) {
      if (c === '"' && list[i + 1] === '"') {
        i += 1;
        continue;
      }
      if (c === '"') inD = false;
      continue;
    }
    if (c === "'") {
      inS = true;
      continue;
    }
    if (c === '"') {
      inD = true;
      continue;
    }
    if (c === "(" || c === "[") depth += 1;
    else if (c === ")" || c === "]") depth = Math.max(0, depth - 1);
    else if ((c === "," && depth === 0) || i === list.length) {
      const part = list.slice(start, i).trim();
      if (part) parts.push(part);
      start = i + 1;
    }
  }
  return parts;
}

const TYPE_START =
  /^(?:character|double|timestamp|time|bit|interval|boolean|bool|bytea|text|uuid|jsonb|json|int|integer|smallint|bigint|numeric|decimal|real|float|float8|date|timestamptz|void|record|name|oid|regclass|anyelement|anyarray|varchar|char|bpchar|int4|int8|int2|bool|name|citext|ltree|vector|bytea|money|inet|cidr|macaddr|xml|tsvector|tsquery|pg_lsn|txid_snapshot|jsonpath)\b/i;

export function normalizeArgType(part: string): string {
  let s = part.trim().replace(/\s+/g, " ");
  s = s.replace(/\bDEFAULT\b[\s\S]*/i, "").trim();
  s = s.replace(/^(IN|OUT|INOUT|VARIADIC)\s+/i, "");
  const tokens = s.split(/\s+/).filter(Boolean);
  if (!tokens.length) return "";
  let i = 0;
  if (tokens.length >= 2 && !TYPE_START.test(tokens[0]!) && !/\[\]$/.test(tokens[0]!)) {
    i = 1;
  }
  let type = tokens.slice(i).join(" ").toLowerCase();
  type = type.replace(/"/g, "");
  type = type.replace(/\bcharacter varying\b/g, "varchar");
  type = type.replace(/\btimestamp with time zone\b/g, "timestamptz");
  type = type.replace(/\btimestamp without time zone\b/g, "timestamp");
  type = type.replace(/\bdouble precision\b/g, "float8");
  type = type.replace(/\binteger\b/g, "int");
  type = type.replace(/\bboolean\b/g, "bool");
  return type.replace(/\s+/g, " ").trim();
}

export function parseArgTypes(args: string): string[] {
  return splitTopLevel(args).map(normalizeArgType).filter(Boolean);
}

export function functionSignature(schema: string, name: string, argTypes: string[]): string {
  return `${schema}.${name}(${argTypes.join(",")})`;
}

function readQualifiedName(sql: string, i: number): { schema: string; name: string; next: number } | undefined {
  i = skipWs(sql, i);
  const ident = /(?:"([^"]+)"|([a-zA-Z_][\w]*))/y;
  ident.lastIndex = i;
  const first = ident.exec(sql);
  if (!first) return undefined;
  const a = (first[1] ?? first[2] ?? "").toLowerCase();
  let next = ident.lastIndex;
  next = skipWs(sql, next);
  if (sql[next] === ".") {
    ident.lastIndex = skipWs(sql, next + 1);
    const second = ident.exec(sql);
    if (!second) return undefined;
    const b = (second[1] ?? second[2] ?? "").toLowerCase();
    return { schema: a, name: b, next: ident.lastIndex };
  }
  return { schema: "public", name: a, next };
}

function parseRoleList(raw: string): string[] {
  return raw
    .split(",")
    .map((s) => s.trim().replace(/^["']|["']$/g, "").toLowerCase())
    .filter((s) => s && s !== "if" && s !== "exists");
}

function applyGrant(fn: SqlFunction, kind: "grant" | "revoke", roles: string[]): void {
  for (const role of roles) {
    if (kind === "grant") fn.grants.add(role);
    else fn.grants.delete(role);
  }
}

const cache = new WeakMap<IndexedFile[], Map<string, SqlFunction>>();

const STMT_RE =
  /\bCREATE\s+(OR\s+REPLACE\s+)?FUNCTION\b|\bDROP\s+FUNCTION\s+(?:IF\s+EXISTS\s+)?|\b(?:GRANT|REVOKE)\s+(?:ALL(?:\s+PRIVILEGES)?|EXECUTE)\s+ON\s+FUNCTION\s+/gi;

export function replaySqlFunctions(files: IndexedFile[]): Map<string, SqlFunction> {
  const hit = cache.get(files);
  if (hit) return hit;
  const bySig = new Map<string, SqlFunction>();
  const byName = new Map<string, Set<string>>();

  const rememberName = (fn: { schema: string; name: string; signature: string }) => {
    const key = `${fn.schema}.${fn.name}`;
    let set = byName.get(key);
    if (!set) {
      set = new Set();
      byName.set(key, set);
    }
    set.add(fn.signature);
  };
  const forgetName = (fn: { schema: string; name: string; signature: string }) => {
    const key = `${fn.schema}.${fn.name}`;
    const set = byName.get(key);
    set?.delete(fn.signature);
    if (set && set.size === 0) byName.delete(key);
  };

  const targets = (schema: string, name: string, argTypes: string[] | undefined): SqlFunction[] => {
    if (argTypes) {
      const sig = functionSignature(schema, name, argTypes);
      const fn = bySig.get(sig);
      return fn ? [fn] : [];
    }
    const set = byName.get(`${schema}.${name}`);
    if (!set) return [];
    return [...set].map((s) => bySig.get(s)).filter((x): x is SqlFunction => Boolean(x));
  };

  for (const file of sqlSourceFiles(files)) {
    const sql = stripSqlComments(file.content);
    STMT_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = STMT_RE.exec(sql)) !== null) {
      const tok = m[0];
      if (/^CREATE/i.test(tok)) {
        const parsed = parseCreateFunction(sql, m.index + tok.length, file);
        if (!parsed) continue;
        const existing = bySig.get(parsed.signature);
        if (existing) {
          existing.securityDefiner = parsed.securityDefiner;
          existing.searchPath = parsed.searchPath;
          existing.body = parsed.body;
          existing.args = parsed.args;
          existing.argTypes = parsed.argTypes;
          existing.file = parsed.file;
          existing.createIndex = parsed.createIndex;
          existing.evidence = parsed.evidence;
        } else {
          // Postgres grants EXECUTE to PUBLIC on CREATE. CREATE OR REPLACE keeps ACLs.
          bySig.set(parsed.signature, { ...parsed, grants: new Set(["public"]) });
          rememberName(parsed);
        }
        continue;
      }
      if (/^DROP/i.test(tok)) {
        const q = readQualifiedName(sql, m.index + tok.length);
        if (!q) continue;
        const at = skipWs(sql, q.next);
        let argTypes: string[] | undefined;
        if (sql[at] === "(") argTypes = parseArgTypes(extractBalanced(sql, at));
        for (const fn of targets(q.schema, q.name, argTypes)) {
          bySig.delete(fn.signature);
          forgetName(fn);
        }
        continue;
      }
      const kind = /^GRANT/i.test(tok) ? "grant" : "revoke";
      const q = readQualifiedName(sql, m.index + tok.length);
      if (!q) continue;
      let i = skipWs(sql, q.next);
      let argTypes: string[] | undefined;
      if (sql[i] === "(") {
        const args = extractBalanced(sql, i);
        argTypes = parseArgTypes(args);
        i = skipWs(sql, i + args.length + 2);
      }
      const tail = sql.slice(i, i + 400);
      const toFrom = /\b(?:TO|FROM)\s+([^;]+)/i.exec(tail);
      if (!toFrom?.[1]) continue;
      const roles = parseRoleList(toFrom[1].replace(/\bGRANTED\s+BY\b[\s\S]*/i, ""));
      for (const fn of targets(q.schema, q.name, argTypes)) {
        applyGrant(fn, kind, roles);
      }
    }
  }

  cache.set(files, bySig);
  return bySig;
}

function parseNamedArgs(argList: string): SqlArg[] {
  const out: SqlArg[] = [];
  for (const part of splitTopLevel(argList)) {
    const type = normalizeArgType(part);
    const cleaned = part
      .replace(/\bDEFAULT\b[\s\S]*/i, "")
      .replace(/^(IN|OUT|INOUT|VARIADIC)\s+/i, "")
      .trim();
    const tokens = cleaned.split(/\s+/).filter(Boolean);
    let name = "";
    if (tokens.length >= 2 && !TYPE_START.test(tokens[0]!) && !/\[\]$/.test(tokens[0]!)) {
      name = tokens[0]!.replace(/^"+|"+$/g, "").toLowerCase();
    }
    out.push({ name, type });
  }
  return out;
}

function lastCreateIndex(file: IndexedFile, schema: string, name: string): number {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(
    `CREATE\\s+(?:OR\\s+REPLACE\\s+)?FUNCTION\\s+(?:(?:"?${schema}"?\\.)?"?${escaped}"?\\s*\\()`,
    "gi",
  );
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(file.content)) !== null) last = m.index;
  return last;
}

function parseCreateFunction(
  sql: string,
  afterKeyword: number,
  file: IndexedFile,
): Omit<SqlFunction, "grants"> | undefined {
  const q = readQualifiedName(sql, afterKeyword);
  if (!q) return undefined;
  let i = skipWs(sql, q.next);
  if (sql[i] !== "(") return undefined;
  const argList = extractBalanced(sql, i);
  const args = parseNamedArgs(argList);
  const argTypes = args.map((a) => a.type);
  i = i + argList.length + 2;
  const headerEndRel = sql.slice(i).search(/\bAS\b/i);
  if (headerEndRel < 0) return undefined;
  const header = sql.slice(i, i + headerEndRel);
  const asAt = i + headerEndRel;
  const afterAs = skipWs(sql, asAt + 2);
  const { body } = parseDollarBody(sql, afterAs);
  const securityDefiner = /\bSECURITY\s+DEFINER\b/i.test(header);
  const pathMatch = /\bSET\s+search_path\s*(?:=|TO)\s*([^;]+)/i.exec(header);
  const searchPath = pathMatch?.[1]?.trim();
  const createIdx = lastCreateIndex(file, q.schema, q.name);
  return {
    schema: q.schema,
    name: q.name,
    argTypes,
    args,
    signature: functionSignature(q.schema, q.name, argTypes),
    securityDefiner,
    searchPath,
    body,
    file,
    createIndex: createIdx,
    evidence: evidence(file, createIdx),
  };
}

export function isJwtCallable(fn: SqlFunction): boolean {
  if (fn.grants.has("anon") || fn.grants.has("authenticated")) return true;
  // Implicit PUBLIC EXECUTE is PostgREST-reachable on the public schema.
  // Other schemas stay quiet unless they were granted to anon/authenticated.
  if (fn.grants.has("public") && fn.schema === "public") return true;
  return false;
}

export function evidenceInFunction(fn: SqlFunction, pattern: RegExp): string {
  pattern.lastIndex = 0;
  const inBody = pattern.exec(fn.body);
  if (inBody) {
    const from = Math.max(0, fn.createIndex);
    const inFile = fn.file.content.indexOf(inBody[0], from);
    if (inFile >= 0) return evidence(fn.file, inFile);
    const anywhere = fn.file.content.indexOf(inBody[0]);
    if (anywhere >= 0) return evidence(fn.file, anywhere);
  }
  pattern.lastIndex = 0;
  const inFile = pattern.exec(fn.file.content);
  if (inFile) return evidence(fn.file, inFile.index);
  return fn.evidence;
}

/** COALESCE/NULLIF/GREATEST/LEAST are SQL keywords, not pg_catalog functions. */
export const PG_CATALOG_SQL_KEYWORDS =
  /(?:(?<![A-Za-z0-9_])(?:pg_catalog|"pg_catalog"))\s*\.\s*(?:coalesce|nullif|greatest|least|"coalesce"|"nullif"|"greatest"|"least")\s*\(/gi;

export const ROLE_HELPER =
  /\b(?:[a-zA-Z_][\w]*\.)?(?:current_user_[\w]*role|get_role|auth_role|user_role|my_role|jwt_role|member_role|org_role|app_role|[\w]+_user_role|[\w]+_org_role)\s*\(/gi;

export const DENY_VOCAB =
  /\bforbidden\b|\bnot_found\b|\bnot[ _]authorized\b|\braise\s+exception\b|\breturn\s+false\b|\breturn\s+pg_catalog\.jsonb_build_object\s*\(\s*'ok'\s*,\s*false|\breturn\s+jsonb_build_object\s*\(\s*'ok'\s*,\s*false/i;

export function matchingParen(src: string, openIndex: number): number {
  if (src[openIndex] !== "(") return -1;
  let depth = 0;
  let inS = false;
  let inD = false;
  for (let i = openIndex; i < src.length; i++) {
    const c = src[i];
    if (inS) {
      if (c === "'" && src[i + 1] === "'") {
        i += 1;
        continue;
      }
      if (c === "'") inS = false;
      continue;
    }
    if (inD) {
      if (c === '"' && src[i + 1] === '"') {
        i += 1;
        continue;
      }
      if (c === '"') inD = false;
      continue;
    }
    if (c === "'") {
      inS = true;
      continue;
    }
    if (c === '"') {
      inD = true;
      continue;
    }
    if (c === "(") depth += 1;
    else if (c === ")") {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

export const PAYLOAD_ARG_NAME =
  /^(?:p_)?(payload|data|body|json|patch|input|rows|items|notes|content|attrs|metadata|settings|config|changes|draft|snapshot|blob|document|details|properties)$/i;

export const JSONISH_TYPE = /^(jsonb|json|text\[\]|_text|varchar\[\]|_varchar|text array)$/i;

export const WRITE_SQL = /\b(INSERT\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM)\b/i;

export const SIZE_BOUND =
  /\b(?:octet_length|char_length|character_length|length|pg_column_size|jsonb_array_length|cardinality|array_length|pg_catalog\.(?:octet_length|char_length|length|pg_column_size|array_length))\s*\(/i;

export function argIsWritten(body: string, argName: string): boolean {
  if (!argName) return false;
  const name = argName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(
    `(?:INSERT\\s+INTO[\\s\\S]{0,500}\\b${name}\\b|UPDATE\\s+[\\s\\S]{0,300}SET[\\s\\S]{0,300}\\b${name}\\b)`,
    "i",
  );
  return re.test(body);
}

export function hasPayloadBound(body: string, argName: string): boolean {
  if (SIZE_BOUND.test(body)) return true;
  const name = argName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const typeofRe = new RegExp(`jsonb_typeof\\s*\\(\\s*${name}\\s*\\)`, "i");
  const allow = new RegExp(
    `(?:\\?&|\\?\\||jsonb_object_keys|jsonb_each|\\s-\\s*'[^']+')`,
    "i",
  );
  if (typeofRe.test(body) && allow.test(body)) return true;
  const helper = new RegExp(
    `\\b(?:validate|assert|check|guard|sanitize)[_A-Z]\\w*\\s*\\(\\s*${name}\\b`,
    "i",
  );
  return helper.test(body);
}

export function tableColumnHasSizeCheck(
  files: IndexedFile[],
  table: string,
  column: string,
): boolean {
  const t = table.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const c = column.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(
    `CREATE\\s+TABLE[\\s\\S]{0,80}\\b${t}\\b[\\s\\S]{0,4000}?\\b${c}\\b[\\s\\S]{0,400}CHECK\\s*\\([\\s\\S]{0,200}(?:octet_length|char_length|character_length|length|pg_column_size)\\s*\\(`,
    "i",
  );
  const tableCheck = new RegExp(
    `CREATE\\s+TABLE[\\s\\S]{0,80}\\b${t}\\b[\\s\\S]{0,4000}?CHECK\\s*\\([\\s\\S]{0,200}(?:octet_length|char_length|length|pg_column_size)\\s*\\(\\s*(?:${c}|${t}\\.${c})`,
    "i",
  );
  for (const file of sqlSourceFiles(files)) {
    const sql = stripSqlComments(file.content);
    if (re.test(sql) || tableCheck.test(sql)) return true;
  }
  return false;
}

export function writtenPayloadTarget(
  body: string,
  argName: string,
): { table: string; column: string } | undefined {
  if (!argName) return undefined;
  const name = argName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const insert = new RegExp(
    `INSERT\\s+INTO\\s+((?:[a-zA-Z_][\\w]*\\.)?[a-zA-Z_][\\w]*)\\s*\\(([^)]+)\\)[\\s\\S]{0,200}VALUES\\s*\\(([^)]*\\b${name}\\b[^)]*)\\)`,
    "i",
  ).exec(body);
  if (insert) {
    const cols = insert[2]!.split(",").map((s) => s.trim().replace(/"/g, "").toLowerCase());
    const vals = insert[3]!.split(",").map((s) => s.trim().toLowerCase());
    const idx = vals.findIndex((v) => v === argName.toLowerCase() || v.endsWith(`.${argName.toLowerCase()}`));
    const column = idx >= 0 ? cols[idx] : undefined;
    if (column) return { table: insert[1]!.replace(/"/g, "").toLowerCase(), column };
  }
  const update = new RegExp(
    `UPDATE\\s+((?:[a-zA-Z_][\\w]*\\.)?[a-zA-Z_][\\w]*)\\s+SET\\s+([a-zA-Z_][\\w]*)\\s*=\\s*${name}\\b`,
    "i",
  ).exec(body);
  if (update) {
    return {
      table: update[1]!.replace(/"/g, "").toLowerCase(),
      column: update[2]!.toLowerCase(),
    };
  }
  return undefined;
}
