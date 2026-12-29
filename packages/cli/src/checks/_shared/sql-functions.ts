// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import type { IndexedFile } from "../../walk.js";
import { evidence } from "../../walk.js";
import { isNonProductionPath } from "./skip-paths.js";
import { dollarTagAt, extractBalanced, stripSqlComments } from "./sql.js";

/**
 * Last-CREATE-wins replay of SQL functions and EXECUTE grants across ordered
 * migrations. GRANT/REVOKE accumulate (CREATE OR REPLACE keeps ACLs). DROP
 * removes the signature. Comments, tests, docs, and seed files are ignored.
 *
 * In-place body patches: a helper whose first three parameters are used as
 * (target, from, to) with pg_get_functiondef plus replace/EXECUTE is a
 * source patcher. Top-level SELECT/PERFORM of that helper is applied in
 * statement order (mixed with CREATE/DROP/GRANT in the same file). Arguments
 * must each be one string literal. `from` must occur exactly once.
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
  language: string;
  /** Normalized RETURNS type (`bool`, `text`, …). */
  returnsType: string;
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
  const tag = dollarTagAt(sql, from);
  if (tag) {
    const closer = sql.indexOf(tag, from + tag.length);
    if (closer === -1) return { body: sql.slice(from + tag.length), end: sql.length };
    return { body: sql.slice(from + tag.length, closer), end: closer + tag.length };
  }
  const slice = sql.slice(from);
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
  /\bCREATE\s+(OR\s+REPLACE\s+)?FUNCTION\b|\bDROP\s+FUNCTION\s+(?:IF\s+EXISTS\s+)?|\b(?:GRANT|REVOKE)\s+(?:ALL(?:\s+PRIVILEGES)?|EXECUTE)\s+ON\s+FUNCTION\s+|\b(?:SELECT|PERFORM)\s+(?:[a-zA-Z_][\w]*\.)?[a-zA-Z_][\w]*\s*\(/gi;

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
    const mask = quotedRegions(sql);
    STMT_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = STMT_RE.exec(sql)) !== null) {
      const tok = m[0];
      // Mask only the in-place patch path. CREATE/DROP/GRANT/REVOKE used to match
      // inside dollar-quoted DO blocks; skipping those changes every check.
      if (/^(?:SELECT|PERFORM)\b/i.test(tok)) {
        if (mask[m.index]) continue;
        tryApplyInPlacePatch(sql, m.index, bySig, byName);
        continue;
      }
      if (/^CREATE/i.test(tok)) {
        const parsed = parseCreateFunction(sql, m.index + tok.length, file);
        if (!parsed) continue;
        const existing = bySig.get(parsed.signature);
        if (existing) {
          existing.securityDefiner = parsed.securityDefiner;
          existing.searchPath = parsed.searchPath;
          existing.language = parsed.language;
          existing.returnsType = parsed.returnsType;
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

function identRe(name: string): string {
  return name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function isSourcePatchHelper(fn: SqlFunction): boolean {
  const names = fn.args.map((a) => a.name).filter(Boolean);
  if (names.length < 3) return false;
  const [target, from, to] = names;
  if (!target || !from || !to) return false;
  if (!/\bEXECUTE\b/i.test(fn.body)) return false;
  const t = identRe(target);
  const f = identRe(from);
  const r = identRe(to);
  const usesTarget =
    new RegExp(`pg_get_functiondef\\s*\\(\\s*${t}\\b`, "i").test(fn.body) ||
    new RegExp(`\\b${t}\\s*::\\s*regprocedure`, "i").test(fn.body);
  if (!usesTarget) return false;
  const replaceCall = /\b(?:regexp_)?replace\s*\(/gi;
  let m: RegExpExecArray | null;
  while ((m = replaceCall.exec(fn.body)) !== null) {
    const open = m.index + m[0].length - 1;
    const inside = extractBalanced(fn.body, open);
    const args = splitTopLevel(inside);
    if (args.length < 3) continue;
    const a1 = args[1]!.trim();
    const a2 = args[2]!.trim();
    if (new RegExp(`^${f}$`, "i").test(a1) && new RegExp(`^${r}$`, "i").test(a2)) return true;
  }
  return false;
}

function quotedRegions(sql: string): boolean[] {
  const mask = new Array<boolean>(sql.length).fill(false);
  let i = 0;
  while (i < sql.length) {
    const c = sql[i];
    if (c === "'") {
      let j = i + 1;
      while (j < sql.length) {
        if (sql[j] === "'" && sql[j + 1] === "'") {
          j += 2;
          continue;
        }
        if (sql[j] === "'") {
          j += 1;
          break;
        }
        j += 1;
      }
      mask.fill(true, i, j);
      i = j;
      continue;
    }
    if (c === '"') {
      let j = i + 1;
      while (j < sql.length) {
        if (sql[j] === '"' && sql[j + 1] === '"') {
          j += 2;
          continue;
        }
        if (sql[j] === '"') {
          j += 1;
          break;
        }
        j += 1;
      }
      mask.fill(true, i, j);
      i = j;
      continue;
    }
    if (c === "$") {
      const tag = dollarTagAt(sql, i);
      if (tag) {
        const close = sql.indexOf(tag, i + tag.length);
        const end = close === -1 ? sql.length : close + tag.length;
        mask.fill(true, i, end);
        i = end;
        continue;
      }
    }
    i += 1;
  }
  return mask;
}

function parseSqlStringArg(raw: string): string | undefined {
  const s = raw.trim();
  const tag = dollarTagAt(s, 0);
  if (tag && s.endsWith(tag) && s.length >= tag.length * 2) {
    return s.slice(tag.length, s.length - tag.length);
  }
  if (!s.startsWith("'")) return undefined;
  let out = "";
  for (let i = 1; i < s.length; i++) {
    if (s[i] === "'" && s[i + 1] === "'") {
      out += "'";
      i += 1;
      continue;
    }
    if (s[i] === "'") {
      if (s.slice(i + 1).trim() !== "") return undefined;
      return out;
    }
    out += s[i];
  }
  return undefined;
}

function lookupByRegprocedure(
  raw: string,
  bySig: Map<string, SqlFunction>,
  byName: Map<string, Set<string>>,
): SqlFunction | undefined {
  const trimmed = raw.trim().replace(/"/g, "");
  const m = /^((?:[a-zA-Z_][\w]*\.)?[a-zA-Z_][\w]*)\s*\(([\s\S]*)\)\s*$/.exec(trimmed);
  if (!m?.[1]) return undefined;
  let schema = "public";
  let name = m[1]!.toLowerCase();
  const dot = name.indexOf(".");
  if (dot >= 0) {
    schema = name.slice(0, dot);
    name = name.slice(dot + 1);
  }
  const argTypes = parseArgTypes(m[2] ?? "");
  const sig = functionSignature(schema, name, argTypes);
  const exact = bySig.get(sig);
  if (exact) return exact;
  const set = byName.get(`${schema}.${name}`);
  if (set?.size === 1) {
    const only = [...set][0];
    return only ? bySig.get(only) : undefined;
  }
  return undefined;
}

function tryApplyInPlacePatch(
  sql: string,
  selectAt: number,
  bySig: Map<string, SqlFunction>,
  byName: Map<string, Set<string>>,
): void {
  const call = /\b(?:SELECT|PERFORM)\s+((?:[a-zA-Z_][\w]*\.)?[a-zA-Z_][\w]*)\s*\(/i.exec(sql.slice(selectAt));
  if (!call?.[1]) return;
  const callee = call[1].toLowerCase();
  let schema = "public";
  let name = callee;
  const dot = callee.indexOf(".");
  if (dot >= 0) {
    schema = callee.slice(0, dot);
    name = callee.slice(dot + 1);
  }
  const helpers = [...(byName.get(`${schema}.${name}`) ?? [])]
    .map((s) => bySig.get(s))
    .filter((x): x is SqlFunction => x !== undefined && isSourcePatchHelper(x));
  if (!helpers.length && schema === "public") {
    for (const [key, set] of byName) {
      if (!key.endsWith(`.${name}`)) continue;
      for (const s of set) {
        const fn = bySig.get(s);
        if (fn && isSourcePatchHelper(fn)) helpers.push(fn);
      }
    }
  }
  if (!helpers.length) return;
  const open = selectAt + call[0].length - 1;
  const argsRaw = extractBalanced(sql, open);
  const parts = splitTopLevel(argsRaw);
  if (parts.length < 3) return;
  const sigLit = parseSqlStringArg(parts[0]!);
  const fromLit = parseSqlStringArg(parts[1]!);
  const toLit = parseSqlStringArg(parts[2]!);
  if (!sigLit || fromLit === undefined || toLit === undefined) return;
  const target = lookupByRegprocedure(sigLit, bySig, byName);
  if (!target || !fromLit) return;
  const pieces = target.body.split(fromLit);
  if (pieces.length !== 2) return;
  target.body = pieces.join(toLit);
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
  const language = (/\bLANGUAGE\s+([a-zA-Z_][\w]*)/i.exec(header)?.[1] ?? "").toLowerCase();
  const returnsRaw = (/\bRETURNS\s+((?:[a-zA-Z_][\w]*\.)?[a-zA-Z_][\w]*(?:\s*\[\])?)/i.exec(header)?.[1] ?? "")
    .toLowerCase()
    .replace(/\s+/g, " ");
  const returnsType = normalizeArgType(returnsRaw || "unknown");
  const createIdx = lastCreateIndex(file, q.schema, q.name);
  return {
    schema: q.schema,
    name: q.name,
    argTypes,
    args,
    signature: functionSignature(q.schema, q.name, argTypes),
    securityDefiner,
    searchPath,
    language,
    returnsType,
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

export function isBooleanReturn(fn: SqlFunction): boolean {
  return fn.returnsType === "bool" || fn.returnsType === "boolean";
}

export function lookupSqlFunctions(all: Map<string, SqlFunction>, rawName: string): SqlFunction[] {
  const n = rawName.replace(/"/g, "").toLowerCase().trim();
  if (!n) return [];
  const dot = n.indexOf(".");
  const schema = dot >= 0 ? n.slice(0, dot) : undefined;
  const name = dot >= 0 ? n.slice(dot + 1) : n;
  const out: SqlFunction[] = [];
  for (const fn of all.values()) {
    if (fn.name !== name) continue;
    if (schema && fn.schema !== schema) continue;
    out.push(fn);
  }
  return out;
}

/** Index of the matching THEN at IF-condition depth 0, or -1. */
export function plpgsqlThenAt(src: string, from: number): number {
  let depth = 0;
  let inS = false;
  let inD = false;
  for (let i = from; i < src.length; i++) {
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
    else if (c === ")") depth = Math.max(0, depth - 1);
    else if (depth === 0 && /^THEN\b/i.test(src.slice(i))) return i;
  }
  return -1;
}

/** CREATE/DROP `IF [NOT] EXISTS name` is DDL, not a nested plpgsql IF. `IF [NOT] EXISTS (` is a real IF. */
function isDdlIfExistsClause(src: string, ifAt: number): boolean {
  let j = ifAt + 2;
  while (j < src.length && /\s/.test(src[j]!)) j += 1;
  if (/^NOT\b/i.test(src.slice(j))) {
    j += 3;
    while (j < src.length && /\s/.test(src[j]!)) j += 1;
  }
  if (!/^EXISTS\b/i.test(src.slice(j))) return false;
  j += 6;
  while (j < src.length && /\s/.test(src[j]!)) j += 1;
  return src[j] !== "(";
}

/** End of the THEN/ELSIF branch starting at `thenAt` (index of THEN), or src.length. */
export function plpgsqlIfBranchEnd(src: string, thenAt: number): number {
  let paren = 0;
  let ifNest = 0;
  let caseNest = 0;
  let loopNest = 0;
  let inS = false;
  let inD = false;
  const atKw = (i: number, kw: string) =>
    (i === 0 || !/[A-Za-z0-9_]/.test(src[i - 1]!)) && new RegExp(`^${kw}\\b`, "i").test(src.slice(i));
  for (let i = thenAt + 4; i < src.length; i++) {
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
    if (c === "(") {
      paren += 1;
      continue;
    }
    if (c === ")") {
      paren = Math.max(0, paren - 1);
      continue;
    }
    if (paren !== 0) continue;
    if (caseNest === 0 && loopNest === 0 && ifNest === 0 && atKw(i, "ELSIF")) return i;
    if (caseNest === 0 && loopNest === 0 && ifNest === 0 && atKw(i, "ELSE")) return i;
    if (atKw(i, "END")) {
      let j = i + 3;
      while (j < src.length && /\s/.test(src[j]!)) j += 1;
      if (atKw(j, "IF")) {
        if (ifNest === 0) return i;
        ifNest -= 1;
        i = j + 1;
        continue;
      }
      if (atKw(j, "LOOP")) {
        if (loopNest > 0) loopNest -= 1;
        i = j + 3;
        continue;
      }
      if (atKw(j, "CASE")) {
        if (caseNest > 0) caseNest -= 1;
        i = j + 3;
        continue;
      }
      // SQL CASE closes with plain END, not END CASE.
      if (caseNest > 0) caseNest -= 1;
      continue;
    }
    if (atKw(i, "CASE")) {
      caseNest += 1;
      continue;
    }
    if (atKw(i, "LOOP")) {
      loopNest += 1;
      continue;
    }
    if (atKw(i, "IF")) {
      if (isDdlIfExistsClause(src, i)) continue;
      ifNest += 1;
    }
  }
  return src.length;
}

function rhsUntilSemi(body: string, from: number): string {
  let depth = 0;
  let inS = false;
  let inD = false;
  for (let i = from; i < body.length; i++) {
    const c = body[i];
    if (inS) {
      if (c === "'" && body[i + 1] === "'") {
        i += 1;
        continue;
      }
      if (c === "'") inS = false;
      continue;
    }
    if (inD) {
      if (c === '"' && body[i + 1] === '"') {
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
    else if (c === ")") depth = Math.max(0, depth - 1);
    else if (c === ";" && depth === 0) return body.slice(from, i);
  }
  return body.slice(from);
}

export interface PlpgsqlAssign {
  name: string;
  index: number;
  rhs: string;
}

/** DECLARE `v type := expr` plus body `v := expr`, in source order. */
export function plpgsqlAssignments(body: string): PlpgsqlAssign[] {
  const out: PlpgsqlAssign[] = [];
  const begin = /\bBEGIN\b/i.exec(body);
  const declStart = /\bDECLARE\b/i.exec(body);
  if (declStart && begin && begin.index > declStart.index) {
    const decl = body.slice(declStart.index, begin.index);
    const re = /\b([a-zA-Z_][\w]*)\s+[a-zA-Z_][\w%]*(?:\s*\([^)]*\))?(?:\s+NOT\s+NULL)?\s*:=/gi;
    let m: RegExpExecArray | null;
    while ((m = re.exec(decl)) !== null) {
      const abs = declStart.index + m.index;
      out.push({ name: m[1]!.toLowerCase(), index: abs, rhs: rhsUntilSemi(body, abs + m[0].length) });
    }
  }
  const from = begin ? begin.index : 0;
  const rest = body.slice(from);
  const asg = /\b([a-zA-Z_][\w]*)\s*:=/gi;
  let m: RegExpExecArray | null;
  while ((m = asg.exec(rest)) !== null) {
    const name = m[1]!.toLowerCase();
    if (name === "begin" || name === "end" || name === "if" || name === "then" || name === "else") continue;
    const abs = from + m.index;
    out.push({ name, index: abs, rhs: rhsUntilSemi(body, abs + m[0].length) });
  }
  out.sort((a, b) => a.index - b.index);
  return out;
}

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
