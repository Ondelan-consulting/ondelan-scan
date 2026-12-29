// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import type { IndexedFile } from "../../walk.js";
import { isNonProductionPath } from "./skip-paths.js";

/**
 * SQL parsing for Supabase migrations.
 *
 * Primary: libpg-query 18 (real PostgreSQL grammar via WASM). pgsql-ast-parser
 * 12 cannot parse CREATE POLICY or ENABLE ROW LEVEL SECURITY. On parse failure
 * we fall back to a comment-aware tokenizer that handles quoted identifiers,
 * ALTER TABLE ONLY, policy names with spaces, and balanced USING / WITH CHECK.
 */

type PgQueryMod = {
  loadModule: () => Promise<void>;
  parseSync: (query: string) => {
    stmts?: Array<{ stmt?: Record<string, unknown>; stmt_len?: number; stmt_location?: number }>;
  };
};

let pgq: PgQueryMod | undefined;
let pgqFailed = false;

export async function initSqlParser(): Promise<void> {
  if (pgq || pgqFailed) return;
  try {
    pgq = (await import("libpg-query")) as unknown as PgQueryMod;
    await pgq.loadModule();
  } catch {
    pgqFailed = true;
    pgq = undefined;
  }
}

/** Tests that must exercise the WASM parser should assert this is `libpg-query`. */
export function sqlParserBackend(): "libpg-query" | "fallback" {
  return pgq && !pgqFailed ? "libpg-query" : "fallback";
}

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
  "storage",
]);

const DEFAULT_EXPOSED = ["public", "graphql_public"];

export interface CreatedTable {
  schema: string;
  name: string;
  evidence: string;
  file: IndexedFile;
  /** Lowercased column names from CREATE TABLE, when parseable. */
  columns: string[];
  /** CREATE TEMP / TEMPORARY / pg_temp.* — not a persisted PostgREST table. */
  temporary?: boolean;
}

export interface ParsedPolicy {
  name: string;
  table: string;
  schema: string;
  roles: string;
  roleList: string[];
  using: string;
  withCheck: string;
  usingTrue: boolean;
  checkTrue: boolean;
  usingFalse: boolean;
  checkFalse: boolean;
  hasAuthUid: boolean;
  /** auth.uid(), ownership helper, or a migration function whose body calls auth.uid(). */
  hasOwnershipCheck: boolean;
  evidence: string;
  /** Unqualified function names referenced in USING / WITH CHECK. */
  funcCalls: string[];
}

export interface ParsedFunction {
  schema: string;
  name: string;
  hasAuthUid: boolean;
}

export interface SchemaSnapshot {
  tables: Map<string, CreatedTable>;
  enabled: Set<string>;
  policies: Map<string, ParsedPolicy>;
  functions: Map<string, ParsedFunction>;
  tempKeys: Set<string>;
  dropped: Set<string>;
}

/**
 * PostgreSQL dollar-quote opener at `i`: `$$` or `$tag$`.
 * Tag starts with a letter or underscore, then alnum/underscore (not `$1`).
 */
export function dollarTagAt(sql: string, i: number): string | undefined {
  if (sql[i] !== "$") return undefined;
  if (sql[i + 1] === "$") return "$$";
  const m = /^\$[A-Za-z_][A-Za-z0-9_]*\$/.exec(sql.slice(i));
  return m?.[0];
}

function skipQuoted(sql: string, i: number, q: "'" | '"'): number {
  let j = i + 1;
  while (j < sql.length) {
    if (sql[j] === q && sql[j + 1] === q) {
      j += 2;
      continue;
    }
    if (sql[j] === q) return j + 1;
    j += 1;
  }
  return sql.length;
}

export function stripSqlComments(sql: string): string {
  let out = "";
  let i = 0;
  let dollar: string | undefined;
  while (i < sql.length) {
    if (dollar && sql.startsWith(dollar, i)) {
      out += dollar;
      i += dollar.length;
      dollar = undefined;
      continue;
    }
    if (sql.startsWith("--", i)) {
      const nl = sql.indexOf("\n", i);
      const close = dollar ? sql.indexOf(dollar, i) : -1;
      let end = sql.length;
      if (nl !== -1) end = Math.min(end, nl);
      if (close !== -1) end = Math.min(end, close);
      if (nl !== -1 && nl === end) {
        out += "\n";
        i = nl;
      } else {
        i = end;
      }
      continue;
    }
    if (sql.startsWith("/*", i)) {
      const endC = sql.indexOf("*/", i + 2);
      const close = dollar ? sql.indexOf(dollar, i) : -1;
      out += " ";
      if (endC === -1) {
        i = close === -1 ? sql.length : close;
        continue;
      }
      if (close !== -1 && close < endC) {
        i = close;
        continue;
      }
      i = endC + 2;
      continue;
    }
    const q = sql[i];
    if (q === "'" || q === "\"") {
      const next = skipQuoted(sql, i, q);
      out += sql.slice(i, next);
      i = next;
      continue;
    }
    if (!dollar) {
      const tag = dollarTagAt(sql, i);
      if (tag) {
        out += tag;
        i += tag.length;
        dollar = tag;
        continue;
      }
    }
    out += sql[i];
    i += 1;
  }
  return out;
}

function configTomlSchemas(files: IndexedFile[]): string[] | undefined {
  const cfg = files.find((f) => /(^|\/)supabase\/config\.toml$/i.test(f.relPath.replace(/\\/g, "/")));
  if (!cfg) return undefined;
  const m = /(?:^|\n)\s*schemas\s*=\s*\[([^\]]*)\]/i.exec(cfg.content);
  if (!m?.[1]) return undefined;
  const names = [...m[1].matchAll(/["']([^"']+)["']/g)].map((x) => x[1]!.toLowerCase());
  return names.length ? names : undefined;
}

function pgrstDbSchemas(files: IndexedFile[]): Set<string> {
  const found = new Set<string>();
  for (const file of files) {
    if (!file.relPath.replace(/\\/g, "/").endsWith(".sql")) continue;
    const re = /pgrst\.db_schemas\s*(?:=|TO)\s*'([^']+)'/gi;
    let m: RegExpExecArray | null;
    while ((m = re.exec(file.content)) !== null) {
      for (const part of m[1]!.split(",")) {
        const n = part.trim().toLowerCase();
        if (n) found.add(n);
      }
    }
  }
  return found;
}

/** config.toml `schemas` only (or the PostgREST default). Used by RLS and other checks. */
export function exposedSchemas(files: IndexedFile[]): Set<string> {
  const names = configTomlSchemas(files);
  if (names?.length) return new Set(names);
  return new Set(DEFAULT_EXPOSED);
}

/**
 * Schemas PostgREST is configured to expose, for view severity only.
 * Union of config.toml `schemas` and `pgrst.db_schemas`. Undefined when neither is set.
 */
export function viewExposureSchemas(files: IndexedFile[]): Set<string> | undefined {
  const names = configTomlSchemas(files);
  const pgrst = pgrstDbSchemas(files);
  if (!names && !pgrst.size) return undefined;
  return new Set([...(names ?? []), ...pgrst]);
}

export interface JwtViewGrant {
  anon: boolean;
  authenticated: boolean;
  /** GRANT/REVOKE TO PUBLIC, tracked apart from anon and authenticated. */
  public: boolean;
}

export interface JwtViewGrantIndex {
  schemas: Map<string, JwtViewGrant>;
  objects: Map<string, JwtViewGrant>;
}

const jwtGrantCache = new WeakMap<IndexedFile[], JwtViewGrantIndex>();

const SKIP_GRANT_OBJECTS = new Set([
  "function",
  "procedure",
  "routine",
  "sequence",
  "schema",
  "database",
  "language",
  "type",
  "domain",
  "tablespace",
  "foreign",
]);

/** View JWT reachability is SELECT. ALL includes SELECT; INSERT-only does not. */
function privsAffectSelect(privs: string): boolean {
  return /\bALL(?:\s+PRIVILEGES)?\b/i.test(privs) || /\bSELECT\b/i.test(privs);
}

const GRANT_ON_RELATION_RE =
  /\b(GRANT|REVOKE)\s+((?:ALL(?:\s+PRIVILEGES)?|[A-Za-z]+)(?:\s*,\s*(?:ALL(?:\s+PRIVILEGES)?|[A-Za-z]+))*)\s+ON\s+(ALL\s+TABLES\s+IN\s+SCHEMA\s+([a-zA-Z_][\w]*)|(?:TABLE\s+|VIEW\s+)?(?:([a-zA-Z_][\w]*)\.)?([a-zA-Z_][\w]*))\s+(TO|FROM)\s+([^;]+)/gi;

const ALTER_DEFAULT_PRIV_RE =
  /\bALTER\s+DEFAULT\s+PRIVILEGES(?:\s+FOR\s+(?:ROLE|USER)\s+\S+)?\s+IN\s+SCHEMA\s+([a-zA-Z_][\w]*)\s+(GRANT|REVOKE)\s+((?:ALL(?:\s+PRIVILEGES)?|[A-Za-z]+)(?:\s*,\s*(?:ALL(?:\s+PRIVILEGES)?|[A-Za-z]+))*)\s+ON\s+TABLES\s+(TO|FROM)\s+([^;]+)/gi;

function emptyJwtGrant(): JwtViewGrant {
  return { anon: false, authenticated: false, public: false };
}

function cloneJwtGrant(g: JwtViewGrant): JwtViewGrant {
  return { anon: g.anon, authenticated: g.authenticated, public: g.public };
}

function parseJwtRoleTouch(raw: string): JwtViewGrant | undefined {
  const cleaned = raw
    .replace(/\bWITH\s+GRANT\s+OPTION\b/gi, "")
    .replace(/\bGRANTED\s+BY\b[\s\S]*/gi, "")
    .replace(/\bCASCADE\b/gi, "")
    .replace(/\bRESTRICT\b/gi, "");
  const roles = cleaned
    .split(",")
    .map((s) => s.trim().replace(/^["']|["']$/g, "").toLowerCase())
    .filter(Boolean);
  const touch: JwtViewGrant = {
    anon: roles.includes("anon"),
    authenticated: roles.includes("authenticated"),
    public: roles.includes("public"),
  };
  if (!touch.anon && !touch.authenticated && !touch.public) return undefined;
  return touch;
}

function applyJwtTouch(target: JwtViewGrant, kind: "grant" | "revoke", touch: JwtViewGrant): void {
  if (touch.anon) target.anon = kind === "grant";
  if (touch.authenticated) target.authenticated = kind === "grant";
  if (touch.public) target.public = kind === "grant";
}

function sqlFilesForGrants(files: IndexedFile[]): IndexedFile[] {
  return files
    .filter((f) => {
      const n = f.relPath.replace(/\\/g, "/");
      return n.endsWith(".sql") && !isNonProductionPath(n);
    })
    .sort((a, b) => {
      const an = a.relPath.replace(/\\/g, "/").split("/").pop() ?? a.relPath;
      const bn = b.relPath.replace(/\\/g, "/").split("/").pop() ?? b.relPath;
      return an.localeCompare(bn);
    });
}

/** Replay GRANT/REVOKE (and ALTER DEFAULT PRIVILEGES) once per scan. */
export function jwtViewGrantIndex(files: IndexedFile[]): JwtViewGrantIndex {
  const hit = jwtGrantCache.get(files);
  if (hit) return hit;
  const idx: JwtViewGrantIndex = { schemas: new Map(), objects: new Map() };

  for (const file of sqlFilesForGrants(files)) {
    const sql = stripSqlComments(file.content);
    const events: Array<{ index: number; apply: () => void }> = [];

    GRANT_ON_RELATION_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = GRANT_ON_RELATION_RE.exec(sql)) !== null) {
      const kind: "grant" | "revoke" = /^GRANT/i.test(m[1] ?? "") ? "grant" : "revoke";
      const privs = m[2] ?? "";
      if (!privsAffectSelect(privs)) continue;
      const touch = parseJwtRoleTouch(m[8] ?? "");
      if (!touch) continue;
      const allSchema = m[4]?.toLowerCase();
      const objSchema = (m[5] ?? "public").toLowerCase();
      const objName = (m[6] ?? "").toLowerCase();
      const index = m.index;
      if (allSchema) {
        events.push({
          index,
          apply: () => {
            const cur = cloneJwtGrant(idx.schemas.get(allSchema) ?? emptyJwtGrant());
            applyJwtTouch(cur, kind, touch);
            idx.schemas.set(allSchema, cur);
            for (const [key, g] of idx.objects) {
              if (key.startsWith(`${allSchema}.`)) applyJwtTouch(g, kind, touch);
            }
          },
        });
      } else if (objName && !SKIP_GRANT_OBJECTS.has(objName)) {
        events.push({
          index,
          apply: () => {
            const key = `${objSchema}.${objName}`;
            const cur = cloneJwtGrant(idx.objects.get(key) ?? idx.schemas.get(objSchema) ?? emptyJwtGrant());
            applyJwtTouch(cur, kind, touch);
            idx.objects.set(key, cur);
          },
        });
      }
    }

    ALTER_DEFAULT_PRIV_RE.lastIndex = 0;
    while ((m = ALTER_DEFAULT_PRIV_RE.exec(sql)) !== null) {
      const sch = (m[1] ?? "").toLowerCase();
      const kind: "grant" | "revoke" = /^GRANT/i.test(m[2] ?? "") ? "grant" : "revoke";
      if (!privsAffectSelect(m[3] ?? "") || !sch) continue;
      const touch = parseJwtRoleTouch(m[5] ?? "");
      if (!touch) continue;
      const index = m.index;
      events.push({
        index,
        apply: () => {
          const cur = cloneJwtGrant(idx.schemas.get(sch) ?? emptyJwtGrant());
          applyJwtTouch(cur, kind, touch);
          idx.schemas.set(sch, cur);
        },
      });
    }

    events.sort((a, b) => a.index - b.index);
    for (const e of events) e.apply();
  }

  jwtGrantCache.set(files, idx);
  return idx;
}

/** Last GRANT/REVOKE wins: true when anon or authenticated currently have rights on the view. */
export function viewGrantedToJwt(schema: string, name: string, files: IndexedFile[]): boolean {
  const idx = jwtViewGrantIndex(files);
  const sch = schema.toLowerCase();
  const g = idx.objects.get(`${sch}.${name.toLowerCase()}`) ?? idx.schemas.get(sch) ?? emptyJwtGrant();
  return g.anon || g.authenticated || g.public;
}

export function isExposedSchema(schema: string, files: IndexedFile[]): boolean {
  const s = schema.toLowerCase();
  if (SKIP_SCHEMAS.has(s)) return false;
  return exposedSchemas(files).has(s);
}

function lineAt(content: string, index: number): number {
  if (index <= 0) return 1;
  return content.slice(0, index).split("\n").length;
}

function evidenceOf(file: IndexedFile, index: number): string {
  return `${file.relPath.replace(/\\/g, "/")}:${lineAt(file.content, index)}`;
}

/** Point at USING / WITH CHECK, not the CREATE POLICY keyword. Stay inside this statement. */
function policyPredicateIndex(
  content: string,
  stmtStart: number,
  preferUsing: boolean,
  preferCheck: boolean,
  stmtLen?: number,
): number {
  const start = Math.max(0, stmtStart);
  const end = typeof stmtLen === "number" && stmtLen > 0 ? start + stmtLen : statementEnd(content, start);
  const slice = content.slice(start, Math.max(start, end));
  const usingRel = slice.search(/\bUSING\s*\(/i);
  const checkRel = slice.search(/\bWITH\s+CHECK\s*\(/i);
  if (preferUsing && usingRel >= 0) return start + usingRel;
  if (preferCheck && checkRel >= 0) return start + checkRel;
  if (usingRel >= 0) return start + usingRel;
  if (checkRel >= 0) return start + checkRel;
  return start;
}

function ident(quoted?: string, bare?: string): string {
  return (quoted ?? bare ?? "").replace(/""/g, '"');
}

function walkNodes(node: unknown, visit: (n: Record<string, unknown>) => void): void {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (const x of node) walkNodes(x, visit);
    return;
  }
  const rec = node as Record<string, unknown>;
  visit(rec);
  for (const v of Object.values(rec)) walkNodes(v, visit);
}

/**
 * libpg-query (protobuf JSON) omits proto3 default `false`, so
 * `USING (false)` is `{ A_Const: { boolval: {} } }` while `true` is
 * `{ A_Const: { boolval: { boolval: true } } }`.
 */
function constBoolValue(c: Record<string, unknown>): boolean | undefined {
  if (!Object.prototype.hasOwnProperty.call(c, "boolval")) return undefined;
  const bv = c.boolval;
  if (bv === true || bv === false) return bv;
  if (bv && typeof bv === "object") {
    const inner = (bv as { boolval?: boolean }).boolval;
    return inner === true;
  }
  return false;
}

function isBoolConst(node: unknown, want: boolean): boolean {
  if (!node || typeof node !== "object") return false;
  const rec = node as Record<string, unknown>;
  const c = rec.A_Const as Record<string, unknown> | undefined;
  if (c) {
    const v = constBoolValue(c);
    if (v === want) return true;
  }
  const tc = rec.TypeCast as Record<string, unknown> | undefined;
  if (tc?.arg) return isBoolConst(tc.arg, want);
  return false;
}

function isTrueConst(node: unknown): boolean {
  return isBoolConst(node, true);
}

function isFalseConst(node: unknown): boolean {
  return isBoolConst(node, false);
}

function funcCallNames(node: unknown): string[] {
  const names: string[] = [];
  walkNodes(node, (n) => {
    const fc = n.FuncCall as Record<string, unknown> | undefined;
    if (!fc || !Array.isArray(fc.funcname)) return;
    const parts = fc.funcname
      .map((x) => {
        const s = (x as { String?: { sval?: string } })?.String?.sval;
        return s ?? "";
      })
      .filter(Boolean);
    if (parts.length) names.push(parts.join(".").toLowerCase());
  });
  return names;
}

export function isOwnershipHelperName(name: string): boolean {
  const n = name.toLowerCase().split(".").pop() ?? name.toLowerCase();
  if (n.startsWith("auth_") || n.startsWith("current_user_")) return true;
  if (/^is_.+_member$/.test(n)) return true;
  if (n.startsWith("can_access_")) return true;
  return false;
}

export function isTempRelation(schema: string, name: string): boolean {
  const s = schema.toLowerCase();
  const t = name.toLowerCase();
  return s === "pg_temp" || s.startsWith("pg_temp_") || t.startsWith("pg_temp.");
}

function funcCallsFromExpr(expr: string): string[] {
  const out: string[] = [];
  const re = /\b([a-zA-Z_][\w]*(?:\.[a-zA-Z_][\w]*)?)\s*\(/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(expr)) !== null) {
    const n = (m[1] ?? "").toLowerCase();
    if (n && n !== "select" && n !== "exists" && n !== "coalesce" && n !== "true" && n !== "false") {
      out.push(n);
    }
  }
  return out;
}

function policyHasOwnership(
  p: Pick<ParsedPolicy, "hasAuthUid" | "funcCalls" | "using" | "withCheck">,
  functions: Map<string, ParsedFunction>,
): boolean {
  if (p.hasAuthUid) return true;
  const preds = `${p.using} ${p.withCheck}`;
  if (/auth\.uid\s*\(/i.test(preds)) return true;
  const names = p.funcCalls.length ? p.funcCalls : funcCallsFromExpr(preds);
  for (const raw of names) {
    const n = raw.toLowerCase();
    const bare = n.split(".").pop() ?? n;
    if (n === "auth.uid" || bare === "uid") continue;
    if (isOwnershipHelperName(n)) return true;
    for (const fn of functions.values()) {
      if (!fn.hasAuthUid) continue;
      if (fn.name === bare || `${fn.schema}.${fn.name}` === n) return true;
    }
  }
  return false;
}

function nodeHasAuthUid(node: unknown): boolean {
  let found = false;
  walkNodes(node, (n) => {
    const fc = n.FuncCall as Record<string, unknown> | undefined;
    if (!fc || !Array.isArray(fc.funcname)) return;
    const names = fc.funcname
      .map((x) => {
        const s = (x as { String?: { sval?: string } })?.String?.sval;
        return s ?? "";
      })
      .filter(Boolean);
    if (names.join(".").toLowerCase() === "auth.uid") found = true;
  });
  return found;
}

function rangeVar(rel: Record<string, unknown> | undefined): { schema: string; name: string } | undefined {
  if (!rel) return undefined;
  const name = String(rel.relname ?? "").toLowerCase();
  if (!name) return undefined;
  const schema = String(rel.schemaname ?? "public").toLowerCase();
  return { schema, name };
}

function roleNames(roles: unknown): string[] {
  if (!Array.isArray(roles) || roles.length === 0) return ["public"];
  const out: string[] = [];
  for (const r of roles) {
    const spec = (r as { RoleSpec?: { roletype?: string; rolename?: string } })?.RoleSpec;
    if (!spec) continue;
    if (spec.roletype === "ROLESPEC_PUBLIC") out.push("public");
    else if (spec.rolename) out.push(spec.rolename.toLowerCase());
  }
  return out.length ? out : ["public"];
}

interface FileAst {
  file: IndexedFile;
  tables: CreatedTable[];
  enabled: Set<string>;
  disabled: Set<string>;
  policies: ParsedPolicy[];
  droppedTables: string[];
  droppedPolicies: { schema: string; table: string; name: string }[];
  functions: ParsedFunction[];
}

const cache = new WeakMap<IndexedFile[], FileAst[]>();

const TABLE_CONSTRAINT = /^(constraint|check|unique|primary|foreign|exclude|like)$/i;

function columnNamesFromCreate(create: { tableElts?: unknown[] }): string[] {
  const cols: string[] = [];
  for (const elt of create.tableElts ?? []) {
    const def = (elt as { ColumnDef?: { colname?: string } }).ColumnDef;
    if (def?.colname) cols.push(def.colname.toLowerCase());
  }
  return cols;
}

function parseColumnList(body: string): string[] {
  const cols: string[] = [];
  let depth = 0;
  let start = 0;
  let inS = false;
  let inD = false;
  for (let i = 0; i <= body.length; i++) {
    const c = i < body.length ? body[i] : undefined;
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
    else if (c === ")") depth -= 1;
    if ((c === "," && depth === 0) || i === body.length) {
      const part = body.slice(start, i).trim();
      start = i + 1;
      const ident = /^"?([a-zA-Z_][\w]*)"?/.exec(part)?.[1];
      if (ident && !TABLE_CONSTRAINT.test(ident)) cols.push(ident.toLowerCase());
    }
  }
  return cols;
}

function emptyAst(file: IndexedFile): FileAst {
  return {
    file,
    tables: [],
    enabled: new Set(),
    disabled: new Set(),
    policies: [],
    droppedTables: [],
    droppedPolicies: [],
    functions: [],
  };
}

function tableKey(schema: string, name: string): string {
  return `${schema}.${name}`;
}

function policyMapKey(schema: string, table: string, name: string): string {
  return `${schema}.${table}::${name.toLowerCase()}`;
}

function fillPolicyPredicates(p: ParsedPolicy): ParsedPolicy {
  const preds = `${p.using} ${p.withCheck}`;
  const usingTrue = p.usingTrue || isAlwaysTrue(p.using);
  const checkTrue = p.checkTrue || isAlwaysTrue(p.withCheck);
  const usingFalse = p.usingFalse || isAlwaysFalse(p.using);
  const checkFalse = p.checkFalse || isAlwaysFalse(p.withCheck);
  const funcCalls = p.funcCalls.length ? p.funcCalls : funcCallsFromExpr(preds);
  const hasAuthUid = p.hasAuthUid || /auth\.uid\s*\(/i.test(preds);
  return {
    ...p,
    usingTrue,
    checkTrue,
    usingFalse,
    checkFalse,
    funcCalls,
    hasAuthUid,
    hasOwnershipCheck: hasAuthUid || funcCalls.some((n) => isOwnershipHelperName(n)),
  };
}

function parseDollarBody(sql: string, from: number): string {
  const start = skipWs(sql, from);
  const tag = dollarTagAt(sql, start);
  if (tag) {
    const closer = sql.indexOf(tag, start + tag.length);
    if (closer === -1) return sql.slice(start + tag.length);
    return sql.slice(start + tag.length, closer);
  }
  if (sql[start] === "'") {
    const end = skipQuoted(sql, start, "'");
    if (end > start + 1 && sql[end - 1] === "'") return sql.slice(start + 1, end - 1);
    return sql.slice(start + 1);
  }
  return "";
}

/** DROP / TEMP / DISABLE RLS / CREATE FUNCTION — always applied (pg parse misses some). */
function mergeReplayOps(ast: FileAst): void {
  const sql = stripSqlComments(ast.file.content);
  let m: RegExpExecArray | null;

  const tempRe =
    /CREATE\s+(?:TEMP|TEMPORARY)\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:("?)([^\s."(]+)\1\.)?("?)([^\s."(]+)\3/gi;
  while ((m = tempRe.exec(sql)) !== null) {
    const schema = (m[2] ?? "pg_temp").replace(/"/g, "").toLowerCase();
    const name = (m[4] ?? "").replace(/"/g, "").toLowerCase();
    if (!name) continue;
    const after = skipWs(sql, m.index + m[0].length);
    const columns = sql[after] === "(" ? parseColumnList(extractBalanced(sql, after)) : [];
    ast.tables.push({
      schema: schema === "pg_temp" || schema.startsWith("pg_temp") ? "pg_temp" : schema,
      name,
      evidence: evidenceOf(ast.file, m.index),
      file: ast.file,
      columns,
      temporary: true,
    });
  }

  const dropTableRe =
    /DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:TEMP(?:ORARY)?\s+)?(?:ONLY\s+)?(?:("?)([^\s.",]+)\1\.)?("?)([^\s.",;]+)\3/gi;
  while ((m = dropTableRe.exec(sql)) !== null) {
    const schema = (m[2] ?? "public").replace(/"/g, "").toLowerCase();
    const name = (m[4] ?? "").replace(/"/g, "").toLowerCase();
    if (!name) continue;
    ast.droppedTables.push(tableKey(schema, name));
  }

  const dropPolStart = /DROP\s+POLICY\s+(?:IF\s+EXISTS\s+)?/gi;
  while ((m = dropPolStart.exec(sql)) !== null) {
    let i = skipWs(sql, m.index + m[0].length);
    const nameTok = readIdent(sql, i);
    if (!nameTok) continue;
    i = skipWs(sql, nameTok.next);
    if (!/^ON\b/i.test(sql.slice(i))) continue;
    i = skipWs(sql, i + 2);
    const first = readIdent(sql, i);
    if (!first) continue;
    i = skipWs(sql, first.next);
    let schema = "public";
    let table = first.ident;
    if (sql[i] === ".") {
      schema = first.ident;
      i = skipWs(sql, i + 1);
      const second = readIdent(sql, i);
      if (!second) continue;
      table = second.ident;
    }
    ast.droppedPolicies.push({ schema, table, name: nameTok.ident });
  }

  const disableRe =
    /ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?:("?)([^\s."]+)\1\.)?("?)([^\s."]+)\3\s+DISABLE\s+ROW\s+LEVEL\s+SECURITY/gi;
  while ((m = disableRe.exec(sql)) !== null) {
    const schema = (m[2] ?? "public").replace(/"/g, "").toLowerCase();
    const name = (m[4] ?? "").replace(/"/g, "").toLowerCase();
    ast.disabled.add(tableKey(schema, name));
  }

  const funcRe = /CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+((?:[a-zA-Z_][\w]*\.)?[a-zA-Z_][\w]*)\s*\(/gi;
  while ((m = funcRe.exec(sql)) !== null) {
    const raw = (m[1] ?? "function").toLowerCase();
    const parts = raw.split(".");
    const schema = parts.length > 1 ? parts[0]! : "public";
    const name = parts.length > 1 ? parts[1]! : parts[0]!;
    const asIdx = sql.slice(m.index).search(/\bAS\b/i);
    const body = asIdx >= 0 ? parseDollarBody(sql, m.index + asIdx + 2) : sql.slice(m.index, m.index + 4000);
    ast.functions.push({
      schema,
      name,
      hasAuthUid: /auth\.uid\s*\(/i.test(body) || /auth\.uid\s*\(/i.test(sql.slice(m.index, m.index + 8000)),
    });
  }
}

function parseFileWithPg(file: IndexedFile): FileAst | undefined {
  if (!pgq) return undefined;
  try {
    const result = pgq.parseSync(file.content);
    const ast = emptyAst(file);
    for (const wrap of result.stmts ?? []) {
      const stmt = wrap.stmt ?? {};
      const loc = typeof wrap.stmt_location === "number" ? wrap.stmt_location : 0;
      const create = stmt.CreateStmt as
        | { relation?: Record<string, unknown>; tableElts?: unknown[] }
        | undefined;
      if (create?.relation) {
        const t = rangeVar(create.relation);
        if (t) {
          const persistence = String(create.relation.relpersistence ?? "p");
          const temporary = persistence === "t" || isTempRelation(t.schema, t.name);
          ast.tables.push({
            ...t,
            evidence: evidenceOf(file, loc),
            file,
            columns: columnNamesFromCreate(create),
            temporary,
          });
        }
      }
      const alter = stmt.AlterTableStmt as { relation?: Record<string, unknown>; cmds?: unknown[] } | undefined;
      if (alter?.cmds) {
        const t = rangeVar(alter.relation);
        const enable = alter.cmds.some((c) => {
          const cmd = (c as { AlterTableCmd?: { subtype?: string } }).AlterTableCmd;
          return cmd?.subtype === "AT_EnableRowSecurity";
        });
        const disable = alter.cmds.some((c) => {
          const cmd = (c as { AlterTableCmd?: { subtype?: string } }).AlterTableCmd;
          return cmd?.subtype === "AT_DisableRowSecurity";
        });
        if (t && enable) ast.enabled.add(`${t.schema}.${t.name}`);
        if (t && disable) ast.disabled.add(`${t.schema}.${t.name}`);
      }
      const pol = stmt.CreatePolicyStmt as
        | {
            policy_name?: string;
            table?: Record<string, unknown>;
            roles?: unknown;
            qual?: unknown;
            with_check?: unknown;
          }
        | undefined;
      if (pol?.policy_name && pol.table) {
        const t = rangeVar(pol.table);
        if (t) {
          const roleList = roleNames(pol.roles);
          const calls = [...funcCallNames(pol.qual), ...funcCallNames(pol.with_check)];
          const hasAuthUid = nodeHasAuthUid(pol.qual) || nodeHasAuthUid(pol.with_check);
          const fromSrc = predsFromSql(file.content, loc, wrap.stmt_len);
          const using =
            fromSrc.using || (isFalseConst(pol.qual) ? "false" : isTrueConst(pol.qual) ? "true" : "");
          const withCheck =
            fromSrc.withCheck ||
            (isFalseConst(pol.with_check) ? "false" : isTrueConst(pol.with_check) ? "true" : "");
          const usingTrue = isTrueConst(pol.qual) || isAlwaysTrue(using);
          const checkTrue = isTrueConst(pol.with_check) || isAlwaysTrue(withCheck);
          ast.policies.push(
            fillPolicyPredicates({
              name: pol.policy_name,
              schema: t.schema,
              table: t.name,
              roleList,
              roles: roleList.join(", "),
              using,
              withCheck,
              usingTrue,
              checkTrue,
              usingFalse: isFalseConst(pol.qual) || isAlwaysFalse(using),
              checkFalse: isFalseConst(pol.with_check) || isAlwaysFalse(withCheck),
              hasAuthUid,
              hasOwnershipCheck: hasAuthUid || calls.some((n) => isOwnershipHelperName(n)),
              evidence: evidenceOf(
                file,
                policyPredicateIndex(file.content, loc, usingTrue, checkTrue, wrap.stmt_len),
              ),
              funcCalls: calls,
            }),
          );
        }
      }
    }
    mergeReplayOps(ast);
    return ast;
  } catch {
    return undefined;
  }
}

const IDENT = /(?:"([^"]+)"|([a-zA-Z_][\w]*))/y;

function readIdent(sql: string, i: number): { ident: string; next: number } | undefined {
  IDENT.lastIndex = i;
  const m = IDENT.exec(sql);
  if (!m) return undefined;
  return { ident: ident(m[1], m[2]).toLowerCase(), next: IDENT.lastIndex };
}

function skipWs(sql: string, i: number): number {
  while (i < sql.length && /\s/.test(sql[i]!)) i += 1;
  return i;
}

function statementEnd(sql: string, from: number): number {
  let i = Math.max(0, from);
  let depth = 0;
  let inS = false;
  let inD = false;
  let dollar: string | undefined;
  while (i < sql.length) {
    const c = sql[i];
    if (dollar) {
      if (sql.startsWith(dollar, i)) {
        i += dollar.length;
        dollar = undefined;
        continue;
      }
      i += 1;
      continue;
    }
    if (inS) {
      if (c === "'" && sql[i + 1] === "'") {
        i += 2;
        continue;
      }
      if (c === "'") inS = false;
      i += 1;
      continue;
    }
    if (inD) {
      if (c === '"' && sql[i + 1] === '"') {
        i += 2;
        continue;
      }
      if (c === '"') inD = false;
      i += 1;
      continue;
    }
    if (c === "'") {
      inS = true;
      i += 1;
      continue;
    }
    if (c === '"') {
      inD = true;
      i += 1;
      continue;
    }
    if (c === "$") {
      const tag = dollarTagAt(sql, i);
      if (tag) {
        dollar = tag;
        i += tag.length;
        continue;
      }
    }
    if (c === "(") depth += 1;
    else if (c === ")") depth = Math.max(0, depth - 1);
    else if (c === ";" && depth === 0) return i;
    i += 1;
  }
  return sql.length;
}

/** Extract USING / WITH CHECK from this statement only (never later policies). */
function predsFromSql(sql: string, from: number, len?: number): { using: string; withCheck: string } {
  const start = Math.max(0, from);
  const end = typeof len === "number" && len > 0 ? start + len : statementEnd(sql, start);
  const body = sql.slice(start, Math.max(start, end));
  const usingIdx = body.search(/\bUSING\s*\(/i);
  const checkIdx = body.search(/\bWITH\s+CHECK\s*\(/i);
  let using = "";
  let withCheck = "";
  if (usingIdx >= 0) {
    const paren = body.indexOf("(", usingIdx);
    using = extractBalanced(body, paren).trim();
  }
  if (checkIdx >= 0) {
    const paren = body.indexOf("(", checkIdx);
    withCheck = extractBalanced(body, paren).trim();
  }
  return { using, withCheck };
}

export function extractBalanced(sql: string, openParenIndex: number): string {
  if (sql[openParenIndex] !== "(") return "";
  let depth = 0;
  let i = openParenIndex;
  while (i < sql.length) {
    const tag = dollarTagAt(sql, i);
    if (tag) {
      const close = sql.indexOf(tag, i + tag.length);
      i = close === -1 ? sql.length : close + tag.length;
      continue;
    }
    const c = sql[i];
    if (c === "(") depth += 1;
    else if (c === ")") {
      depth -= 1;
      if (depth === 0) return sql.slice(openParenIndex + 1, i);
    } else if (c === "'" || c === "\"") {
      i = skipQuoted(sql, i, c);
      continue;
    }
    i += 1;
  }
  return sql.slice(openParenIndex + 1);
}

function fallbackParse(file: IndexedFile): FileAst {
  const sql = stripSqlComments(file.content);
  const ast = emptyAst(file);

  const tableRe =
    /CREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:ONLY\s+)?(?:("?)([^\s."(]+)\1\.)?("?)([^\s."(]+)\3/gi;
  let m: RegExpExecArray | null;
  while ((m = tableRe.exec(sql)) !== null) {
    const schema = (m[2] ?? "public").replace(/"/g, "").toLowerCase();
    const name = (m[4] ?? "").replace(/"/g, "").toLowerCase();
    if (!name) continue;
    const after = skipWs(sql, m.index + m[0].length);
    const columns = sql[after] === "(" ? parseColumnList(extractBalanced(sql, after)) : [];
    const temporary = isTempRelation(schema, name);
    ast.tables.push({ schema, name, evidence: evidenceOf(file, m.index), file, columns, temporary });
  }

  const enableRe =
    /ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?:("?)([^\s."]+)\1\.)?("?)([^\s."]+)\3\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/gi;
  while ((m = enableRe.exec(sql)) !== null) {
    const schema = (m[2] ?? "public").replace(/"/g, "").toLowerCase();
    const name = (m[4] ?? "").replace(/"/g, "").toLowerCase();
    ast.enabled.add(`${schema}.${name}`);
  }

  const policyStart = /CREATE\s+POLICY\s+/gi;
  while ((m = policyStart.exec(sql)) !== null) {
    let i = skipWs(sql, m.index + m[0].length);
    const nameTok = readIdent(sql, i);
    if (!nameTok) continue;
    i = skipWs(sql, nameTok.next);
    if (!/^ON\b/i.test(sql.slice(i))) continue;
    i = skipWs(sql, i + 2);
    let schema = "public";
    let table = "";
    const first = readIdent(sql, i);
    if (!first) continue;
    i = first.next;
    i = skipWs(sql, i);
    if (sql[i] === ".") {
      schema = first.ident;
      i = skipWs(sql, i + 1);
      const second = readIdent(sql, i);
      if (!second) continue;
      table = second.ident;
      i = second.next;
    } else {
      table = first.ident;
    }
    const rest = sql.slice(i);
    const end = rest.search(/;(?=\s|$)/);
    const body = end === -1 ? rest : rest.slice(0, end);
    const rolesMatch = /\bTO\s+([^\n(;]+)/i.exec(body);
    const roleList = rolesMatch
      ? rolesMatch[1]!.split(",").map((s) => s.trim().replace(/^["']|["']$/g, "").toLowerCase()).filter(Boolean)
      : ["public"];
    const usingIdx = body.search(/\bUSING\s*\(/i);
    const checkIdx = body.search(/\bWITH\s+CHECK\s*\(/i);
    let using = "";
    let withCheck = "";
    if (usingIdx >= 0) {
      const paren = body.indexOf("(", usingIdx);
      using = extractBalanced(body, paren).trim();
    }
    if (checkIdx >= 0) {
      const paren = body.indexOf("(", checkIdx);
      withCheck = extractBalanced(body, paren).trim();
    }
    const usingTrue = isAlwaysTrue(using);
    const checkTrue = isAlwaysTrue(withCheck);
    ast.policies.push(
      fillPolicyPredicates({
        name: nameTok.ident,
        schema,
        table,
        roleList,
        roles: roleList.join(", "),
        using,
        withCheck,
        usingTrue,
        checkTrue,
        usingFalse: isAlwaysFalse(using),
        checkFalse: isAlwaysFalse(withCheck),
        hasAuthUid: /auth\.uid\s*\(/i.test(`${using} ${withCheck}`),
        hasOwnershipCheck: false,
        evidence: evidenceOf(file, policyPredicateIndex(file.content, m.index, usingTrue, checkTrue)),
        funcCalls: funcCallsFromExpr(`${using} ${withCheck}`),
      }),
    );
  }

  mergeReplayOps(ast);
  return ast;
}

function parseProject(files: IndexedFile[]): FileAst[] {
  const hit = cache.get(files);
  if (hit) return hit;
  const out: FileAst[] = [];
  for (const file of files) {
    const rel = file.relPath.replace(/\\/g, "/");
    if (isNonProductionPath(rel)) continue;
    if (file.kind !== "migration" && !rel.endsWith(".sql")) continue;
    out.push(parseFileWithPg(file) ?? fallbackParse(file));
  }
  cache.set(files, out);
  return out;
}

function isMigrationRel(rel: string): boolean {
  return /(^|\/)supabase\/migrations\/.+\.sql$/i.test(rel.replace(/\\/g, "/"));
}

function sortAsts(asts: FileAst[]): FileAst[] {
  return [...asts].sort((a, b) => {
    const ar = a.file.relPath.replace(/\\/g, "/");
    const br = b.file.relPath.replace(/\\/g, "/");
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
}

const snapshotCache = new WeakMap<IndexedFile[], SchemaSnapshot>();

function dropTableFromSnapshot(snap: SchemaSnapshot, key: string): void {
  snap.tables.delete(key);
  snap.enabled.delete(key);
  snap.tempKeys.delete(key);
  snap.dropped.add(key);
  for (const pk of [...snap.policies.keys()]) {
    if (pk.startsWith(`${key}::`)) snap.policies.delete(pk);
  }
}

export function replaySchema(files: IndexedFile[]): SchemaSnapshot {
  const cached = snapshotCache.get(files);
  if (cached) return cached;
  const snap: SchemaSnapshot = {
    tables: new Map(),
    enabled: new Set(),
    policies: new Map(),
    functions: new Map(),
    tempKeys: new Set(),
    dropped: new Set(),
  };
  for (const ast of sortAsts(parseProject(files))) {
    for (const fn of ast.functions) {
      snap.functions.set(`${fn.schema}.${fn.name}`, fn);
    }
    for (const t of ast.tables) {
      const key = tableKey(t.schema, t.name);
      if (t.temporary || isTempRelation(t.schema, t.name)) {
        snap.tempKeys.add(key);
        snap.tempKeys.add(`public.${t.name}`);
        snap.tables.delete(key);
        snap.tables.delete(`public.${t.name}`);
        continue;
      }
      snap.tables.set(key, t);
      snap.dropped.delete(key);
    }
    for (const key of ast.droppedTables) {
      dropTableFromSnapshot(snap, key);
      const bare = key.split(".")[1];
      if (bare) dropTableFromSnapshot(snap, tableKey("public", bare));
    }
    for (const k of ast.enabled) snap.enabled.add(k);
    for (const k of ast.disabled) snap.enabled.delete(k);
    for (const d of ast.droppedPolicies) {
      snap.policies.delete(policyMapKey(d.schema, d.table, d.name));
    }
    for (const raw of ast.policies) {
      const p = fillPolicyPredicates({
        ...raw,
        hasOwnershipCheck: policyHasOwnership(raw, snap.functions),
      });
      snap.policies.set(policyMapKey(p.schema, p.table, p.name), p);
    }
  }
  snapshotCache.set(files, snap);
  return snap;
}

export function parseCreatedTables(files: IndexedFile[]): CreatedTable[] {
  const exposed = exposedSchemas(files);
  const snap = replaySchema(files);
  const out: CreatedTable[] = [];
  for (const t of snap.tables.values()) {
    if (t.temporary || isTempRelation(t.schema, t.name)) continue;
    if (SKIP_SCHEMAS.has(t.schema)) continue;
    if (!exposed.has(t.schema)) continue;
    out.push(t);
  }
  return out;
}

export function rlsEnabledTables(files: IndexedFile[]): Set<string> {
  const snap = replaySchema(files);
  const out = new Set<string>();
  for (const k of snap.enabled) {
    if (snap.tempKeys.has(k)) continue;
    if (snap.tables.size && !snap.tables.has(k)) continue;
    out.add(k);
  }
  return out;
}

export function parsePolicies(files: IndexedFile[]): ParsedPolicy[] {
  const exposed = exposedSchemas(files);
  const snap = replaySchema(files);
  const out: ParsedPolicy[] = [];
  for (const p of snap.policies.values()) {
    if (SKIP_SCHEMAS.has(p.schema)) continue;
    if (!exposed.has(p.schema)) continue;
    if (snap.tempKeys.has(tableKey(p.schema, p.table))) continue;
    if (snap.dropped.has(tableKey(p.schema, p.table))) continue;
    out.push({ ...p, hasOwnershipCheck: policyHasOwnership(p, snap.functions) });
  }
  return out;
}

export function tablesWithPolicies(files: IndexedFile[]): Set<string> {
  const out = new Set<string>();
  for (const p of parsePolicies(files)) {
    out.add(tableKey(p.schema, p.table));
  }
  return out;
}

export function isAlwaysTrue(expr: string): boolean {
  return /^\s*\(?\s*true\s*\)?\s*$/i.test(expr);
}

export function isAlwaysFalse(expr: string): boolean {
  return /^\s*\(?\s*false\s*\)?\s*$/i.test(expr);
}

export function isDenyPolicy(p: ParsedPolicy): boolean {
  return p.usingFalse || p.checkFalse || isAlwaysFalse(p.using) || isAlwaysFalse(p.withCheck);
}
