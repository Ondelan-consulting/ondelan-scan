// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import type { IndexedFile } from "../../walk.js";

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
  hasAuthUid: boolean;
  evidence: string;
}

export function stripSqlComments(sql: string): string {
  let out = "";
  let i = 0;
  while (i < sql.length) {
    if (sql.startsWith("--", i)) {
      const nl = sql.indexOf("\n", i);
      out += nl === -1 ? "" : "\n";
      i = nl === -1 ? sql.length : nl;
      continue;
    }
    if (sql.startsWith("/*", i)) {
      const end = sql.indexOf("*/", i + 2);
      out += " ";
      i = end === -1 ? sql.length : end + 2;
      continue;
    }
    const q = sql[i];
    if (q === "'" || q === "\"") {
      let j = i + 1;
      while (j < sql.length) {
        if (sql[j] === q && sql[j + 1] === q) {
          j += 2;
          continue;
        }
        if (sql[j] === q) {
          j += 1;
          break;
        }
        j += 1;
      }
      out += sql.slice(i, j);
      i = j;
      continue;
    }
    out += sql[i];
    i += 1;
  }
  return out;
}

export function exposedSchemas(files: IndexedFile[]): Set<string> {
  const cfg = files.find((f) => /(^|\/)supabase\/config\.toml$/i.test(f.relPath.replace(/\\/g, "/")));
  if (cfg) {
    const m = /(?:^|\n)\s*schemas\s*=\s*\[([^\]]*)\]/i.exec(cfg.content);
    if (m?.[1]) {
      const names = [...m[1].matchAll(/["']([^"']+)["']/g)].map((x) => x[1]!.toLowerCase());
      if (names.length) return new Set(names);
    }
  }
  return new Set(DEFAULT_EXPOSED);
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

/** Point at USING / WITH CHECK, not the CREATE POLICY keyword. */
function policyPredicateIndex(
  content: string,
  stmtStart: number,
  preferUsing: boolean,
  preferCheck: boolean,
): number {
  const slice = content.slice(Math.max(0, stmtStart));
  const usingRel = slice.search(/\bUSING\s*\(/i);
  const checkRel = slice.search(/\bWITH\s+CHECK\s*\(/i);
  if (preferUsing && usingRel >= 0) return stmtStart + usingRel;
  if (preferCheck && checkRel >= 0) return stmtStart + checkRel;
  if (usingRel >= 0) return stmtStart + usingRel;
  if (checkRel >= 0) return stmtStart + checkRel;
  return stmtStart;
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

function isTrueConst(node: unknown): boolean {
  if (!node || typeof node !== "object") return false;
  const rec = node as Record<string, unknown>;
  const c = rec.A_Const as Record<string, unknown> | undefined;
  if (c?.boolval && typeof c.boolval === "object" && (c.boolval as { boolval?: boolean }).boolval === true) {
    return true;
  }
  if (typeof c?.ival === "object" && (c.ival as { ival?: number }).ival === 1 && !c.boolval) {
    /* not a boolean true */
  }
  const tc = rec.TypeCast as Record<string, unknown> | undefined;
  if (tc?.arg) return isTrueConst(tc.arg);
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
  policies: ParsedPolicy[];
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

function parseFileWithPg(file: IndexedFile): FileAst | undefined {
  if (!pgq) return undefined;
  try {
    const result = pgq.parseSync(file.content);
    const ast: FileAst = { file, tables: [], enabled: new Set(), policies: [] };
    for (const wrap of result.stmts ?? []) {
      const stmt = wrap.stmt ?? {};
      const loc = typeof wrap.stmt_location === "number" ? wrap.stmt_location : 0;
      const create = stmt.CreateStmt as { relation?: Record<string, unknown>; tableElts?: unknown[] } | undefined;
      if (create?.relation) {
        const t = rangeVar(create.relation);
        if (t) {
          ast.tables.push({
            ...t,
            evidence: evidenceOf(file, loc),
            file,
            columns: columnNamesFromCreate(create),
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
        if (t && enable) ast.enabled.add(`${t.schema}.${t.name}`);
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
          const hasAuthUid = nodeHasAuthUid(pol.qual) || nodeHasAuthUid(pol.with_check);
          const usingTrue = isTrueConst(pol.qual);
          const checkTrue = isTrueConst(pol.with_check);
          ast.policies.push({
            name: pol.policy_name,
            schema: t.schema,
            table: t.name,
            roleList,
            roles: roleList.join(", "),
            using: "",
            withCheck: "",
            usingTrue,
            checkTrue,
            hasAuthUid,
            evidence: evidenceOf(file, policyPredicateIndex(file.content, loc, usingTrue, checkTrue)),
          });
        }
      }
    }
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

export function extractBalanced(sql: string, openParenIndex: number): string {
  if (sql[openParenIndex] !== "(") return "";
  let depth = 0;
  let i = openParenIndex;
  while (i < sql.length) {
    const c = sql[i];
    if (c === "(") depth += 1;
    else if (c === ")") {
      depth -= 1;
      if (depth === 0) return sql.slice(openParenIndex + 1, i);
    } else if (c === "'" || c === "\"") {
      const q = c;
      i += 1;
      while (i < sql.length) {
        if (sql[i] === q && sql[i + 1] === q) {
          i += 2;
          continue;
        }
        if (sql[i] === q) break;
        i += 1;
      }
    }
    i += 1;
  }
  return sql.slice(openParenIndex + 1);
}

function fallbackParse(file: IndexedFile): FileAst {
  const sql = stripSqlComments(file.content);
  const ast: FileAst = { file, tables: [], enabled: new Set(), policies: [] };

  const tableRe =
    /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:ONLY\s+)?(?:("?)([^\s."(]+)\1\.)?("?)([^\s."(]+)\3/gi;
  let m: RegExpExecArray | null;
  while ((m = tableRe.exec(sql)) !== null) {
    const schema = (m[2] ?? "public").replace(/"/g, "").toLowerCase();
    const name = (m[4] ?? "").replace(/"/g, "").toLowerCase();
    if (!name) continue;
    const after = skipWs(sql, m.index + m[0].length);
    const columns = sql[after] === "(" ? parseColumnList(extractBalanced(sql, after)) : [];
    ast.tables.push({ schema, name, evidence: evidenceOf(file, m.index), file, columns });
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
    const preds = `${using} ${withCheck}`;
    const usingTrue = isAlwaysTrue(using);
    const checkTrue = isAlwaysTrue(withCheck);
    ast.policies.push({
      name: nameTok.ident,
      schema,
      table,
      roleList,
      roles: roleList.join(", "),
      using,
      withCheck,
      usingTrue,
      checkTrue,
      hasAuthUid: /auth\.uid\s*\(/i.test(preds),
      evidence: evidenceOf(file, policyPredicateIndex(file.content, m.index, usingTrue, checkTrue)),
    });
  }

  return ast;
}

function parseProject(files: IndexedFile[]): FileAst[] {
  const hit = cache.get(files);
  if (hit) return hit;
  const out: FileAst[] = [];
  for (const file of files) {
    if (file.kind !== "migration" && !file.relPath.replace(/\\/g, "/").endsWith(".sql")) continue;
    out.push(parseFileWithPg(file) ?? fallbackParse(file));
  }
  cache.set(files, out);
  return out;
}

export function parseCreatedTables(files: IndexedFile[]): CreatedTable[] {
  const exposed = exposedSchemas(files);
  const out: CreatedTable[] = [];
  for (const ast of parseProject(files)) {
    for (const t of ast.tables) {
      if (SKIP_SCHEMAS.has(t.schema)) continue;
      if (!exposed.has(t.schema)) continue;
      out.push(t);
    }
  }
  return out;
}

export function rlsEnabledTables(files: IndexedFile[]): Set<string> {
  const out = new Set<string>();
  for (const ast of parseProject(files)) {
    for (const k of ast.enabled) out.add(k);
  }
  return out;
}

export function parsePolicies(files: IndexedFile[]): ParsedPolicy[] {
  const exposed = exposedSchemas(files);
  const out: ParsedPolicy[] = [];
  for (const ast of parseProject(files)) {
    for (const p of ast.policies) {
      if (SKIP_SCHEMAS.has(p.schema)) continue;
      if (!exposed.has(p.schema)) continue;
      out.push(p);
    }
  }
  return out;
}

export function isAlwaysTrue(expr: string): boolean {
  return /^\s*\(?\s*true\s*\)?\s*$/i.test(expr);
}
