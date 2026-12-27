// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import {
  isBooleanReturn,
  lookupSqlFunctions,
  matchingParen,
  type SqlFunction,
} from "./sql-functions.js";

export type Nullability = "never" | "null" | "unknown";

const nullCache = new WeakMap<Map<string, SqlFunction>, Map<string, Nullability>>();

function stripOuterParens(expr: string): string {
  let t = expr.trim();
  while (t.startsWith("(")) {
    const close = matchingParen(t, 0);
    if (close !== t.length - 1) break;
    t = t.slice(1, close).trim();
  }
  return t;
}

function sliceTo(src: string, from: number, pred: (i: number) => boolean): number {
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
    else if (depth === 0 && pred(i)) return i;
  }
  return src.length;
}

function atKeyword(src: string, i: number, keyword: string): boolean {
  if (i > 0 && /[A-Za-z0-9_]/.test(src[i - 1]!)) return false;
  return new RegExp(`^${keyword}\\b`, "i").test(src.slice(i));
}

export function splitTopLevelKeyword(src: string, keyword: "AND" | "OR"): string[] {
  const parts: string[] = [];
  let depth = 0;
  let inS = false;
  let inD = false;
  let start = 0;
  for (let i = 0; i < src.length; i++) {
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
      depth += 1;
      continue;
    }
    if (c === ")") {
      depth = Math.max(0, depth - 1);
      continue;
    }
    if (depth !== 0) continue;
    if (!atKeyword(src, i, keyword)) continue;
    if (keyword === "AND") {
      const before = src.slice(start, i);
      if (/\bBETWEEN\b[\s\S]*$/i.test(before) && !/\bAND\b/i.test(before.replace(/^[\s\S]*\bBETWEEN\b/i, ""))) {
        continue;
      }
    }
    const left = src.slice(start, i).trim();
    if (left) parts.push(left);
    i += keyword.length - 1;
    start = i + 1;
  }
  const tail = src.slice(start).trim();
  if (tail) parts.push(tail);
  return parts.length ? parts : [src.trim()];
}

function isTrueFalseLiteral(expr: string): Nullability | undefined {
  const t = stripOuterParens(expr);
  if (/^(true|false)(?:::(?:boolean|bool))?\s*$/i.test(t)) return "never";
  if (/^null(?:::(?:boolean|bool))?\s*$/i.test(t)) return "null";
  return undefined;
}

export function hasTopLevelFrom(sql: string): boolean {
  let depth = 0;
  let inS = false;
  let inD = false;
  for (let i = 0; i < sql.length; i++) {
    const c = sql[i];
    if (inS) {
      if (c === "'" && sql[i + 1] === "'") {
        i += 1;
        continue;
      }
      if (c === "'") inS = false;
      continue;
    }
    if (inD) {
      if (c === '"' && sql[i + 1] === '"') {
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
    else if (depth === 0 && atKeyword(sql, i, "FROM")) return true;
  }
  return false;
}

function hasTopLevelGroupBy(sql: string): boolean {
  let depth = 0;
  let inS = false;
  let inD = false;
  for (let i = 0; i < sql.length; i++) {
    const c = sql[i];
    if (inS) {
      if (c === "'" && sql[i + 1] === "'") {
        i += 1;
        continue;
      }
      if (c === "'") inS = false;
      continue;
    }
    if (inD) {
      if (c === '"' && sql[i + 1] === '"') {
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
    else if (depth === 0 && atKeyword(sql, i, "GROUP") && /^\s+BY\b/i.test(sql.slice(i + 5))) return true;
  }
  return false;
}

export function parseLeadingCall(expr: string): { name: string; args: string; rest: string } | undefined {
  const t = expr.trim();
  const m = /^(?:([a-zA-Z_][\w]*)\.)?([a-zA-Z_][\w]*)\s*\(/.exec(t);
  if (!m) return undefined;
  const open = m[0].length - 1;
  const close = matchingParen(t, open);
  if (close < 0) return undefined;
  const schema = m[1];
  const name = m[2]!;
  const qname = schema ? `${schema}.${name}` : name;
  return { name: qname, args: t.slice(open + 1, close), rest: t.slice(close + 1).trim() };
}

function combineAnd(parts: Nullability[]): Nullability {
  if (parts.includes("unknown")) return "unknown";
  if (parts.includes("null")) return "null";
  return "never";
}

function combineOr(parts: Nullability[]): Nullability {
  if (parts.includes("unknown")) return "unknown";
  if (parts.includes("null")) return "null";
  return "never";
}

function sqlSelectExpr(body: string): string {
  let t = body.trim().replace(/;\s*$/, "");
  t = t.replace(/^\s*SELECT\s+(?:DISTINCT\s+)?/i, "");
  return t.trim();
}

function splitCommaArgs(inside: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let inS = false;
  let inD = false;
  let start = 0;
  for (let i = 0; i <= inside.length; i++) {
    const ch = i < inside.length ? inside[i] : ",";
    if (inS) {
      if (ch === "'" && inside[i + 1] === "'") {
        i += 1;
        continue;
      }
      if (ch === "'") inS = false;
      continue;
    }
    if (inD) {
      if (ch === '"' && inside[i + 1] === '"') {
        i += 1;
        continue;
      }
      if (ch === '"') inD = false;
      continue;
    }
    if (ch === "'") {
      inS = true;
      continue;
    }
    if (ch === '"') {
      inD = true;
      continue;
    }
    if (ch === "(") depth += 1;
    else if (ch === ")") depth = Math.max(0, depth - 1);
    else if (ch === "," && depth === 0) {
      parts.push(inside.slice(start, i).trim());
      start = i + 1;
    }
  }
  return parts;
}

function coalesceNullability(inside: string, all: Map<string, SqlFunction>, visiting: Set<string>): Nullability {
  const parts = splitCommaArgs(inside);
  const last = parts[parts.length - 1] ?? "";
  const lastN = exprNullability(last, all, visiting);
  if (lastN === "never") return "never";
  return "unknown";
}

function isCountSelect(selectBody: string): boolean {
  const inner = sqlSelectExpr(selectBody);
  return /^(?:pg_catalog\.)?count\s*\(/i.test(inner);
}

function topLevelComparison(expr: string): { left: string; right: string } | undefined {
  let depth = 0;
  let inS = false;
  let inD = false;
  for (let i = 0; i < expr.length; i++) {
    const c = expr[i];
    if (inS) {
      if (c === "'" && expr[i + 1] === "'") {
        i += 1;
        continue;
      }
      if (c === "'") inS = false;
      continue;
    }
    if (inD) {
      if (c === '"' && expr[i + 1] === '"') {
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
      depth += 1;
      continue;
    }
    if (c === ")") {
      depth = Math.max(0, depth - 1);
      continue;
    }
    if (depth !== 0) continue;
    if (atKeyword(expr, i, "IS")) return undefined;
    if (atKeyword(expr, i, "NOT") && /^\s+IN\b/i.test(expr.slice(i + 3))) {
      const rest = expr.slice(i + 3).replace(/^\s+IN\b/i, "");
      return { left: expr.slice(0, i).trim(), right: rest.trim() };
    }
    if (atKeyword(expr, i, "IN")) {
      return { left: expr.slice(0, i).trim(), right: expr.slice(i + 2).trim() };
    }
    if (expr.startsWith("<>", i) || expr.startsWith("!=", i) || expr.startsWith("<=", i) || expr.startsWith(">=", i)) {
      return { left: expr.slice(0, i).trim(), right: expr.slice(i + 2).trim() };
    }
    if (c === "=" || c === "<" || c === ">") {
      return { left: expr.slice(0, i).trim(), right: expr.slice(i + 1).trim() };
    }
  }
  return undefined;
}

export function unwrapSelectCall(expr: string): string {
  let t = stripOuterParens(expr);
  for (let n = 0; n < 4; n++) {
    const next = stripOuterParens(t);
    if (/^SELECT\s+/i.test(next) && !hasTopLevelFrom(next)) {
      t = stripOuterParens(next.replace(/^SELECT\s+/i, ""));
      continue;
    }
    t = next;
    break;
  }
  return t;
}

export function exprNullability(
  expr: string,
  all: Map<string, SqlFunction>,
  visiting: Set<string>,
): Nullability {
  const t = stripOuterParens(expr);
  if (!t) return "unknown";

  const orParts = splitTopLevelKeyword(t, "OR");
  if (orParts.length > 1) return combineOr(orParts.map((p) => exprNullability(p, all, visiting)));
  const andParts = splitTopLevelKeyword(t, "AND");
  if (andParts.length > 1) return combineAnd(andParts.map((p) => exprNullability(p, all, visiting)));

  const lit = isTrueFalseLiteral(t);
  if (lit) return lit;
  if (/^'(?:[^']|'')*'$/.test(t)) return "never";
  if (/^\d+(\.\d+)?$/.test(t)) return "never";

  if (/^EXISTS\s*\(/i.test(t)) return "never";

  if (/^COALESCE\s*\(/i.test(t)) {
    const open = t.indexOf("(");
    const cidx = matchingParen(t, open);
    if (cidx > open) return coalesceNullability(t.slice(open + 1, cidx), all, visiting);
    return "unknown";
  }

  if (/^NOT\s+/i.test(t)) {
    return exprNullability(t.replace(/^NOT\s+/i, ""), all, visiting);
  }

  if (/\bIS\s+(NOT\s+)?(NULL|TRUE|FALSE|UNKNOWN)\b/i.test(t)) return "never";
  if (/\bIS\s+(NOT\s+)?DISTINCT\s+FROM\b/i.test(t)) return "never";

  const cmp = topLevelComparison(t);
  if (cmp) {
    const left = exprNullability(cmp.left, all, visiting);
    const right = exprNullability(cmp.right, all, visiting);
    if (left === "null" || right === "null") return "null";
    if (left === "never" && right === "never") return "never";
    return "unknown";
  }

  if (/^\(\s*SELECT\b/i.test(t) || /^SELECT\b/i.test(t)) {
    const inner = t.startsWith("(") ? stripOuterParens(t) : t;
    if (hasTopLevelFrom(inner)) {
      if (!hasTopLevelGroupBy(inner) && isCountSelect(inner)) return "never";
      return "unknown";
    }
    return exprNullability(sqlSelectExpr(inner), all, visiting);
  }

  const call = parseLeadingCall(t);
  if (call && !call.rest) {
    const lname = call.name.toLowerCase();
    const base = lname.split(".").pop() ?? lname;
    if (base === "exists") return "never";
    if (base === "coalesce") return coalesceNullability(call.args, all, visiting);
    const fns = lookupSqlFunctions(all, call.name);
    if (!fns.length) return "unknown";
    let seenNull = false;
    let seenUnknown = false;
    for (const fn of fns) {
      const n = functionResultNullability(fn, all, visiting);
      if (n === "null") seenNull = true;
      else if (n === "unknown") seenUnknown = true;
    }
    if (seenNull) return "null";
    if (seenUnknown) return "unknown";
    return "never";
  }

  return "unknown";
}

function plpgsqlReturnExprs(body: string): string[] {
  const out: string[] = [];
  const re = /\bRETURN\s+/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(body)) !== null) {
    const rest = body.slice(m.index + m[0].length);
    if (/^QUERY\b/i.test(rest) || /^NEXT\b/i.test(rest)) continue;
    const end = sliceTo(rest, 0, (i) => rest[i] === ";");
    const expr = rest.slice(0, end).trim();
    if (expr) out.push(expr);
  }
  return out;
}

export function functionResultNullability(
  fn: SqlFunction,
  all: Map<string, SqlFunction>,
  visiting: Set<string> = new Set(),
): Nullability {
  let cache = nullCache.get(all);
  if (!cache) {
    cache = new Map();
    nullCache.set(all, cache);
  }
  if (!visiting.size && cache.has(fn.signature)) return cache.get(fn.signature)!;
  if (visiting.has(fn.signature)) return "unknown";
  visiting.add(fn.signature);
  try {
    const lang = fn.language;
    let result: Nullability = "unknown";
    if (lang === "sql" || (!lang && /^\s*SELECT\b/i.test(fn.body))) {
      const body = fn.body.trim().replace(/;\s*$/, "");
      if (hasTopLevelFrom(body) && !isBooleanReturn(fn)) {
        result = "null";
      } else if (hasTopLevelFrom(body) && isBooleanReturn(fn)) {
        if (!hasTopLevelGroupBy(body) && isCountSelect(body)) result = "never";
        else result = "unknown";
      } else {
        result = exprNullability(sqlSelectExpr(body), all, visiting);
      }
    } else if (lang === "plpgsql") {
      const returns = plpgsqlReturnExprs(fn.body);
      if (!returns.length) {
        result = "unknown";
      } else {
        let seenNull = false;
        let seenUnknown = false;
        for (const r of returns) {
          const n = exprNullability(r, all, visiting);
          if (n === "null") seenNull = true;
          else if (n === "unknown") seenUnknown = true;
        }
        if (seenNull) result = "null";
        else if (seenUnknown) result = "unknown";
        else result = "never";
      }
    }
    cache.set(fn.signature, result);
    return result;
  } finally {
    visiting.delete(fn.signature);
  }
}

/** True only when a boolean helper's body is shown to be able to return NULL. */
export function booleanHelperShownNullable(fn: SqlFunction, all: Map<string, SqlFunction>): boolean {
  if (!isBooleanReturn(fn)) return false;
  return functionResultNullability(fn, all) === "null";
}

function operandLooksGuarded(operand: string): boolean {
  const t = unwrapSelectCall(operand);
  if (/\bCOALESCE\s*\(/i.test(t) && /\bfalse\b/i.test(t)) return true;
  if (/\bIS\s+NOT\s+TRUE\b/i.test(t)) return true;
  if (/\bIS\s+DISTINCT\s+FROM\s+true\b/i.test(t)) return true;
  if (/\bIS\s+NOT\s+DISTINCT\s+FROM\s+false\b/i.test(t)) return true;
  return false;
}

/** True when the AND/OR operand containing `from` is null-guarded. */
export function operandNullGuarded(condition: string, from: number): boolean {
  const orParts = splitTopLevelKeyword(condition, "OR");
  if (orParts.length > 1) {
    let pos = 0;
    for (const part of orParts) {
      const idx = condition.indexOf(part, pos);
      if (idx <= from && from < idx + part.length) return operandNullGuarded(part, from - idx);
      pos = idx + part.length;
    }
  }
  const andParts = splitTopLevelKeyword(condition, "AND");
  if (andParts.length > 1) {
    let pos = 0;
    for (const part of andParts) {
      const idx = condition.indexOf(part, pos);
      if (idx <= from && from < idx + part.length) return operandNullGuarded(part, from - idx);
      pos = idx + part.length;
    }
  }
  return operandLooksGuarded(condition);
}
