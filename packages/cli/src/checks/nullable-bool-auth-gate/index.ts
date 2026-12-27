// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { finding, type Check, type Finding } from "../types.js";
import {
  booleanHelperShownNullable,
  operandNullGuarded,
  parseLeadingCall,
  unwrapSelectCall,
} from "../_shared/sql-nullability.js";
import {
  DENY_VOCAB,
  evidenceInFunction,
  isBooleanReturn,
  lookupSqlFunctions,
  matchingParen,
  plpgsqlAssignments,
  plpgsqlIfBranchEnd,
  plpgsqlThenAt,
  replaySqlFunctions,
  type SqlFunction,
} from "../_shared/sql-functions.js";

const SKIP_CALLEE = /^(exists|found|null|coalesce|greatest|least|nullif)$/i;

function directHelperName(expr: string): string | undefined {
  const t = unwrapSelectCall(expr);
  const call = parseLeadingCall(t);
  if (!call || call.rest) return undefined;
  const base = call.name.split(".").pop() ?? call.name;
  if (SKIP_CALLEE.test(base)) return undefined;
  return call.name;
}

interface BoolAsg {
  name: string;
  index: number;
  helper?: string;
  nullable: boolean;
}

function boolAssignments(body: string, all: Map<string, SqlFunction>): BoolAsg[] {
  const out: BoolAsg[] = [];
  for (const a of plpgsqlAssignments(body)) {
    const helper = directHelperName(a.rhs);
    const nullable = helper
      ? lookupSqlFunctions(all, helper).some((fn) => isBooleanReturn(fn) && booleanHelperShownNullable(fn, all))
      : false;
    out.push({ name: a.name, index: a.index, helper, nullable });
  }
  const into = /\bSELECT\b([\s\S]{0,400}?)\bINTO\s+([a-zA-Z_][\w]*)/gi;
  let m: RegExpExecArray | null;
  while ((m = into.exec(body)) !== null) {
    const selectList = (m[1] ?? "").trim();
    const helper = directHelperName(`SELECT ${selectList}`);
    const nullable = helper
      ? lookupSqlFunctions(all, helper).some((fn) => isBooleanReturn(fn) && booleanHelperShownNullable(fn, all))
      : false;
    out.push({ name: m[2]!.toLowerCase(), index: m.index, helper, nullable });
  }
  out.sort((a, b) => a.index - b.index);
  return out;
}

/** var -> helper name last assigned as shown-nullable before `pos`. */
function nullableVarsAt(asgs: BoolAsg[], pos: number): Map<string, string> {
  const last = new Map<string, { nullable: boolean; helper?: string }>();
  for (const a of asgs) {
    if (a.index >= pos) break;
    last.set(a.name, { nullable: a.nullable, helper: a.helper });
  }
  const out = new Map<string, string>();
  for (const [k, v] of last) {
    if (v.nullable) out.set(k, v.helper ?? k);
  }
  return out;
}

function skipCallPrefix(condition: string, from: number): number {
  let i = from;
  while (i < condition.length && /\s/.test(condition[i]!)) i += 1;
  for (let n = 0; n < 6; n++) {
    while (i < condition.length && /\s/.test(condition[i]!)) i += 1;
    if (condition[i] === "(") {
      i += 1;
      continue;
    }
    if (/^SELECT\b/i.test(condition.slice(i))) {
      i += 6;
      continue;
    }
    break;
  }
  return i;
}

function calleeAt(condition: string, notIndex: number): { name: string; call: string; at: number } | undefined {
  const i = skipCallPrefix(condition, notIndex + 3);
  const m = /^(?:[a-zA-Z_][\w]*\.)?[a-zA-Z_][\w]*\s*\(/.exec(condition.slice(i));
  if (!m) return undefined;
  const open = i + m[0].length - 1;
  const close = matchingParen(condition, open);
  if (close < 0) return undefined;
  const name = m[0].replace(/\s*\($/, "");
  return { name, call: condition.slice(i, close + 1), at: notIndex };
}

function negatedHelperCalls(condition: string): { name: string; call: string; at: number }[] {
  const out: { name: string; call: string; at: number }[] = [];
  const re = /\bNOT\b/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(condition)) !== null) {
    const after = condition.slice(m.index + 3);
    if (/^\s*(?:EXISTS|IN|NULL|TRUE|FALSE|DISTINCT|FOUND)\b/i.test(after)) continue;
    const cal = calleeAt(condition, m.index);
    if (!cal) continue;
    const base = cal.name.split(".").pop() ?? cal.name;
    if (SKIP_CALLEE.test(base)) continue;
    out.push(cal);
  }
  return out;
}

const check: Check = {
  meta: {
    id: "nullable-bool-auth-gate",
    skill: "nullable-bool-auth-gate",
    title: "Nullable boolean auth helper negated as a deny gate",
    severity: "high",
    category: "rls-leaks",
    description:
      "IF NOT helper(...) THEN deny, when the boolean helper can return NULL (OR of a nullable comparison, IN of a nullable helper, or propagation). NOT NULL is unknown, so the deny branch is skipped.",
    modes: ["static"],
    references: [
      {
        title: "CWE-284: Improper Access Control",
        url: "https://cwe.mitre.org/data/definitions/284.html",
      },
      {
        title: "PostgreSQL: boolean operators and NULL (three-valued logic)",
        url: "https://www.postgresql.org/docs/current/functions-logical.html",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    const all = replaySqlFunctions(ctx.files);
    const nullableBool = new Map<string, SqlFunction>();
    for (const fn of all.values()) {
      if (!isBooleanReturn(fn)) continue;
      if (booleanHelperShownNullable(fn, all)) nullableBool.set(fn.signature, fn);
    }
    if (!nullableBool.size) return findings;

    const nullableByName = new Map<string, SqlFunction[]>();
    for (const fn of nullableBool.values()) {
      const key = `${fn.schema}.${fn.name}`;
      const arr = nullableByName.get(key) ?? [];
      arr.push(fn);
      nullableByName.set(key, arr);
      const bare = nullableByName.get(fn.name) ?? [];
      bare.push(fn);
      nullableByName.set(fn.name, bare);
    }

    for (const fn of all.values()) {
      const body = fn.body;
      const asgs = boolAssignments(body, all);
      const ifRe = /\bIF\b/gi;
      let m: RegExpExecArray | null;
      while ((m = ifRe.exec(body)) !== null) {
        const thenAt = plpgsqlThenAt(body, m.index + 2);
        if (thenAt < 0) continue;
        const condition = body.slice(m.index + 2, thenAt);
        const branchEnd = plpgsqlIfBranchEnd(body, thenAt);
        const afterThen = body.slice(thenAt, branchEnd);
        if (!DENY_VOCAB.test(afterThen)) continue;

        const vars = nullableVarsAt(asgs, m.index);
        const calls = negatedHelperCalls(condition);
        const hit = calls.find((c) => {
          if (operandNullGuarded(condition, c.at)) return false;
          const n = c.name.toLowerCase();
          return Boolean(nullableByName.get(n)?.length);
        });
        const varHit =
          !hit
            ? [...vars.entries()].find(([v]) =>
                new RegExp(`\\bNOT\\s+(?:\\(\\s*(?:SELECT\\s+)?)?${v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "i").test(condition),
              )
            : undefined;
        if (!hit && !varHit) continue;

        const helperName = hit?.name ?? varHit?.[1];
        if (!helperName) continue;
        findings.push(
          finding(check.meta, {
            title: `${fn.signature} negates a nullable boolean helper as a deny gate`,
            evidence: evidenceInFunction(fn, /\bNOT\s+(?:\(\s*(?:SELECT\s+)?)?(?:[a-zA-Z_][\w]*\.)?[a-zA-Z_][\w]*\s*\(/i),
            message: `${fn.signature} uses IF NOT ${helperName}(...) THEN deny. The helper can return NULL (three-valued logic), and NOT NULL is unknown, so the deny branch is skipped. Wrap the helper in COALESCE(..., false) or compare with IS NOT TRUE.`,
            fix: "COALESCE the boolean helper to false (on the helper, the caller, or both). Prefer IF helper(...) IS NOT TRUE THEN deny. Suggested, unreviewed. This check does not emit SQL.",
          }),
        );
        break;
      }
    }
    return findings;
  },
};

export default check;
