// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { finding, type Check, type Finding } from "../types.js";
import {
  booleanHelperShownNullable,
  conditionNullGuarded,
} from "../_shared/sql-nullability.js";
import {
  DENY_VOCAB,
  evidenceInFunction,
  isBooleanReturn,
  lookupSqlFunctions,
  matchingParen,
  plpgsqlThenAt,
  replaySqlFunctions,
  type SqlFunction,
} from "../_shared/sql-functions.js";

const SKIP_CALLEE = /^(exists|found|null|coalesce|greatest|least|nullif)$/i;

function assignedNullableBoolVars(body: string, all: Map<string, SqlFunction>): Set<string> {
  const out = new Set<string>();
  const asg = /\b([a-zA-Z_][\w]*)\s*:=/gi;
  let m: RegExpExecArray | null;
  while ((m = asg.exec(body)) !== null) {
    const rhs = body.slice(m.index + m[0].length);
    let depth = 0;
    let inS = false;
    let end = rhs.length;
    for (let i = 0; i < rhs.length; i++) {
      const c = rhs[i];
      if (inS) {
        if (c === "'" && rhs[i + 1] === "'") {
          i += 1;
          continue;
        }
        if (c === "'") inS = false;
        continue;
      }
      if (c === "'") {
        inS = true;
        continue;
      }
      if (c === "(") depth += 1;
      else if (c === ")") depth = Math.max(0, depth - 1);
      else if (c === ";" && depth === 0) {
        end = i;
        break;
      }
    }
    const expr = rhs.slice(0, end);
    if (/COALESCE\s*\(/i.test(expr)) continue;
    const call = /(?:[a-zA-Z_][\w]*\.)?[a-zA-Z_][\w]*\s*\(/.exec(expr);
    if (!call) continue;
    const name = call[0].replace(/\s*\($/, "");
    if (SKIP_CALLEE.test(name.split(".").pop() ?? name)) continue;
    const fns = lookupSqlFunctions(all, name);
    if (fns.some((fn) => isBooleanReturn(fn) && booleanHelperShownNullable(fn, all))) {
      out.add(m[1]!.toLowerCase());
    }
  }
  return out;
}

function calleeAt(condition: string, notIndex: number): { name: string; call: string } | undefined {
  let i = notIndex + 3;
  while (i < condition.length && /\s/.test(condition[i]!)) i += 1;
  while (condition[i] === "(") {
    i += 1;
    while (i < condition.length && /\s/.test(condition[i]!)) i += 1;
  }
  const m = /^(?:[a-zA-Z_][\w]*\.)?[a-zA-Z_][\w]*\s*\(/.exec(condition.slice(i));
  if (!m) return undefined;
  const open = i + m[0].length - 1;
  const close = matchingParen(condition, open);
  if (close < 0) return undefined;
  const name = m[0].replace(/\s*\($/, "");
  return { name, call: condition.slice(i, close + 1) };
}

function negatedHelperCalls(condition: string): { name: string; call: string }[] {
  const out: { name: string; call: string }[] = [];
  const re = /\bNOT\b/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(condition)) !== null) {
    const after = condition.slice(m.index + 3);
    if (/^\s*(?:EXISTS|IN|NULL|TRUE|FALSE|DISTINCT)\b/i.test(after)) continue;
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
      "IF NOT helper(...) THEN deny, when the boolean helper can return NULL (OR of a nullable comparison, a no-row scalar subquery, or propagation). NOT NULL is unknown, so the deny branch is skipped.",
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
      const vars = assignedNullableBoolVars(body, all);
      const ifRe = /\bIF\b/gi;
      let m: RegExpExecArray | null;
      while ((m = ifRe.exec(body)) !== null) {
        const thenAt = plpgsqlThenAt(body, m.index + 2);
        if (thenAt < 0) continue;
        const condition = body.slice(m.index + 2, thenAt);
        if (conditionNullGuarded(condition)) continue;
        const afterThen = body.slice(thenAt, thenAt + 320);
        if (!DENY_VOCAB.test(afterThen)) continue;

        const calls = negatedHelperCalls(condition);
        const hit = calls.find((c) => {
          const n = c.name.toLowerCase();
          return Boolean(nullableByName.get(n)?.length);
        });
        const varHit =
          !hit &&
          [...vars].some((v) => new RegExp(`\\bNOT\\s+${v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "i").test(condition));
        if (!hit && !varHit) continue;

        const helperName = hit?.name ?? "a local boolean variable";
        findings.push(
          finding(check.meta, {
            title: `${fn.signature} negates a nullable boolean helper as a deny gate`,
            evidence: evidenceInFunction(fn, /\bNOT\s+(?:[a-zA-Z_][\w]*\.)?[a-zA-Z_][\w]*\s*\(/i),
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
