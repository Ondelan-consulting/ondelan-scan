// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { finding, type Check, type Finding } from "../types.js";
import {
  DENY_VOCAB,
  ROLE_HELPER,
  evidenceInFunction,
  isJwtCallable,
  matchingParen,
  plpgsqlThenAt,
  replaySqlFunctions,
} from "../_shared/sql-functions.js";

function stripOuterParens(expr: string): string {
  let t = expr.trim();
  while (t.startsWith("(")) {
    const close = matchingParen(t, 0);
    if (close !== t.length - 1) break;
    t = t.slice(1, close).trim();
  }
  return t;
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

function rhsMentionsRoleHelper(rhs: string): boolean {
  ROLE_HELPER.lastIndex = 0;
  return ROLE_HELPER.test(rhs);
}

function rhsIsCoalesced(rhs: string): boolean {
  return /^COALESCE\s*\(/i.test(stripOuterParens(rhs));
}

function assignedRoleVars(body: string): Map<string, number> {
  const out = new Map<string, number>();
  const asg = /\b([a-zA-Z_][\w]*)\s*:=/gi;
  let m: RegExpExecArray | null;
  while ((m = asg.exec(body)) !== null) {
    const rhs = rhsUntilSemi(body, m.index + m[0].length);
    if (rhsIsCoalesced(rhs)) continue;
    if (!rhsMentionsRoleHelper(rhs)) continue;
    out.set(m[1]!.toLowerCase(), m.index);
  }
  const into = /\bSELECT\b([\s\S]{0,500}?)\bINTO\s+([a-zA-Z_][\w]*)/gi;
  while ((m = into.exec(body)) !== null) {
    const selectList = m[1] ?? "";
    if (/^[\s\S]*\b(?:FROM|WHERE|JOIN)\b/i.test(selectList) && !rhsMentionsRoleHelper(selectList)) {
      continue;
    }
    if (!rhsMentionsRoleHelper(selectList)) continue;
    if (/COALESCE\s*\(/i.test(selectList)) continue;
    out.set(m[2]!.toLowerCase(), m.index);
  }
  return out;
}

const ROLE_NAME =
  "(?:current_user_[\\w]*role|get_role|auth_role|user_role|my_role|jwt_role|member_role|org_role|app_role|[\\w]+_user_role|[\\w]+_org_role)";

function isNullGuarded(condition: string, varNames: Set<string>): boolean {
  if (
    new RegExp(
      `COALESCE\\s*\\(\\s*(?:SELECT\\s+)?(?:[a-zA-Z_][\\w]*\\.)?${ROLE_NAME}\\s*\\(`,
      "i",
    ).test(condition)
  ) {
    return true;
  }
  if (
    new RegExp(
      `(?:[a-zA-Z_][\\w]*\\.)?${ROLE_NAME}\\s*\\([^)]*\\)\\s*IS\\s+NULL`,
      "i",
    ).test(condition)
  ) {
    return true;
  }
  for (const v of varNames) {
    const ident = v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    if (new RegExp(`COALESCE\\s*\\(\\s*${ident}\\b`, "i").test(condition)) return true;
    if (new RegExp(`\\b${ident}\\s+IS\\s+NULL`, "i").test(condition)) return true;
  }
  return false;
}

/** True for `expr NOT IN (...)` or `NOT (expr IN (...))` at the comparison. */
function nullBypassShape(condition: string): { index: number } | undefined {
  const notIn = /\bNOT\s+IN\s*\(/i.exec(condition);
  if (notIn) return { index: notIn.index };
  const notParenIn = /\bNOT\s*\(\s*[\s\S]{0,180}?\bIN\s*\(/i.exec(condition);
  if (notParenIn) return { index: notParenIn.index };
  return undefined;
}

function conditionMentionsRole(condition: string, vars: Set<string>): boolean {
  ROLE_HELPER.lastIndex = 0;
  if (ROLE_HELPER.test(condition)) return true;
  for (const v of vars) {
    if (new RegExp(`\\b${v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "i").test(condition)) {
      return true;
    }
  }
  return false;
}

const check: Check = {
  meta: {
    id: "nullable-role-deny-list",
    skill: "nullable-role-deny-list",
    title: "Nullable role helper used as a deny list",
    severity: "high",
    category: "rls-leaks",
    description:
      "SECURITY DEFINER bodies that deny with `role NOT IN (...)` or `NOT (role IN (...))`. NULL compared with IN is unknown, so non-members skip the deny branch. Also tracks role helper results stored in a local variable (`:=` or `SELECT … INTO`).",
    modes: ["static"],
    references: [
      {
        title: "CWE-284: Improper Access Control",
        url: "https://cwe.mitre.org/data/definitions/284.html",
      },
      {
        title: "PostgreSQL: comparison predicates (NULL IN)",
        url: "https://www.postgresql.org/docs/current/functions-comparison.html",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const fn of replaySqlFunctions(ctx.files).values()) {
      if (!fn.securityDefiner) continue;
      if (!isJwtCallable(fn)) continue;
      const body = fn.body;
      const vars = assignedRoleVars(body);
      const varNames = new Set(vars.keys());
      const ifRe = /\bIF\b/gi;
      let m: RegExpExecArray | null;
      while ((m = ifRe.exec(body)) !== null) {
        const thenAt = plpgsqlThenAt(body, m.index + 2);
        if (thenAt < 0) continue;
        const condition = body.slice(m.index + 2, thenAt);
        if (!conditionMentionsRole(condition, varNames)) continue;
        const shape = nullBypassShape(condition);
        if (!shape) continue;
        if (isNullGuarded(condition, varNames)) continue;
        const afterThen = body.slice(thenAt, thenAt + 320);
        if (!DENY_VOCAB.test(afterThen)) continue;
        findings.push(
          finding(check.meta, {
            title: `${fn.signature} uses a nullable role helper as a deny list`,
            evidence: evidenceInFunction(fn, /\bNOT\s+(?:IN\s*\(|\(\s*[\s\S]{0,180}?\bIN\s*\()/i),
            message: `${fn.signature} denies when a role helper or role variable is NOT IN a literal list (or NOT (IN ...)). NULL compared with IN is unknown, so a non-member does not take the deny branch. Guard with IS NULL or COALESCE(positive_helper(...), false).`,
            fix: "Deny when the role is NULL, or gate on COALESCE(is_member(...), false). Do not use NOT IN as the membership check. Suggested, unreviewed.",
          }),
        );
        break;
      }
    }
    return findings;
  },
};

export default check;
