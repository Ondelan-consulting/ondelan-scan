// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { finding, type Check, type Finding } from "../types.js";
import { parseLeadingCall, unwrapSelectCall } from "../_shared/sql-nullability.js";
import {
  DENY_VOCAB,
  ROLE_HELPER,
  evidenceInFunction,
  isJwtCallable,
  matchingParen,
  plpgsqlAssignments,
  plpgsqlIfBranchEnd,
  plpgsqlThenAt,
  replaySqlFunctions,
} from "../_shared/sql-functions.js";

function startsWithCoalesce(expr: string): boolean {
  return /^COALESCE\s*\(/i.test(unwrapSelectCall(expr));
}

function rhsIsDirectRoleHelper(rhs: string): boolean {
  if (startsWithCoalesce(rhs)) return false;
  const t = unwrapSelectCall(rhs);
  const call = parseLeadingCall(t);
  if (!call || call.rest) return false;
  ROLE_HELPER.lastIndex = 0;
  return ROLE_HELPER.test(`${call.name}(`);
}

interface RoleAsg {
  name: string;
  index: number;
  nullable: boolean;
}

function roleAssignments(body: string): RoleAsg[] {
  const out: RoleAsg[] = [];
  for (const a of plpgsqlAssignments(body)) {
    out.push({ name: a.name, index: a.index, nullable: rhsIsDirectRoleHelper(a.rhs) });
  }
  const into = /\bSELECT\b([\s\S]{0,400}?)\bINTO\s+([a-zA-Z_][\w]*)/gi;
  let m: RegExpExecArray | null;
  while ((m = into.exec(body)) !== null) {
    const selectList = (m[1] ?? "").trim();
    out.push({
      name: m[2]!.toLowerCase(),
      index: m.index,
      nullable: rhsIsDirectRoleHelper(`SELECT ${selectList}`),
    });
  }
  out.sort((a, b) => a.index - b.index);
  return out;
}

function nullableVarsAt(asgs: RoleAsg[], pos: number): Set<string> {
  const last = new Map<string, boolean>();
  for (const a of asgs) {
    if (a.index >= pos) break;
    last.set(a.name, a.nullable);
  }
  const out = new Set<string>();
  for (const [k, v] of last) if (v) out.add(k);
  return out;
}

const ROLE_NAME =
  "(?:current_user_[\\w]*role|get_role|auth_role|user_role|my_role|jwt_role|member_role|org_role|app_role|[\\w]+_user_role|[\\w]+_org_role)";

function coalesceWrapsRoleOrVar(condition: string, varNames: Set<string>): boolean {
  const re = /\bCOALESCE\s*\(/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(condition)) !== null) {
    const close = matchingParen(condition, m.index + m[0].length - 1);
    if (close < 0) continue;
    const inside = condition.slice(m.index + m[0].length, close);
    const first = inside.split(",")[0] ?? inside;
    const inner = unwrapSelectCall(first);
    ROLE_HELPER.lastIndex = 0;
    if (ROLE_HELPER.test(inner)) return true;
    const call = parseLeadingCall(inner);
    if (call && ROLE_HELPER.test(`${call.name}(`)) return true;
    for (const v of varNames) {
      if (new RegExp(`^${v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "i").test(inner.trim())) return true;
    }
  }
  if (
    new RegExp(`(?:[a-zA-Z_][\\w]*\\.)?${ROLE_NAME}\\s*\\([^)]*\\)\\s*IS\\s+NULL`, "i").test(condition)
  ) {
    return true;
  }
  for (const v of varNames) {
    const ident = v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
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
      "SECURITY DEFINER bodies that deny with `role NOT IN (...)` or `NOT (role IN (...))`. NULL compared with IN is unknown, so non-members skip the deny branch. Also tracks a direct assignment of a role helper into a local variable (`:=`, DECLARE initializer, or `SELECT … INTO`).",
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
      const asgs = roleAssignments(body);
      const ifRe = /\bIF\b/gi;
      let m: RegExpExecArray | null;
      while ((m = ifRe.exec(body)) !== null) {
        const thenAt = plpgsqlThenAt(body, m.index + 2);
        if (thenAt < 0) continue;
        const condition = body.slice(m.index + 2, thenAt);
        const vars = nullableVarsAt(asgs, m.index);
        if (!conditionMentionsRole(condition, vars)) continue;
        const shape = nullBypassShape(condition);
        if (!shape) continue;
        if (coalesceWrapsRoleOrVar(condition, vars)) continue;
        const afterThen = body.slice(thenAt, plpgsqlIfBranchEnd(body, thenAt));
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
