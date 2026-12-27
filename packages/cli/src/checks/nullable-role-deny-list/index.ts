// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { finding, type Check, type Finding } from "../types.js";
import {
  DENY_VOCAB,
  ROLE_HELPER,
  evidenceInFunction,
  isJwtCallable,
  replaySqlFunctions,
} from "../_shared/sql-functions.js";

function thenAtDepth(src: string, from: number): number {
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

function assignedRoleVars(body: string): Map<string, number> {
  const out = new Map<string, number>();
  const re =
    /\b([a-zA-Z_][\w]*)\s*:=\s*(?:[a-zA-Z_][\w]*\.)?(?:current_user_[\w]*role|get_role|auth_role|user_role|my_role|jwt_role|member_role|org_role|app_role|[\w]+_user_role|[\w]+_org_role)\s*\(/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(body)) !== null) out.set(m[1]!.toLowerCase(), m.index);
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
      "SECURITY DEFINER bodies that deny with `role NOT IN (...)` or `NOT (role IN (...))`. NULL compared with IN is unknown, so non-members skip the deny branch.",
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
        const thenAt = thenAtDepth(body, m.index + 2);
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
