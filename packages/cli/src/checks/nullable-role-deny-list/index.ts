// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { finding, type Check, type Finding } from "../types.js";
import {
  DENY_VOCAB,
  ROLE_HELPER,
  isJwtCallable,
  matchingParen,
  replaySqlFunctions,
} from "../_shared/sql-functions.js";

function skipWs(src: string, i: number): number {
  while (i < src.length && /\s/.test(src[i]!)) i += 1;
  return i;
}

/** Skip IN-then-deny when the same p_kind already fail-closes via COALESCE(positive, false). */
function hasPositiveKindSibling(body: string, prefix: string): boolean {
  const kind = /\bp_kind\s*=\s*'([^']+)'/i.exec(prefix)?.[1];
  if (!kind) return false;
  const escaped = kind.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(
    `p_kind\\s*=\\s*'${escaped}'[\\s\\S]{0,220}?COALESCE\\s*\\([\\s\\S]{0,160}?false\\s*\\)`,
    "i",
  );
  return re.test(body);
}

const check: Check = {
  meta: {
    id: "nullable-role-deny-list",
    skill: "nullable-role-deny-list",
    title: "Nullable role helper used as a deny list",
    severity: "high",
    category: "rls-leaks",
    description:
      "SECURITY DEFINER bodies that gate on current_user_*role(...) IN (...) or NOT IN (...) and then deny. NULL IN / NOT IN is unknown, so non-members skip the deny branch.",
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
      ROLE_HELPER.lastIndex = 0;
      let m: RegExpExecArray | null;
      const seen = new Set<number>();
      while ((m = ROLE_HELPER.exec(body)) !== null) {
        const open = body.indexOf("(", m.index + m[0].length - 1);
        const close = matchingParen(body, open);
        if (close < 0) continue;
        let i = skipWs(body, close + 1);
        while (body[i] === ")") i = skipWs(body, i + 1);
        const notIn = /^NOT\s+IN\b/i.test(body.slice(i));
        const isIn = !notIn && /^IN\b/i.test(body.slice(i));
        if (!notIn && !isIn) continue;
        const inKw = notIn ? body.slice(i).search(/\bIN\b/i) : 0;
        const inAt = i + (notIn ? inKw : 0);
        const listOpen = body.indexOf("(", inAt);
        const listClose = matchingParen(body, listOpen);
        if (listClose < 0) continue;
        if (seen.has(listOpen)) continue;
        seen.add(listOpen);
        const after = body.slice(listClose + 1, listClose + 280);
        const thenDeny = /\bTHEN\b/i.test(after.slice(0, 80)) && DENY_VOCAB.test(after);
        const notInDeny = notIn && DENY_VOCAB.test(after.slice(0, 280));
        if (!thenDeny && !notInDeny) continue;
        if (!notIn && hasPositiveKindSibling(body, body.slice(Math.max(0, m.index - 180), m.index))) {
          continue;
        }
        findings.push(
          finding(check.meta, {
            title: `${fn.signature} uses a nullable role helper as a deny list`,
            evidence: fn.evidence,
            message: `${fn.signature} denies when a role helper is ${notIn ? "NOT IN" : "IN"} a literal list. NULL compared with IN is unknown, so a non-member does not take the deny branch. Use COALESCE(positive_helper(...), false) as an allow gate.`,
            fix: "Replace the deny list with COALESCE(is_member(...), false) or an equivalent positive check. Suggested, unreviewed.",
          }),
        );
        break;
      }
    }
    return findings;
  },
};

export default check;
