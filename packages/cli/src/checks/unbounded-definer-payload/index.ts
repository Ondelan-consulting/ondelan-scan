// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { finding, type Check, type Finding } from "../types.js";
import {
  JSONISH_TYPE,
  PAYLOAD_ARG_NAME,
  argIsWritten,
  evidenceInFunction,
  hasPayloadBound,
  isJwtCallable,
  replaySqlFunctions,
  tableColumnHasSizeCheck,
  writtenPayloadTarget,
} from "../_shared/sql-functions.js";

const check: Check = {
  meta: {
    id: "unbounded-definer-payload",
    skill: "unbounded-definer-payload",
    title: "JWT-callable SECURITY DEFINER write with an unbounded jsonb/text[] argument",
    severity: "medium",
    category: "rls-leaks",
    description:
      "SECURITY DEFINER functions callable by JWT roles that write a jsonb or text[] payload argument without a length, pg_column_size, jsonb_typeof+allowlist, validating helper, or table CHECK bound.",
    modes: ["static"],
    references: [
      {
        title: "CWE-770: Allocation of Resources Without Limits or Throttling",
        url: "https://cwe.mitre.org/data/definitions/770.html",
      },
      {
        title: "OWASP API4: Unrestricted Resource Consumption",
        url: "https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const fn of replaySqlFunctions(ctx.files).values()) {
      if (!fn.securityDefiner) continue;
      if (!isJwtCallable(fn)) continue;
      const payloadArgs = fn.args.filter(
        (a) => a.name && PAYLOAD_ARG_NAME.test(a.name) && JSONISH_TYPE.test(a.type),
      );
      if (!payloadArgs.length) continue;
      const unbounded = payloadArgs.filter((a) => {
        if (!argIsWritten(fn.body, a.name)) return false;
        if (hasPayloadBound(fn.body, a.name)) return false;
        const target = writtenPayloadTarget(fn.body, a.name);
        if (target && tableColumnHasSizeCheck(ctx.files, target.table, target.column)) {
          return false;
        }
        return true;
      });
      if (!unbounded.length) continue;
      const names = unbounded.map((a) => a.name).join(", ");
      findings.push(
        finding(check.meta, {
          title: `${fn.signature} writes an unbounded ${names} argument`,
          evidence: evidenceInFunction(
            fn,
            new RegExp(
              `(?:INSERT\\s+INTO[\\s\\S]{0,400}|UPDATE\\s+[\\s\\S]{0,200}SET[\\s\\S]{0,200})\\b${unbounded[0]!.name}\\b`,
              "i",
            ),
          ),
          message: `${fn.signature} is SECURITY DEFINER, callable by a JWT role, and writes ${names} (${unbounded.map((a) => a.type).join(", ")}) with no length / pg_column_size / jsonb_typeof allowlist / validating helper / table CHECK bound in the latest body.`,
          fix: "Reject oversize input before INSERT/UPDATE (length, pg_column_size, or a validating helper). Suggested, unreviewed. This check does not emit SQL.",
        }),
      );
    }
    return findings;
  },
};

export default check;
