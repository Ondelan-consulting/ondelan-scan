// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { finding, type Check, type Finding } from "../types.js";
import {
  JSONISH_TYPE,
  PAYLOAD_ARG_NAME,
  SIZE_BOUND,
  WRITE_SQL,
  isJwtCallable,
  replaySqlFunctions,
} from "../_shared/sql-functions.js";

const check: Check = {
  meta: {
    id: "unbounded-definer-payload",
    skill: "unbounded-definer-payload",
    title: "JWT-callable SECURITY DEFINER write with an unbounded jsonb/text[] argument",
    severity: "medium",
    category: "rls-leaks",
    description:
      "SECURITY DEFINER functions granted to authenticated/anon that write jsonb or text[] payload arguments without an octet_length / array-length bound.",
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
      if (!WRITE_SQL.test(fn.body)) continue;
      if (SIZE_BOUND.test(fn.body)) continue;
      const payloadArgs = fn.args.filter(
        (a) => a.name && PAYLOAD_ARG_NAME.test(a.name) && JSONISH_TYPE.test(a.type),
      );
      if (!payloadArgs.length) continue;
      const names = payloadArgs.map((a) => a.name).join(", ");
      findings.push(
        finding(check.meta, {
          title: `${fn.signature} writes an unbounded ${names} argument`,
          evidence: fn.evidence,
          message: `${fn.signature} is SECURITY DEFINER, granted to a JWT role, and writes ${names} (${payloadArgs.map((a) => a.type).join(", ")}) with no octet_length / jsonb_array_length / cardinality bound in the latest body.`,
          fix: "Reject oversize input in the opening statements (octet_length(arg::text) and array length). Suggested, unreviewed. This check does not emit SQL.",
        }),
      );
    }
    return findings;
  },
};

export default check;
