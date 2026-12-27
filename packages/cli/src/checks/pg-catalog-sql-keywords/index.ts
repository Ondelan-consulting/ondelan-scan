// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { finding, type Check, type Finding } from "../types.js";
import { PG_CATALOG_SQL_KEYWORDS, replaySqlFunctions } from "../_shared/sql-functions.js";

const check: Check = {
  meta: {
    id: "pg-catalog-sql-keywords",
    skill: "pg-catalog-sql-keywords",
    title: "pg_catalog qualifier on SQL keywords COALESCE/NULLIF/GREATEST/LEAST",
    severity: "high",
    category: "rls-leaks",
    description:
      "Under SET search_path = '', COALESCE/NULLIF/GREATEST/LEAST are SQL keywords, not pg_catalog functions. Qualifying them crashes the function at runtime (Postgres 42883).",
    modes: ["static"],
    references: [
      {
        title: "PostgreSQL: CREATE FUNCTION (search_path)",
        url: "https://www.postgresql.org/docs/current/sql-createfunction.html",
      },
      {
        title: "PostgreSQL error 42883 (undefined function)",
        url: "https://www.postgresql.org/docs/current/errcodes-appendix.html",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const fn of replaySqlFunctions(ctx.files).values()) {
      PG_CATALOG_SQL_KEYWORDS.lastIndex = 0;
      if (!PG_CATALOG_SQL_KEYWORDS.test(fn.body)) continue;
      findings.push(
        finding(check.meta, {
          title: `${fn.signature} calls pg_catalog.COALESCE/NULLIF/GREATEST/LEAST`,
          evidence: fn.evidence,
          message: `${fn.signature} qualifies a SQL keyword as pg_catalog.* in its latest definition. With search_path = '' those names are not functions and the call fails with 42883.`,
          fix: "Write COALESCE/NULLIF/GREATEST/LEAST without a pg_catalog. prefix. Suggested, unreviewed.",
        }),
      );
    }
    return findings;
  },
};

export default check;
