// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { finding, type Check, type Finding } from "../types.js";
import {
  PG_CATALOG_SQL_KEYWORDS,
  evidenceInFunction,
  replaySqlFunctions,
} from "../_shared/sql-functions.js";

const check: Check = {
  meta: {
    id: "pg-catalog-sql-keywords",
    skill: "pg-catalog-sql-keywords",
    title: "pg_catalog qualifier on SQL keywords COALESCE/NULLIF/GREATEST/LEAST",
    severity: "high",
    category: "checklist",
    description:
      "COALESCE, NULLIF, GREATEST, and LEAST are SQL keywords, not pg_catalog functions. Qualifying them (including spaced or quoted forms) fails at runtime with Postgres 42883, regardless of search_path.",
    modes: ["static"],
    references: [
      {
        title: "PostgreSQL error 42883 (undefined function)",
        url: "https://www.postgresql.org/docs/current/errcodes-appendix.html",
      },
      {
        title: "PostgreSQL: comparison functions and operators",
        url: "https://www.postgresql.org/docs/current/functions-comparison.html",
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
          evidence: evidenceInFunction(fn, PG_CATALOG_SQL_KEYWORDS),
          message: `${fn.signature} qualifies a SQL keyword as pg_catalog.* in its latest definition. COALESCE/NULLIF/GREATEST/LEAST are keywords, not catalog functions, so the call fails with 42883 regardless of search_path.`,
          fix: "Write COALESCE/NULLIF/GREATEST/LEAST without a pg_catalog. prefix. Suggested, unreviewed.",
        }),
      );
    }
    return findings;
  },
};

export default check;
