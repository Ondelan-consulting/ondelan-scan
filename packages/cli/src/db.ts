// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import type { DbQuery } from "./checks/types.js";
import { redactConnectionString, redactText } from "./redact.js";

const SESSION_SQL = {
  begin: "BEGIN READ ONLY",
  readOnly: "SET LOCAL default_transaction_read_only = on",
  timeout: "SET LOCAL statement_timeout = '15s'",
  idle: "SET LOCAL idle_in_transaction_session_timeout = '15s'",
  lock: "SET LOCAL lock_timeout = '5s'",
  rollback: "ROLLBACK",
} as const;

function stripSqlComments(sql: string): string {
  return sql.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/--[^\n]*/g, " ");
}

/**
 * Live-DB queries are constants. Reject anything that is not a single SELECT
 * (no stacked statements, no interpolation, no writes, no SELECT INTO / FOR UPDATE).
 */
export function assertReadOnlySelect(sql: string): void {
  if (sql.includes("${")) {
    throw new Error("refusing user-interpolated SQL");
  }
  const stripped = stripSqlComments(sql).replace(/\s+/g, " ").trim();
  if (!stripped) {
    throw new Error("refusing empty SQL");
  }
  if (/\$\$/.test(stripped)) {
    throw new Error("refusing dollar-quoted SQL");
  }
  const withoutTrailing = stripped.replace(/;+\s*$/, "");
  if (withoutTrailing.includes(";")) {
    throw new Error("refusing multi-statement SQL");
  }
  if (!/^SELECT\b/i.test(withoutTrailing)) {
    throw new Error("read-only session only accepts parameterized SELECT");
  }
  if (/\bINTO\s+(OUTFILE|DUMPFILE|TABLE)\b/i.test(withoutTrailing)) {
    throw new Error("refusing SELECT INTO");
  }
  if (/\bFOR\s+UPDATE\b/i.test(withoutTrailing)) {
    throw new Error("refusing SELECT FOR UPDATE");
  }
}

export async function withReadOnlyDb<T>(
  connectionString: string,
  fn: (db: DbQuery) => Promise<T>,
): Promise<T> {
  const pg = await import("pg");
  const Client = pg.default.Client;
  const client = new Client({
    connectionString,
    connectionTimeoutMillis: 10_000,
    query_timeout: 15_000,
    statement_timeout: 15_000,
  });

  try {
    await client.connect();
  } catch (err) {
    const msg = err instanceof Error ? err.message : "connection failed";
    throw new Error(
      `Could not connect to the database you passed (${redactConnectionString(connectionString)}): ${redactText(msg)}`,
    );
  }

  try {
    await client.query(SESSION_SQL.begin);
    await client.query(SESSION_SQL.readOnly);
    await client.query(SESSION_SQL.timeout);
    await client.query(SESSION_SQL.idle);
    await client.query(SESSION_SQL.lock);

    const db: DbQuery = {
      async rows<R = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<R[]> {
        assertReadOnlySelect(sql);
        const res = await client.query(sql, params);
        return res.rows as R[];
      },
    };
    return await fn(db);
  } finally {
    try {
      await client.query(SESSION_SQL.rollback);
    } catch {
      /* ignore */
    }
    try {
      await client.end();
    } catch {
      /* ignore */
    }
  }
}
