// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { randomBytes } from "node:crypto";
import type { DbQuery } from "./checks/types.js";
import { redactConnectionString, redactText } from "./redact.js";
import { isVerifiedSupabaseDbHost } from "./ownership.js";

const SESSION_SQL = {
  begin: "BEGIN READ ONLY",
  readOnly: "SET LOCAL default_transaction_read_only = on",
  timeout: "SET LOCAL statement_timeout = '15s'",
  idle: "SET LOCAL idle_in_transaction_session_timeout = '15s'",
  lock: "SET LOCAL lock_timeout = '5s'",
  rollback: "ROLLBACK",
} as const;

export type SqlQueryFn = (sql: string, params?: unknown[]) => Promise<{ rows: unknown[] }>;

function stripSqlComments(sql: string): string {
  let out = "";
  let i = 0;
  while (i < sql.length) {
    if (sql.startsWith("--", i)) {
      const nl = sql.indexOf("\n", i);
      out += nl === -1 ? "" : "\n";
      i = nl === -1 ? sql.length : nl;
      continue;
    }
    if (sql.startsWith("/*", i)) {
      const end = sql.indexOf("*/", i + 2);
      out += " ";
      i = end === -1 ? sql.length : end + 2;
      continue;
    }
    const q = sql[i];
    if (q === "'" || q === "\"") {
      let j = i + 1;
      while (j < sql.length) {
        if (sql[j] === q && sql[j + 1] === q) {
          j += 2;
          continue;
        }
        if (sql[j] === q) {
          j += 1;
          break;
        }
        j += 1;
      }
      out += sql.slice(i, j);
      i = j;
      continue;
    }
    out += sql[i];
    i += 1;
  }
  return out;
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

/**
 * Isolate each SELECT so a missing relation (e.g. storage.buckets on vanilla
 * Postgres) cannot abort the whole transaction (PostgreSQL 25P02).
 */
export async function queryWithSavepoint<T = Record<string, unknown>>(
  query: SqlQueryFn,
  sql: string,
  params?: unknown[],
): Promise<T[]> {
  const sp = `ondelan_${randomBytes(4).toString("hex")}`;
  await query(`SAVEPOINT ${sp}`);
  try {
    const res = await query(sql, params);
    await query(`RELEASE SAVEPOINT ${sp}`);
    return res.rows as T[];
  } catch (err) {
    try {
      await query(`ROLLBACK TO SAVEPOINT ${sp}`);
    } catch {
      /* session may already be dead */
    }
    throw err;
  }
}

function sslFor(connectionString: string): boolean | { rejectUnauthorized: boolean } | undefined {
  try {
    const u = new URL(connectionString.includes("://") ? connectionString : `postgres://${connectionString}`);
    if (isVerifiedSupabaseDbHost(u.hostname)) {
      return { rejectUnauthorized: true };
    }
  } catch {
    /* fall through */
  }
  return undefined;
}

export const PG_REQUIRED_MESSAGE =
  "Live database mode (--db) requires the optional 'pg' package. Install it with: npm install pg";

export function isMissingModuleError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const code = (err as { code?: string }).code;
  return code === "ERR_MODULE_NOT_FOUND" || code === "MODULE_NOT_FOUND";
}

export function missingOptionalPgError(err: unknown): Error | undefined {
  if (!isMissingModuleError(err)) return undefined;
  return new Error(PG_REQUIRED_MESSAGE);
}

/** Test seam: default scans must never call this. --db uses it once. */
export const pgIo = {
  importPg: () => import("pg"),
};

export async function withReadOnlyDb<T>(
  connectionString: string,
  fn: (db: DbQuery) => Promise<T>,
): Promise<T> {
  let pg: Awaited<ReturnType<(typeof pgIo)["importPg"]>>;
  try {
    pg = await pgIo.importPg();
  } catch (err) {
    throw missingOptionalPgError(err) ?? err;
  }
  const Client = pg.default.Client;
  const ssl = sslFor(connectionString);
  const client = new Client({
    connectionString,
    connectionTimeoutMillis: 10_000,
    query_timeout: 15_000,
    statement_timeout: 15_000,
    ...(ssl ? { ssl } : {}),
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

    const raw: SqlQueryFn = async (sql, params) => {
      const res = await client.query(sql, params);
      return { rows: res.rows as unknown[] };
    };

    const db: DbQuery = {
      async rows<R = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<R[]> {
        assertReadOnlySelect(sql);
        return queryWithSavepoint<R>(raw, sql, params);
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
