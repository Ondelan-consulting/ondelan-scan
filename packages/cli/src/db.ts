import type { DbQuery } from "./checks/types.js";
import { redactConnectionString } from "./redact.js";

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
  });

  try {
    await client.connect();
  } catch (err) {
    const msg = err instanceof Error ? err.message : "connection failed";
    throw new Error(
      `Could not connect to the database you passed (${redactConnectionString(connectionString)}): ${msg}`,
    );
  }

  try {
    await client.query("BEGIN");
    await client.query("SET default_transaction_read_only = on");
    await client.query("SET TRANSACTION READ ONLY");
    await client.query("SET statement_timeout = 15000");

    const db: DbQuery = {
      async rows<R = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<R[]> {
        const res = await client.query(sql, params);
        return res.rows as R[];
      },
    };
    return await fn(db);
  } finally {
    try {
      await client.query("ROLLBACK");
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
