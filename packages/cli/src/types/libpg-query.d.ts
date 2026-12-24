declare module "libpg-query" {
  export function loadModule(): Promise<void>;
  export function parseSync(query: string): {
    version?: number;
    stmts?: Array<{
      stmt?: Record<string, unknown>;
      stmt_len?: number;
      stmt_location?: number;
    }>;
  };
}
