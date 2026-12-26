// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

/** CLI flags the MCP server must never honor. */
export const MCP_REFUSED_FLAGS = [
  "--online",
  "--active",
  "--db",
  "--db-env",
  "--db-from-env",
  "--fix",
  "--fix-commit",
  "--anon-key",
  "--i-own-this",
  "--prove-ownership",
] as const;

const REFUSED_FLAG_SET = new Set<string>(MCP_REFUSED_FLAGS);

const REFUSED_INPUT_KEYS = new Set([
  "online",
  "active",
  "db",
  "fix",
  "fixcommit",
  "fix-commit",
  "anonkey",
  "anon-key",
  "iownthis",
  "i-own-this",
  "proveownership",
  "prove-ownership",
]);

export const MCP_READONLY_ERROR =
  "MCP is local and read-only. Use the CLI for --db, --active, --online, or --fix.";

export function normalizeScanKey(key: string): string {
  return key.replace(/_/g, "-").toLowerCase();
}

export function isRefusedScanKey(key: string): boolean {
  return REFUSED_INPUT_KEYS.has(normalizeScanKey(key));
}

export function refusedArgvFlags(argv: readonly string[]): string[] {
  const hit: string[] = [];
  for (const raw of argv) {
    if (!raw.startsWith("-")) continue;
    const flag = raw.split("=")[0] ?? raw;
    if (REFUSED_FLAG_SET.has(flag)) hit.push(flag);
  }
  return hit;
}

export function assertMcpArgv(argv: readonly string[] = process.argv): void {
  const hit = refusedArgvFlags(argv);
  if (hit.length) {
    throw new Error(`${MCP_READONLY_ERROR} Refused: ${hit.join(", ")}.`);
  }
}

export function refusedScanKeys(args: Record<string, unknown>): string[] {
  return Object.keys(args).filter((k) => isRefusedScanKey(k));
}

export function assertScanToolArgs(args: Record<string, unknown>): void {
  const hit = refusedScanKeys(args);
  if (hit.length) {
    throw new Error(`${MCP_READONLY_ERROR} Refused input: ${hit.join(", ")}.`);
  }
}

export function assertScanPath(path: string): void {
  if (!path || !path.trim()) {
    throw new Error("path is required");
  }
  if (path.includes("\0")) {
    throw new Error("path is invalid");
  }
}
