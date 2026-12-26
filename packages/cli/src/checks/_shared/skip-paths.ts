// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

/** Non-production / non-exposed surfaces that must not flood mature-repo scans. */
const NON_PROD =
  /(^|\/)supabase\/tests\/|(^|\/)docs\/|(^|\/)dev\/seeds\/|\.test\.(ts|tsx|js|jsx|mjs|cjs)$|\.spec\.(ts|tsx|js|jsx|mjs|cjs)$/i;

export function isNonProductionPath(relPath: string): boolean {
  return NON_PROD.test(relPath.replace(/\\/g, "/"));
}

/** `.env.example`, `*.sample`, `*.template` — committed placeholders, not secret paths. */
export function isExampleSecretPath(relPath: string): boolean {
  const base = relPath.replace(/\\/g, "/").split("/").pop() ?? relPath;
  return /\.(example|sample|template)(\.|$)/i.test(base);
}
