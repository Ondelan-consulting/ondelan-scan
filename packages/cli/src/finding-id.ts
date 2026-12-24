// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import type { Finding } from "./checks/types.js";

/** Stable within one scan: f1:check-id, f2:check-id, ... */
export function findingIdFor(finding: Pick<Finding, "checkId">, index: number): string {
  return `f${index + 1}:${finding.checkId}`;
}

export function parseFindingId(raw: string): { index: number; checkId: string } | undefined {
  const m = /^f(\d+):(.+)$/.exec(raw.trim());
  if (!m) return undefined;
  const index = Number(m[1]) - 1;
  const checkId = m[2] ?? "";
  if (!Number.isFinite(index) || index < 0 || !checkId) return undefined;
  return { index, checkId };
}

export function isFindingId(raw: string): boolean {
  return Boolean(parseFindingId(raw));
}
