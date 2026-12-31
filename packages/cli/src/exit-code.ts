// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import type { Severity } from "./checks/types.js";
import type { ScanReport } from "./reporters/types.js";

export type FailOn = "critical" | "high" | "medium" | "low" | "none";

const RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

/** Default matches historic CLI: non-zero when any critical or high finding exists. */
export const DEFAULT_FAIL_ON: FailOn = "high";

export function parseFailOn(value: string): FailOn {
  const v = value.trim().toLowerCase();
  if (v === "critical" || v === "high" || v === "medium" || v === "low" || v === "none") return v;
  throw new Error(`--fail-on must be critical|high|medium|low|none (got ${value})`);
}

export function exitCodeFor(report: ScanReport, failOn: FailOn): number {
  if (failOn === "none") return 0;
  const min = RANK[failOn];
  for (const f of report.findings) {
    if (RANK[f.severity] >= min) return 1;
  }
  return 0;
}
