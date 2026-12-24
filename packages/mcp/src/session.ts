// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import type { ScanReport } from "ondelan-scan";

let lastReport: ScanReport | undefined;

export function rememberScan(report: ScanReport): void {
  lastReport = report;
}

export function lastScan(): ScanReport | undefined {
  return lastReport;
}

export function resetSession(): void {
  lastReport = undefined;
}
