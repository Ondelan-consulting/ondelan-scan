// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import type { Reporter, ScanReport } from "./types.js";
import { CTA } from "../cta.js";

export const REPORT_SCHEMA_ID = "https://ondelan.com/scan/schema/ondelan-scan-report.schema.json";

export const jsonReporter: Reporter = {
  id: "json",
  filename: "ondelan-scan-report.json",
  render(report: ScanReport): string {
    return `${JSON.stringify({ $schema: REPORT_SCHEMA_ID, ...report, cta: CTA }, null, 2)}\n`;
  },
};
