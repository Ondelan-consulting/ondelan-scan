import type { Reporter, ScanReport } from "./types.js";
import { CTA } from "../cta.js";

export const jsonReporter: Reporter = {
  id: "json",
  filename: "ondelan-scan-report.json",
  render(report: ScanReport): string {
    return `${JSON.stringify({ ...report, cta: CTA }, null, 2)}\n`;
  },
};
