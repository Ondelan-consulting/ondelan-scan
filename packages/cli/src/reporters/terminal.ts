// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { ctaMarkdown } from "../cta.js";
import type { Reporter, ScanReport } from "./types.js";

const ORDER = ["critical", "high", "medium", "low"] as const;

function color(enabled: boolean, code: string, text: string): string {
  if (!enabled) return text;
  return `\x1b[${code}m${text}\x1b[0m`;
}

export const terminalReporter: Reporter = {
  id: "terminal",
  render(report: ScanReport): string {
    const tty = Boolean(process.stdout.isTTY);
    const lines: string[] = [];
    lines.push(
      `Findings: ${report.summary.total}  (critical ${report.summary.critical}, high ${report.summary.high}, medium ${report.summary.medium}, low ${report.summary.low})`,
    );
    lines.push(`Checked: ${report.checked.length}  Not checked: ${report.notChecked.length}`);
    if (report.skipped?.length) {
      lines.push(`Skipped paths: ${report.skipped.length}`);
      for (const s of report.skipped) {
        lines.push(`  skipped ${s.relPath}: ${s.reason}`);
      }
    }
    lines.push("");

    if (report.findings.length === 0) {
      lines.push("No issues found by these checks.");
      lines.push("This is not a statement that the app is secure.");
    } else {
      for (const sev of ORDER) {
        const group = report.findings.filter((f) => f.severity === sev);
        if (!group.length) continue;
        const label = color(tty, sev === "critical" || sev === "high" ? "31" : sev === "medium" ? "33" : "36", sev.toUpperCase());
        lines.push(label);
        for (const f of group) {
          lines.push(`  [${f.checkId}] ${f.title}`);
          lines.push(`    evidence: ${f.evidence}`);
          lines.push(`    ${f.message}`);
          lines.push(`    fix: ${f.fix}`);
          lines.push("");
        }
      }
    }

    if (report.notChecked.length) {
      lines.push("Not checked:");
      for (const n of report.notChecked) {
        lines.push(`  - ${n.checkId}: ${n.reason}`);
      }
      lines.push("");
    }

    lines.push("Not checked / available in the paid review:");
    for (const p of report.paidReview) {
      lines.push(`  - ${p.title}`);
    }
    lines.push("");

    lines.push(ctaMarkdown());
    return lines.join("\n");
  },
};
