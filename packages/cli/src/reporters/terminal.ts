// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { ansi, formatDuration } from "../color.js";
import { ctaMarkdown } from "../cta.js";
import { OUT_OF_SCOPE_HEADING } from "../paid.js";
import type { Severity } from "../checks/types.js";
import type { RenderOptions, Reporter, ScanReport } from "./types.js";
import { truncatedNotes } from "./types.js";

const ORDER: Severity[] = ["critical", "high", "medium", "low"];

/** Foreground SGR only: readable on dark and light terminals. */
const SEV_CODE: Record<Severity, string> = {
  critical: "1;31",
  high: "33",
  medium: "36",
  low: "2",
};

const RULE = "─".repeat(56);

export interface TerminalRenderOptions extends RenderOptions {
  color?: boolean;
}

function badge(color: boolean, sev: Severity, text?: string): string {
  const label = (text ?? sev).toUpperCase();
  return ansi(color, SEV_CODE[sev], label);
}

function countBadge(color: boolean, sev: Severity, n: number): string {
  const body = `${sev.toUpperCase()} ${n}`;
  if (n === 0) return ansi(color, "2", body);
  return badge(color, sev, body);
}

function headerBox(report: ScanReport, color: boolean): string[] {
  const files = report.stats?.files;
  const duration = report.stats?.durationMs;
  const scanned =
    files === undefined && duration === undefined
      ? undefined
      : [
          files === undefined ? undefined : `${files} file${files === 1 ? "" : "s"}`,
          duration === undefined ? undefined : formatDuration(duration),
        ]
          .filter(Boolean)
          .join(" · ");
  const suppressedN = report.suppressed?.length ?? 0;
  const lines: string[] = [];
  lines.push(ansi(color, "2", RULE));
  lines.push(`  ${ansi(color, "1", "Ondelan Scan")}`);
  lines.push(`  target     ${report.target.path}`);
  if (scanned) lines.push(`  scanned    ${scanned}`);
  if (report.summary.total === 0) {
    lines.push(`  findings   ${ansi(color, "1;32", "0")}  ${ansi(color, "32", "no issues found by these checks")}`);
  } else {
    lines.push(`  findings   ${ansi(color, "1", String(report.summary.total))}`);
    lines.push(
      `    ${ORDER.map((sev) => countBadge(color, sev, report.summary[sev])).join("   ")}${
        suppressedN ? `   ${ansi(color, "2", `SUPPRESSED ${suppressedN}`)}` : ""
      }`,
    );
  }
  lines.push(ansi(color, "2", RULE));
  const suppressedBit = suppressedN ? `  ${suppressedN} suppressed` : "";
  lines.push(
    `Findings: ${report.summary.total}  (critical ${report.summary.critical}, high ${report.summary.high}, medium ${report.summary.medium}, low ${report.summary.low})${suppressedBit}`,
  );
  return lines;
}

export function renderTerminal(report: ScanReport, opts: TerminalRenderOptions = {}): string {
  const color = opts.color === true;
  const lines: string[] = [];
  lines.push(...headerBox(report, color));
  lines.push(`Checked: ${report.checked.length}  Not checked: ${report.notChecked.length}`);
  for (const n of truncatedNotes(report)) {
    lines.push(ansi(color, "33", n));
  }
  if (report.skipped?.length) {
    lines.push(`Skipped paths: ${report.skipped.length}`);
    for (const s of report.skipped) {
      lines.push(`  skipped ${s.relPath}: ${s.reason}`);
    }
  }
  lines.push("");

  if (report.findings.length === 0) {
    lines.push(ansi(color, "32", "No issues found by these checks."));
    lines.push("This is not a statement that the app is secure.");
  } else {
    let first = true;
    for (const sev of ORDER) {
      const group = report.findings.filter((f) => f.severity === sev);
      for (const f of group) {
        if (!first) {
          lines.push(ansi(color, "2", `  ${"·".repeat(48)}`));
        }
        first = false;
        const id = f.ruleId ? `${f.checkId} / ${f.ruleId}` : f.checkId;
        lines.push(`  ${badge(color, sev)}  ${ansi(color, "1", `[${id}]`)} ${f.title}`);
        lines.push(`    ${ansi(color, "1;4", f.evidence)}`);
        lines.push(`    Why it matters: ${f.message}`);
        lines.push(`      Fix: ${f.fix}`);
        lines.push("");
      }
    }
  }

  const suppressed = report.suppressed ?? [];
  if (suppressed.length) {
    lines.push("Suppressed:");
    for (const s of suppressed) {
      lines.push(`  [${s.checkId}] ${s.evidence} (${s.source})`);
      lines.push(`    reason: ${s.reason}`);
    }
    lines.push("");
  }

  if (report.notChecked.length) {
    lines.push("Not checked:");
    for (const n of report.notChecked) {
      lines.push(`  - ${n.checkId}: ${n.reason}`);
    }
    lines.push("");
  }

  lines.push(`${OUT_OF_SCOPE_HEADING}:`);
  for (const p of report.paidReview) {
    lines.push(`  - ${p.title}`);
  }
  lines.push("");

  if (report.findings.length) {
    lines.push("Paste-ready prompt for any chat AI: pass --format prompt");
    lines.push(
      "  You are patching MY repo. Apply only the copy-paste fixes above. Do not push. Do not apply SQL to production. Label every change suggested, unreviewed.",
    );
    lines.push("");
  }

  lines.push(ctaMarkdown());
  return lines.join("\n");
}

export const terminalReporter: Reporter = {
  id: "terminal",
  render(report: ScanReport, options?: RenderOptions): string {
    return renderTerminal(report, { color: options?.color === true });
  },
};
