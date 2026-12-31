// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { ansi, formatDuration } from "../color.js";
import { ctaMarkdown } from "../cta.js";
import { OUT_OF_SCOPE_HEADING } from "../paid.js";
import type { Finding, Severity } from "../checks/types.js";
import type { RenderOptions, Reporter, ScanReport } from "./types.js";
import { truncatedNotes } from "./types.js";

const ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

/** Foreground SGR only: readable on dark and light terminals. */
const SEV_CODE: Record<Severity, string> = {
  critical: "1;31",
  high: "33",
  medium: "36",
  low: "2",
  info: "34",
};

const RULE = "─".repeat(56);

export interface TerminalRenderOptions extends RenderOptions {
  color?: boolean;
  verbose?: boolean;
}

const GROUP_PREVIEW = 5;

function ruleKey(f: Finding): string {
  return f.ruleId ? `${f.checkId} / ${f.ruleId}` : f.checkId;
}

function severityRank(s: Severity): number {
  return ORDER.indexOf(s);
}

function groupedRules(findings: Finding[]): { key: string; severity: Severity; items: Finding[] }[] {
  const map = new Map<string, Finding[]>();
  for (const f of findings) {
    const key = ruleKey(f);
    const arr = map.get(key);
    if (arr) arr.push(f);
    else map.set(key, [f]);
  }
  return [...map.entries()]
    .map(([key, items]) => {
      const severity = items.reduce(
        (worst, f) => (severityRank(f.severity) < severityRank(worst) ? f.severity : worst),
        items[0]!.severity,
      );
      return { key, severity, items };
    })
    .sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || a.key.localeCompare(b.key));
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
    `Findings: ${report.summary.total}  (critical ${report.summary.critical}, high ${report.summary.high}, medium ${report.summary.medium}, low ${report.summary.low}, info ${report.summary.info})${suppressedBit}`,
  );
  return lines;
}

function renderFinding(lines: string[], f: Finding, color: boolean, first: boolean): void {
  if (!first) {
    lines.push(ansi(color, "2", `  ${"·".repeat(48)}`));
  }
  const id = f.ruleId ? `${f.checkId} / ${f.ruleId}` : f.checkId;
  lines.push(`  ${badge(color, f.severity)}  ${ansi(color, "1", `[${id}]`)} ${f.title}`);
  lines.push(`    ${ansi(color, "1;4", f.evidence)}`);
  lines.push(`    Why it matters: ${f.message}`);
  lines.push(`      Fix: ${f.fix}`);
  lines.push("");
}

export function renderTerminal(report: ScanReport, opts: TerminalRenderOptions = {}): string {
  const color = opts.color === true;
  const verbose = opts.verbose === true;
  const lines: string[] = [];
  lines.push(...headerBox(report, color));
  lines.push(`Checked: ${report.checked.length}  Not checked: ${report.notChecked.length}`);
  for (const n of truncatedNotes(report)) {
    lines.push(ansi(color, "33", n));
  }
  for (const n of report.notes ?? []) {
    if (/--jwks|--supabase-url|Live JWKS/i.test(n)) lines.push(ansi(color, "34", n));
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
  } else if (verbose) {
    let first = true;
    for (const sev of ORDER) {
      const group = report.findings.filter((f) => f.severity === sev);
      for (const f of group) {
        renderFinding(lines, f, color, first);
        first = false;
      }
    }
  } else {
    let first = true;
    for (const g of groupedRules(report.findings)) {
      const preview = g.items.slice(0, GROUP_PREVIEW);
      const hidden = g.items.length - preview.length;
      if (g.items.length > 1) {
        if (!first) lines.push(ansi(color, "2", `  ${"·".repeat(48)}`));
        first = false;
        lines.push(
          `  ${badge(color, g.severity)}  ${ansi(color, "1", `[${g.key}]`)} ${g.items.length} finding${g.items.length === 1 ? "" : "s"}`,
        );
        lines.push("");
        for (const f of preview) {
          renderFinding(lines, f, color, true);
        }
      } else {
        renderFinding(lines, preview[0]!, color, first);
        first = false;
      }
      if (hidden > 0) {
        lines.push(
          `    ... and ${hidden} more (see .ondelan/ondelan-scan-report.md or pass --verbose)`,
        );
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
    return renderTerminal(report, { color: options?.color === true, verbose: options?.verbose === true });
  },
};
