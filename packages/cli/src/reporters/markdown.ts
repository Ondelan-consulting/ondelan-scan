// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { ctaMarkdown } from "../cta.js";
import { OUT_OF_SCOPE_HEADING } from "../paid.js";
import type { Reporter, ScanReport } from "./types.js";
import { CATEGORY_LABEL } from "./types.js";

export const markdownReporter: Reporter = {
  id: "markdown",
  filename: "ondelan-scan-report.md",
  render(report: ScanReport): string {
    const lines: string[] = [];
    lines.push(`# Ondelan Scan report`);
    lines.push("");
    lines.push(`Generated: ${report.generatedAt}  `);
    lines.push(`Tool: ${report.tool.name} ${report.tool.version}  `);
    lines.push(`Target path: \`${report.target.path}\`  `);
    lines.push(`Live DB: ${report.target.db ? "yes (read-only)" : "no"}  `);
    lines.push(`Active probes: ${report.target.active ? `yes (${report.target.activeOrigin ?? ""})` : "no"}  `);
    lines.push("");
    lines.push("> ONLY SCAN PROJECTS YOU OWN. This report is not a guarantee of security.");
    lines.push("");
    lines.push("## Summary");
    lines.push("");
    const suppressedN = report.suppressed?.length ?? 0;
    lines.push(
      `| Total | Critical | High | Medium | Low | Info | Suppressed |`,
    );
    lines.push(`| --- | --- | --- | --- | --- | --- | --- |`);
    lines.push(
      `| ${report.summary.total} | ${report.summary.critical} | ${report.summary.high} | ${report.summary.medium} | ${report.summary.low} | ${report.summary.info} | ${suppressedN} |`,
    );
    const truncated = (report.notes ?? []).filter((n) => /^Scan truncated\b/i.test(n));
    if (truncated.length) {
      lines.push("");
      for (const n of truncated) lines.push(`**${n}**`);
    }
    if (suppressedN) {
      lines.push("", `${suppressedN} suppressed`);
      lines.push("");
      lines.push("## Suppressed");
      lines.push("");
      for (const s of report.suppressed ?? []) {
        lines.push(
          `- \`${s.checkId}\` at \`${s.evidence}\` (\`${s.source}\`): ${s.reason}`,
        );
      }
    }
    lines.push("");

    if (report.findings.length === 0) {
      lines.push("**No issues found by these checks.** That is not a statement that the app is secure.");
      lines.push("");
    } else {
      lines.push("## Findings");
      lines.push("");
      for (const f of report.findings) {
        lines.push(`### ${f.title}`);
        lines.push("");
        lines.push(`- Check: \`${f.checkId}\`${f.ruleId ? ` / \`${f.ruleId}\`` : ""}`);
        lines.push(`- Severity: **${f.severity}**`);
        lines.push(`- Category: ${CATEGORY_LABEL[f.category] ?? f.category}`);
        lines.push(`- Evidence: \`${f.evidence}\``);
        lines.push("");
        lines.push(f.message);
        lines.push("");
        lines.push(`**Fix (suggested, unreviewed):** ${f.fix}`);
        lines.push("");
        if (f.references?.length) {
          lines.push("References:");
          for (const r of f.references) {
            lines.push(`- [${r.title}](${r.url})`);
          }
          lines.push("");
        }
      }
    }

    lines.push("## What was checked");
    lines.push("");
    for (const id of report.checked) lines.push(`- \`${id}\``);
    lines.push("");
    lines.push("## What was not checked");
    lines.push("");
    if (!report.notChecked.length) {
      lines.push("Every loaded free check ran. That is still not a guarantee of security.");
    } else {
      for (const n of report.notChecked) {
        lines.push(`- \`${n.checkId}\`: ${n.reason}`);
      }
    }
    lines.push("");
    lines.push(`## ${OUT_OF_SCOPE_HEADING}`);
    lines.push("");
    lines.push("These items need a live app, two accounts, or human review. They are not CLI flags.");
    lines.push("");
    for (const p of report.paidReview) {
      lines.push(`- **${p.title}** (\`${p.id}\`): ${p.reason}`);
    }
    lines.push("");
    if (report.notes.length) {
      lines.push("## Notes");
      lines.push("");
      for (const n of report.notes) lines.push(`- ${n}`);
      lines.push("");
    }
    lines.push(ctaMarkdown());
    lines.push("");
    return lines.join("\n");
  },
};
