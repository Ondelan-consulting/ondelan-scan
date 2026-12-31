// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { CTA } from "../cta.js";
import { findingIdFor } from "../finding-id.js";
import type { Finding } from "../checks/types.js";
import type { Reporter, ScanReport } from "./types.js";
import { CATEGORY_LABEL, truncatedNotes } from "./types.js";

const DISCLAIMER =
  "A quiet report means: no issues found by these checks. That is not a statement that the app is secure.";

/**
 * One paste-ready prompt for any chat AI. No vendor-specific wording.
 * Secrets in the report are already redacted by the engine.
 */
export function renderFixPrompt(report: ScanReport, only?: Finding[]): string {
  const findings = only ?? report.findings;
  const lines: string[] = [];
  lines.push("You are helping me fix findings from a local security scan of MY repository.");
  lines.push("Only change this project. I own it.");
  lines.push("Do not push. Do not apply SQL to production. Do not open network connections.");
  lines.push("Do not run exploit payloads or test other users' data.");
  lines.push("Label every change suggested, unreviewed. Do not claim the app is secure after the change.");
  lines.push("Keep secrets redacted. Do not invent keys, tokens, or connection strings.");
  lines.push("");
  lines.push(`Scan tool: ${report.tool.name} ${report.tool.version}`);
  lines.push(`Target path: ${report.target.path}`);
  lines.push(
    `Summary: ${report.summary.total} findings (critical ${report.summary.critical}, high ${report.summary.high}, medium ${report.summary.medium}, low ${report.summary.low}, info ${report.summary.info}).`,
  );
  const suppressed = report.suppressed ?? [];
  if (suppressed.length) {
    lines.push(`${suppressed.length} suppressed finding(s) listed below with reasons.`);
  }
  for (const n of truncatedNotes(report)) {
    lines.push(n);
  }
  lines.push("");

  if (findings.length === 0) {
    lines.push(DISCLAIMER);
    lines.push("There are no findings to patch. If I still want hardening, ask me which area to review.");
  } else {
    lines.push("Findings:");
    lines.push("");
    for (const f of findings) {
      const index = report.findings.indexOf(f);
      const id = index >= 0 ? findingIdFor(f, index) : findingIdFor(f, 0);
      lines.push(`### ${id} (${f.severity} / ${CATEGORY_LABEL[f.category] ?? f.category})`);
      lines.push(`Title: ${f.title}`);
      lines.push(`Check: ${f.checkId}`);
      lines.push(`Evidence: ${f.evidence}`);
      lines.push(`Why it matters: ${f.message}`);
      lines.push(`Suggested, unreviewed fix: ${f.fix}`);
      lines.push("");
    }
    lines.push("Please propose concrete patches for these findings.");
    lines.push("Keep each patch scoped to the evidence. Do not auto-apply anything; I will review first.");
  }

  if (suppressed.length) {
    lines.push("");
    lines.push("Suppressed findings (not patched; listed with reasons, same as the CLI):");
    lines.push("");
    for (const s of suppressed) {
      lines.push(`- \`${s.checkId}\` at \`${s.evidence}\` (\`${s.source}\`): ${s.reason}`);
    }
    lines.push("");
  }

  lines.push("");
  lines.push(DISCLAIMER);
  lines.push("");
  lines.push(`${CTA.heading}. ${CTA.blurb}`);
  lines.push(`${CTA.site} · ${CTA.email}`);
  lines.push("");
  return lines.join("\n");
}

export const promptReporter: Reporter = {
  id: "prompt",
  render(report: ScanReport): string {
    return renderFixPrompt(report);
  },
};
