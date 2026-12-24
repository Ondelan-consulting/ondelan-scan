// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import type { Severity } from "../checks/types.js";
import { evidenceLine, evidencePath } from "../ignore.js";
import type { Reporter, ScanReport } from "./types.js";

const SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";

function sarifLevel(sev: Severity): "error" | "warning" | "note" {
  if (sev === "critical" || sev === "high") return "error";
  if (sev === "medium") return "warning";
  return "note";
}

export function renderSarif(report: ScanReport): string {
  const rules = new Map<string, { id: string; name: string; shortDescription: { text: string } }>();
  for (const f of report.findings) {
    if (rules.has(f.checkId)) continue;
    rules.set(f.checkId, {
      id: f.checkId,
      name: f.checkId,
      shortDescription: { text: f.title },
    });
  }

  const results = report.findings.map((f) => {
    const uri = evidencePath(f.evidence).replace(/\\/g, "/");
    const line = evidenceLine(f.evidence);
    const loc = uri
      ? [
          {
            physicalLocation: {
              artifactLocation: { uri },
              ...(line ? { region: { startLine: line } } : {}),
            },
          },
        ]
      : [];
    return {
      ruleId: f.checkId,
      level: sarifLevel(f.severity),
      message: { text: `${f.title}. ${f.message}` },
      locations: loc,
    };
  });

  const doc = {
    $schema: SARIF_SCHEMA,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: report.tool.name,
            version: report.tool.version,
            informationUri: "https://scan.ondelan.com",
            rules: [...rules.values()],
          },
        },
        results,
      },
    ],
  };
  return `${JSON.stringify(doc, null, 2)}\n`;
}

export const sarifReporter: Reporter = {
  id: "sarif",
  filename: "ondelan-scan.sarif",
  render: renderSarif,
};
