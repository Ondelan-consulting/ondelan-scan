// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { pathToFileURL } from "node:url";
import type { Severity } from "../checks/types.js";
import { checkMeta } from "../checks/registry.js";
import { evidenceLocation } from "../ignore.js";
import type { Reporter, ScanReport, SuppressedFinding } from "./types.js";
import { truncatedNotes } from "./types.js";

const SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json";
const SRCROOT = "%SRCROOT%";

function sarifLevel(sev: Severity): "error" | "warning" | "note" {
  if (sev === "critical" || sev === "high") return "error";
  if (sev === "medium") return "warning";
  return "note";
}

function fileUri(absPath: string): string {
  const u = pathToFileURL(absPath);
  const href = u.href;
  return href.endsWith("/") ? href : `${href}/`;
}

function locationsFor(evidence: string) {
  const loc = evidenceLocation(evidence);
  if (loc.kind === "file") {
    return [
      {
        physicalLocation: {
          artifactLocation: { uri: loc.uri, uriBaseId: SRCROOT },
          ...(loc.startLine ? { region: { startLine: loc.startLine } } : {}),
        },
      },
    ];
  }
  return [
    {
      logicalLocations: [
        {
          name: loc.name.slice(0, 256),
          fullyQualifiedName: loc.name,
          kind: loc.logicalKind,
        },
      ],
    },
  ];
}

function ruleDescriptor(id: string) {
  const meta = checkMeta(id);
  const title = meta?.title ?? id;
  const description = meta?.description ?? title;
  return {
    id,
    name: id,
    shortDescription: { text: title },
    fullDescription: { text: description },
    helpUri: meta?.references?.[0]?.url ?? "https://ondelan.com/scan/",
  };
}

function resultFromFinding(
  checkId: string,
  severity: Severity,
  title: string,
  message: string,
  evidence: string,
  suppression?: { reason: string },
) {
  const result: Record<string, unknown> = {
    ruleId: checkId,
    level: sarifLevel(severity),
    message: { text: `${title}. ${message}` },
    locations: locationsFor(evidence),
  };
  if (suppression) {
    result.suppressions = [{ kind: "inSource", justification: suppression.reason }];
  }
  return result;
}

export function renderSarif(report: ScanReport): string {
  const ruleIds = new Set<string>();
  for (const f of report.findings) ruleIds.add(f.checkId);
  for (const s of report.suppressed ?? []) ruleIds.add(s.checkId);

  const results = [
    ...report.findings.map((f) =>
      resultFromFinding(f.checkId, f.severity, f.title, f.message, f.evidence),
    ),
    ...(report.suppressed ?? []).map((s: SuppressedFinding) =>
      resultFromFinding(
        s.checkId,
        "low",
        s.checkId,
        s.reason,
        s.evidence,
        { reason: s.reason },
      ),
    ),
  ];

  const truncated = truncatedNotes(report);
  const jwksNotes = (report.notes ?? []).filter((n) => /--jwks|--supabase-url|JWKS/i.test(n));
  const jwksSkipped = (report.notChecked ?? []).filter((n) => /jwks|supabase-url/i.test(n.checkId + n.reason));
  const notifications = [
    ...truncated.map((text) => ({ level: "warning" as const, message: { text } })),
    ...jwksNotes.map((text) => ({ level: "note" as const, message: { text } })),
    ...jwksSkipped.map((n) => ({
      level: "note" as const,
      message: { text: `${n.checkId}: ${n.reason}` },
    })),
  ];
  const doc = {
    $schema: SARIF_SCHEMA,
    version: "2.1.0",
    runs: [
      {
        ...(notifications.length
          ? {
              invocations: [
                {
                  executionSuccessful: true,
                  toolExecutionNotifications: notifications,
                },
              ],
            }
          : {}),
        originalUriBaseIds: {
          [SRCROOT]: {
            uri: fileUri(report.target.path),
            description: { text: "Scanned project root" },
          },
        },
        tool: {
          driver: {
            name: report.tool.name,
            version: report.tool.version,
            informationUri: "https://ondelan.com/scan/",
            rules: [...ruleIds].map(ruleDescriptor),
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
