// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import type { Category, Finding, Severity } from "../checks/types.js";

export interface NotChecked {
  checkId: string;
  reason: string;
}

export interface SuppressedFinding {
  checkId: string;
  location: string;
  evidence: string;
  reason: string;
  source: "inSource" | "config";
}

export interface ScanStats {
  files: number;
  durationMs: number;
}

export interface ScanReport {
  generatedAt: string;
  tool: { name: string; version: string };
  target: {
    path: string;
    db: boolean;
    active: boolean;
    activeOrigin?: string;
  };
  findings: Finding[];
  suppressed: SuppressedFinding[];
  checked: string[];
  notChecked: NotChecked[];
  paidReview: { id: string; title: string; reason: string }[];
  summary: Record<Severity, number> & { total: number };
  notes: string[];
  skipped: { relPath: string; reason: string }[];
  stats?: ScanStats;
}

export interface RenderOptions {
  /** Terminal reporter only. JSON/SARIF/md/html/prompt ignore this. */
  color?: boolean;
  /** Terminal reporter: print every finding instead of grouping (top 5 per rule). */
  verbose?: boolean;
}

export interface Reporter {
  id: string;
  /** File extension without dot, or "stdout" */
  filename?: string;
  render(report: ScanReport, options?: RenderOptions): string;
}

export const EMPTY_SUMMARY = (): ScanReport["summary"] => ({
  critical: 0,
  high: 0,
  medium: 0,
  low: 0,
  info: 0,
  total: 0,
});

export function summarize(findings: Finding[]): ScanReport["summary"] {
  const s = EMPTY_SUMMARY();
  for (const f of findings) {
    s[f.severity] += 1;
    s.total += 1;
  }
  return s;
}

export function truncatedNotes(report: ScanReport): string[] {
  return (report.notes ?? []).filter((n) => /^Scan truncated\b/i.test(n));
}

export const CATEGORY_LABEL: Record<Category, string> = {
  "exposed-keys": "Exposed keys",
  "rls-leaks": "RLS leaks",
  stripe: "Stripe",
  "llm-spend": "LLM spend",
  "prompt-injection": "Prompt injection",
  "mcp-agent": "MCP / agent tools",
  "unauthenticated-routes": "Unauthenticated routes",
  cors: "CORS",
  "live-db": "Live database",
  active: "Active (owned target)",
  firebase: "Firebase rules",
  "supply-chain": "Supply chain",
  checklist: "Checklist",
  crypto: "Cryptography",
};
