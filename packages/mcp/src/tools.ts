// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import {
  checkMeta,
  findingIdFor,
  isFindingId,
  loadChecks,
  parseArgs,
  parseFindingId,
  redactDeep,
  redactText,
  renderFixPrompt,
  runScan,
  type Finding,
  type ScanReport,
} from "ondelan-scan";
import { assertScanPath, assertScanToolArgs } from "./guard.js";
import { lastScan, rememberScan } from "./session.js";

const DISCLAIMER =
  "A quiet report means: no issues found by these checks. That is not a statement that the app is secure. Only scan projects you own.";

export interface ScanFindingView {
  id: string;
  checkId: string;
  title: string;
  severity: string;
  category: string;
  evidence: string;
  message: string;
  fix: string;
}

function viewFindings(report: ScanReport): ScanFindingView[] {
  return report.findings.map((f, i) => ({
    id: findingIdFor(f, i),
    checkId: f.checkId,
    title: f.title,
    severity: f.severity,
    category: f.category,
    evidence: f.evidence,
    message: f.message,
    fix: f.fix,
  }));
}

function lookupFinding(report: ScanReport, id: string): { finding: Finding; index: number } | undefined {
  const parsed = parseFindingId(id);
  if (parsed) {
    const f = report.findings[parsed.index];
    if (f && f.checkId === parsed.checkId) return { finding: f, index: parsed.index };
    const byCheck = report.findings.findIndex((x) => x.checkId === parsed.checkId);
    if (byCheck >= 0) return { finding: report.findings[byCheck]!, index: byCheck };
  }
  const idx = report.findings.findIndex((f) => f.checkId === id);
  if (idx >= 0) return { finding: report.findings[idx]!, index: idx };
  return undefined;
}

export async function scanProject(args: {
  path: string;
  only?: string;
  skip?: string;
  failOn?: string;
  exclude?: string;
  jwks?: string;
  supabaseUrl?: string;
}): Promise<Record<string, unknown>> {
  assertScanToolArgs(args as unknown as Record<string, unknown>);
  assertScanPath(args.path);
  const argv = ["--path", args.path, "--no-write", "--format", "json"];
  if (args.only) argv.push("--only", args.only);
  if (args.skip) argv.push("--skip", args.skip);
  if (args.failOn) argv.push("--fail-on", args.failOn);
  if (args.exclude) argv.push("--exclude", args.exclude);
  if (args.jwks) {
    for (const url of args.jwks.split(",").map((s) => s.trim()).filter(Boolean)) {
      argv.push("--jwks", url);
    }
  }
  if (args.supabaseUrl) argv.push("--supabase-url", args.supabaseUrl);
  const opts = parseArgs(argv, {});
  if (opts.db || opts.active || opts.online || opts.fix || opts.fixCommit) {
    throw new Error("MCP scan_project is local and read-only. Use the CLI for --db, --active, --online, or --fix.");
  }
  const result = await runScan(opts);
  rememberScan(result.report);
  return redactDeep({
    path: result.report.target.path,
    summary: result.report.summary,
    findings: viewFindings(result.report),
    suppressed: result.report.suppressed ?? [],
    checked: result.report.checked,
    notChecked: result.report.notChecked,
    notes: result.report.notes,
    disclaimer: DISCLAIMER,
  });
}

export async function explainFinding(args: { checkId?: string; findingId?: string }): Promise<Record<string, unknown>> {
  const id = (args.findingId ?? args.checkId ?? "").trim();
  if (!id) {
    throw new Error("Pass checkId or findingId.");
  }
  await loadChecks();
  const report = lastScan();
  const fromScan = report ? lookupFinding(report, id) : undefined;
  const checkId = fromScan?.finding.checkId ?? (isFindingId(id) ? parseFindingId(id)?.checkId : id);
  if (!checkId) {
    throw new Error(`Could not resolve ${id}. Run scan_project first for findingId, or pass a checkId.`);
  }
  const meta = checkMeta(checkId);
  if (!meta && !fromScan) {
    throw new Error(`Unknown checkId or findingId: ${id}`);
  }
  return redactDeep({
    checkId,
    findingId: fromScan ? findingIdFor(fromScan.finding, fromScan.index) : undefined,
    title: fromScan?.finding.title ?? meta?.title,
    severity: fromScan?.finding.severity ?? meta?.severity,
    category: fromScan?.finding.category ?? meta?.category,
    description: meta?.description,
    evidence: fromScan?.finding.evidence,
    message: fromScan?.finding.message,
    suggestedUnreviewedFix: fromScan?.finding.fix ?? meta?.title,
    references: fromScan?.finding.references ?? meta?.references ?? [],
    modes: meta?.modes,
    disclaimer: DISCLAIMER,
  });
}

export async function getFixPrompt(args: { findingId: string }): Promise<Record<string, unknown>> {
  const id = args.findingId.trim();
  const report = lastScan();
  if (!report) {
    throw new Error("No scan in this session. Call scan_project first.");
  }
  const hit = lookupFinding(report, id);
  if (!hit) {
    throw new Error(`Unknown findingId: ${id}. Call scan_project, then pass fN:check-id from that result.`);
  }
  const prompt = redactText(renderFixPrompt(report, [hit.finding]));
  return redactDeep({
    findingId: findingIdFor(hit.finding, hit.index),
    checkId: hit.finding.checkId,
    prompt,
    disclaimer: DISCLAIMER,
  });
}
