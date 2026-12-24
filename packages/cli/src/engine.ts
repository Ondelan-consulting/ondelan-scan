// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import type { ActiveTarget, Check, DbQuery, Finding, PatchFile } from "./checks/types.js";
import { loadChecks } from "./checks/loader.js";
import { withReadOnlyDb } from "./db.js";
import { applyFixesLocalBranch, FIX_COMMIT_NOTICE, renderPatches } from "./fix.js";
import { net } from "./net.js";
import { activeConsentBanner, proveOwnership } from "./ownership.js";
import { loadReporters } from "./reporters/load.js";
import type { NotChecked, ScanReport } from "./reporters/types.js";
import { summarize } from "./reporters/types.js";
import { assertProjectRoot, indexProject } from "./walk.js";
import { getVersion } from "./version.js";
import type { CliOptions } from "./parse-args.js";
import { redactDeep, redactText } from "./redact.js";
import { PAID_REVIEW_ITEMS } from "./paid.js";
import { initSqlParser } from "./checks/_shared/sql.js";
import { evidenceLine, evidencePath, findingIgnoredInline, loadScanIgnore, matchingIgnore } from "./ignore.js";

function labelUnreviewed(fix: string): string {
  if (/suggested,\s*unreviewed/i.test(fix)) return fix;
  return `${fix} (suggested, unreviewed)`;
}

export interface RunResult {
  report: ScanReport;
  filesWritten: string[];
  fixBranch?: string;
  terminal: string;
  /** Body for --format json|sarif|md|html (already redacted). */
  stdout: string;
}

function reasonForSkip(check: Check, opts: { db: boolean; active: boolean }): string | undefined {
  const modes = check.meta.modes;
  if (modes.includes("static")) return undefined;
  if (modes.includes("live-db") && !opts.db) {
    return "Pass --db <postgres-url> (read-only) or --db-env DATABASE_URL to run this check.";
  }
  if (modes.includes("active") && !opts.active) {
    return "Pass --active --url <origin> --i-own-this plus ownership proof to run this check.";
  }
  return undefined;
}

export async function runScan(opts: CliOptions, extras: { extraChecks?: Check[] } = {}): Promise<RunResult> {
  const root = assertProjectRoot(opts.path);
  const outDir = resolve(opts.out);
  const checks = [...(await loadChecks()), ...(extras.extraChecks ?? [])];
  await initSqlParser();
  const ignoreRules = [
    ...loadScanIgnore(root),
    ...opts.exclude.map((glob) => ({ glob, reason: "CLI --exclude" })),
  ];
  const indexed = await indexProject(root);
  const skipped = [...indexed.skipped];
  const files = indexed.files.filter((f) => {
    const hit = matchingIgnore(f.relPath.replace(/\\/g, "/"), ignoreRules);
    if (!hit) return true;
    skipped.push({ relPath: f.relPath.replace(/\\/g, "/"), reason: `ignored (${hit.reason})` });
    return false;
  });

  const notChecked: NotChecked[] = [];
  const checked: string[] = [];
  const findings: Finding[] = [];
  const patches: PatchFile[] = [];
  const notes: string[] = [
    "Only scan projects you own.",
    "Secrets and connection strings are redacted to a prefix plus the last 4 characters.",
    "A quiet report means: no issues found by these checks.",
  ];

  let db: DbQuery | undefined;
  let active: ActiveTarget | undefined;

  if (skipped.length) {
    notes.push(`Skipped ${skipped.length} unreadable, cyclic, or out-of-root path(s).`);
    if (opts.verbose) {
      for (const s of skipped) notes.push(`  skipped ${s.relPath}: ${s.reason}`);
    } else {
      notes.push("Pass --verbose to list skipped paths.");
    }
  }

  if (opts.db) {
    notes.push("Live DB session used SET default_transaction_read_only = on and rolled back.");
  }

  if (opts.active) {
    if (!opts.url) {
      throw new Error("--active requires --url <origin>");
    }
    const proof = await proveOwnership({
      url: opts.url,
      iOwnThis: opts.iOwnThis,
      db: opts.db,
      root,
    });
    if (!proof.ok) {
      throw new Error(proof.reason);
    }
    notes.push(activeConsentBanner(proof.target.origin));
    active = {
      origin: proof.target.origin,
      url: proof.target,
      anonKey: opts.anonKey,
      fetch: net.fetch,
    };
  }

  const runOne = async (check: Check) => {
    if (opts.only.length && !opts.only.includes(check.meta.id)) {
      notChecked.push({ checkId: check.meta.id, reason: "not selected (--only)" });
      return;
    }
    if (opts.skip.includes(check.meta.id)) {
      notChecked.push({ checkId: check.meta.id, reason: "skipped (--skip)" });
      return;
    }
    const skip = reasonForSkip(check, { db: Boolean(opts.db), active: Boolean(active) });
    if (skip) {
      notChecked.push({ checkId: check.meta.id, reason: skip });
      return;
    }
    try {
      const found = await check.detect({
        root,
        files,
        db,
        active,
        online: opts.online,
        recordSkip: (checkId, reason) => {
          if (!notChecked.some((n) => n.checkId === checkId && n.reason === reason)) {
            notChecked.push({ checkId, reason });
          }
        },
      });
      findings.push(
        ...found.filter((f) => {
          if (matchingIgnore(evidencePath(f.evidence), ignoreRules)) return false;
          const rel = evidencePath(f.evidence);
          const file = files.find((x) => x.relPath.replace(/\\/g, "/") === rel);
          if (file && findingIgnoredInline(file.content, f.checkId, evidenceLine(f.evidence))) {
            return false;
          }
          return true;
        }),
      );
      checked.push(check.meta.id);
      if (found.length && check.suggestFix) {
        try {
          patches.push(...check.suggestFix(found, { root, files, db, active, online: opts.online }));
        } catch (err) {
          const msg = redactText(err instanceof Error ? err.message : String(err));
          notChecked.push({ checkId: `${check.meta.id}:fix`, reason: `suggestFix failed: ${msg}` });
        }
      }
    } catch (err) {
      const msg = redactText(err instanceof Error ? err.message : String(err));
      notChecked.push({ checkId: check.meta.id, reason: `check failed (isolated): ${msg}` });
    }
  };

  const execute = async () => {
    for (const check of checks) {
      await runOne(check);
    }
  };

  if (!opts.online) {
    notChecked.push({
      checkId: "slopsquat-packages:registry",
      reason: "Pass --online to query the npm registry for names that do not exist. Offline typosquat (edit distance) still ran.",
    });
  }
  notChecked.push({
    checkId: "slopsquat-packages:recency",
    reason: "Does not flag packages only because they were published recently. That needs registry metadata (paid feed / review).",
  });
  notChecked.push({
    checkId: "s2-inverted-auth-rpc",
    reason: "Static S2 flags authenticated policies with no auth.uid(). Negated/inverted RPC guards and two-account tests are a paid review.",
  });

  if (opts.db) {
    await withReadOnlyDb(opts.db, async (query) => {
      db = query;
      await execute();
    });
  } else {
    await execute();
  }

  const report: ScanReport = {
    generatedAt: new Date().toISOString(),
    tool: { name: "ondelan-scan", version: getVersion() },
    target: {
      path: root,
      db: Boolean(opts.db),
      active: Boolean(active),
      activeOrigin: active?.origin,
    },
    findings: findings.map((f) => ({
      ...f,
      title: redactText(f.title),
      evidence: redactText(f.evidence),
      message: redactText(f.message),
      fix: redactText(labelUnreviewed(f.fix)),
    })),
    checked,
    notChecked,
    paidReview: PAID_REVIEW_ITEMS,
    summary: summarize(findings),
    skipped,
    notes: findings.some((f) => f.category === "exposed-keys")
      ? [
          ...notes,
          "S5: keys in this repo may also have been pasted into a builder chat. Rotate them. The scanner cannot inspect Lovable or Bolt chats.",
        ]
      : notes,
  };

  let fixBranch: string | undefined;
  let patchDump = "";
  if (opts.fixCommit) {
    report.notes.push(FIX_COMMIT_NOTICE);
    const result = applyFixesLocalBranch(root, patches);
    fixBranch = result.branch;
    report.notes.push(
      `Suggested, unreviewed patches committed on local branch ${result.branch}. Not pushed. SQL not applied.`,
    );
  } else if (opts.fix) {
    patchDump = renderPatches(patches);
    report.notes.push(
      "Suggested patches printed only. Git branch and working tree were not changed. Pass --fix-commit to write them on a NEW local git branch.",
    );
  }

  const reporters = loadReporters();
  const filesWritten: string[] = [];
  let terminal = "";
  const rendered = new Map<string, string>();

  for (const r of reporters) {
    const body = redactText(r.render(redactDeep(report)));
    rendered.set(r.id, body);
    if (r.id === "terminal") {
      terminal = patchDump ? `${body}\n${patchDump}` : body;
      continue;
    }
    const writeJson = r.id === "json" && opts.json;
    const writeSarif = r.id === "sarif" && opts.format === "sarif";
    const writeDocs = r.id === "markdown" || r.id === "html";
    if (opts.noWrite) continue;
    if (!writeJson && !writeSarif && !writeDocs) continue;
    if (!r.filename) continue;
    mkdirSync(outDir, { recursive: true });
    const dest = join(outDir, r.filename);
    writeFileSync(dest, body, "utf8");
    filesWritten.push(dest);
  }

  const format = opts.format === "text" ? "terminal" : opts.format;
  const stdout =
    format === "json"
      ? (rendered.get("json") ?? "")
      : format === "sarif"
        ? (rendered.get("sarif") ?? "")
        : format === "md"
          ? (rendered.get("markdown") ?? "")
          : format === "html"
            ? (rendered.get("html") ?? "")
            : terminal;

  return { report, filesWritten, fixBranch, terminal, stdout };
}
