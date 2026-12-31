// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve, sep } from "node:path";
import type { ActiveTarget, Check, DbQuery, Finding, PatchFile } from "./checks/types.js";
import { loadChecks } from "./checks/loader.js";
import { withReadOnlyDb } from "./db.js";
import { applyFixesLocalBranch, FIX_COMMIT_NOTICE, renderPatches } from "./fix.js";
import { clearGitRepoCache } from "./git.js";
import { rlsHardeningFix } from "./fix/templates.js";
import { net } from "./net.js";
import { activeConsentBanner, proveOwnership } from "./ownership.js";
import { loadReporters } from "./reporters/load.js";
import type { NotChecked, ScanReport, SuppressedFinding } from "./reporters/types.js";
import { summarize } from "./reporters/types.js";
import { assertProjectRoot, indexProject } from "./walk.js";
import { getVersion } from "./version.js";
import type { CliOptions } from "./parse-args.js";
import { redactDeep, redactText } from "./redact.js";
import { PAID_REVIEW_ITEMS } from "./paid.js";
import { initSqlParser } from "./checks/_shared/sql.js";
import {
  evidenceLine,
  evidencePath,
  inlineIgnoreFor,
  loadScanIgnore,
  matchingDirIgnore,
  matchingIgnore,
  skillCheckRefusesInlineIgnore,
} from "./ignore.js";
import { trackFileIteration, type ScanProgress } from "./progress.js";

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

function describeSkipped(skipped: { relPath: string; reason: string }[]): string {
  const ignored = skipped.filter((s) => /^ignored\b/i.test(s.reason) || /gitignore/i.test(s.reason));
  const unreadable = skipped.filter((s) => /unreadable|too large/i.test(s.reason));
  const outside = skipped.filter((s) => /escapes project root|symlink cycle|outside/i.test(s.reason));
  const parts: string[] = [];
  if (ignored.length) parts.push(`${ignored.length} ignored by config/.gitignore`);
  if (unreadable.length) parts.push(`${unreadable.length} unreadable`);
  if (outside.length) parts.push(`${outside.length} symlink outside root`);
  const accounted = ignored.length + unreadable.length + outside.length;
  if (accounted < skipped.length) parts.push(`${skipped.length - accounted} other`);
  return `Skipped ${skipped.length} path(s): ${parts.join("; ")}.`;
}

function under(parent: string, file: string): boolean {
  const p = resolve(parent);
  const f = resolve(file);
  return f === p || f.startsWith(p + sep);
}

function destForReporter(
  id: string,
  filename: string | undefined,
  opts: CliOptions,
  outDir: string,
): string | undefined {
  if (id === "html" && opts.htmlFile) return resolve(opts.htmlFile);
  if (id === "markdown" && opts.mdFile) return resolve(opts.mdFile);
  if (!filename) return undefined;
  return join(outDir, filename);
}

function mayWriteDest(dest: string, opts: CliOptions, root: string): boolean {
  const destAbs = resolve(dest);
  if (opts.htmlFile && destAbs === resolve(opts.htmlFile)) return true;
  if (opts.mdFile && destAbs === resolve(opts.mdFile)) return true;
  if (opts.outExplicit) return true;
  const rootAbs = resolve(root);
  const cwd = resolve(process.cwd());
  if (under(join(rootAbs, ".ondelan"), destAbs)) return true;
  if (cwd !== rootAbs && under(cwd, destAbs)) return false;
  return under(rootAbs, destAbs);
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

export async function runScan(
  opts: CliOptions,
  extras: { extraChecks?: Check[]; progress?: ScanProgress; color?: boolean } = {},
): Promise<RunResult> {
  const progress = extras.progress;
  const startedAt = Date.now();
  progress?.update({ phase: "walking", current: 0 });
  clearGitRepoCache();
  const root = assertProjectRoot(opts.path);
  const outDir = resolve(opts.out);
  const ignoreRules = [
    ...loadScanIgnore(root),
    ...opts.exclude.map((glob) => ({ glob, reason: "CLI --exclude" })),
  ];
  const skipPath = (relPath: string, type: "file" | "dir"): string | undefined => {
    const rel = relPath.replace(/\\/g, "/");
    const hit = type === "dir" ? matchingDirIgnore(rel, ignoreRules) : matchingIgnore(rel, ignoreRules);
    return hit ? `ignored (${hit.reason})` : undefined;
  };
  const checksPromise = loadChecks().then((c) => [...c, ...(extras.extraChecks ?? [])]);
  const indexed = await indexProject(root, {
    maxFiles: opts.maxFiles,
    maxBytes: opts.maxBytes,
    maxFileBytes: opts.maxFileBytes,
    onIndexed: progress ? (n) => progress.update({ phase: "walking", current: n }) : undefined,
    skipPath,
  });
  const checks = await checksPromise;
  const skipped = [...indexed.skipped];
  const files = indexed.files.filter((f) => {
    const hit = matchingIgnore(f.relPath.replace(/\\/g, "/"), ignoreRules);
    if (!hit) return true;
    skipped.push({ relPath: f.relPath.replace(/\\/g, "/"), reason: `ignored (${hit.reason})` });
    return false;
  });
  const hasSql = files.some(
    (f) => f.kind === "migration" || f.relPath.replace(/\\/g, "/").endsWith(".sql"),
  );
  if (hasSql) await initSqlParser();

  const notChecked: NotChecked[] = [];
  const checked: string[] = [];
  const findings: Finding[] = [];
  const suppressed: SuppressedFinding[] = [];
  let patches: PatchFile[] = [];
  const notes: string[] = [
    "Only scan projects you own.",
    "Secrets and connection strings are redacted to a prefix plus the last 4 characters.",
    "A quiet report means: no issues found by these checks.",
  ];

  let db: DbQuery | undefined;
  let active: ActiveTarget | undefined;

  if (indexed.truncated) {
    notes.push(indexed.truncated);
  }

  if (skipped.length) {
    notes.push(describeSkipped(skipped));
    if (opts.verbose) {
      for (const s of skipped) notes.push(`  skipped ${s.relPath}: ${s.reason}`);
    } else {
      notes.push("Pass --verbose to list skipped paths.");
    }
  }

  if (opts.db) {
    notes.push("Live DB session used SET default_transaction_read_only = on and rolled back.");
  }

  if ((opts.jwks?.length ?? 0) || opts.supabaseUrl) {
    notes.push(
      "Live JWKS: HTTPS GET of public JWKS URLs you passed (--jwks / --supabase-url). No credentials, no redirects to other hosts, no telemetry. The response is treated as untrusted JSON.",
    );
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

  const checkTotal = checks.length;
  const fileCount = files.length;
  const workTotal = Math.max(checkTotal * Math.max(fileCount, 1), 1);
  let checkIndex = 0;
  let currentCheckId = "";
  progress?.update({
    phase: "checking",
    current: 0,
    total: workTotal,
    filesCurrent: 0,
    filesTotal: fileCount,
  });

  const scanFiles = trackFileIteration(files, (i, n) => {
    progress?.update({
      phase: "checking",
      current: checkIndex * Math.max(n, 1) + i,
      total: workTotal,
      filesCurrent: i,
      filesTotal: n,
      checkId: currentCheckId,
    });
  });

  const tickCheck = (check: Check) => {
    checkIndex += 1;
    progress?.update({
      phase: "checking",
      current: checkIndex * Math.max(fileCount, 1),
      total: workTotal,
      filesCurrent: fileCount,
      filesTotal: fileCount,
      checkId: check.meta.id,
    });
  };

  const runOne = async (check: Check) => {
    currentCheckId = check.meta.id;
    if (opts.only.length && !opts.only.includes(check.meta.id)) {
      notChecked.push({ checkId: check.meta.id, reason: "not selected (--only)" });
      tickCheck(check);
      return;
    }
    if (opts.skip.includes(check.meta.id)) {
      notChecked.push({ checkId: check.meta.id, reason: "skipped (--skip)" });
      tickCheck(check);
      return;
    }
    const skip = reasonForSkip(check, { db: Boolean(opts.db), active: Boolean(active) });
    if (skip) {
      notChecked.push({ checkId: check.meta.id, reason: skip });
      tickCheck(check);
      return;
    }
    try {
      const found = await check.detect({
        root,
        files: scanFiles,
        db,
        active,
        online: opts.online,
        jwksUrls: opts.jwks ?? [],
        supabaseUrl: opts.supabaseUrl,
        recordSkip: (checkId, reason) => {
          if (!notChecked.some((n) => n.checkId === checkId && n.reason === reason)) {
            notChecked.push({ checkId, reason });
          }
        },
      });
      const kept: Finding[] = [];
      for (const f of found) {
        const rel = evidencePath(f.evidence);
        const fileIgnore = matchingIgnore(rel, ignoreRules);
        if (fileIgnore) {
          suppressed.push({
            checkId: f.checkId,
            location: rel,
            evidence: redactText(f.evidence),
            reason: fileIgnore.reason,
            source: "config",
          });
          continue;
        }
        const file = files.find((x) => x.relPath.replace(/\\/g, "/") === rel);
        const inline = file ? inlineIgnoreFor(file.content, f.checkId, evidenceLine(f.evidence)) : undefined;
        if (inline && !skillCheckRefusesInlineIgnore(f.checkId)) {
          suppressed.push({
            checkId: f.checkId,
            location: rel,
            evidence: redactText(f.evidence),
            reason: inline.reason,
            source: "inSource",
          });
          continue;
        }
        kept.push(f);
      }
      findings.push(...kept);
      checked.push(check.meta.id);
      if (kept.length && check.suggestFix) {
        try {
          patches.push(
            ...check.suggestFix(kept, {
              root,
              files: scanFiles,
              db,
              active,
              online: opts.online,
              jwksUrls: opts.jwks ?? [],
              supabaseUrl: opts.supabaseUrl,
            }),
          );
        } catch (err) {
          const msg = redactText(err instanceof Error ? err.message : String(err));
          notChecked.push({ checkId: `${check.meta.id}:fix`, reason: `suggestFix failed: ${msg}` });
        }
      }
    } catch (err) {
      const msg = redactText(err instanceof Error ? err.message : String(err));
      notChecked.push({ checkId: check.meta.id, reason: `check failed (isolated): ${msg}` });
    } finally {
      tickCheck(check);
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
    reason: "Does not flag packages only because they were published recently. That needs registry metadata outside this scanner.",
  });
  notChecked.push({
    checkId: "s2-inverted-auth-rpc",
    reason: "Static S2 flags authenticated policies with no auth.uid(). Negated/inverted RPC guards and two-account tests are outside static scanner scope.",
  });

  if (opts.db) {
    await withReadOnlyDb(opts.db, async (query) => {
      db = query;
      await execute();
    });
  } else {
    await execute();
  }

  const rlsIds = new Set(["supabase-migration-rls", "supabase-policy-too-broad", "live-db-rls"]);
  const rlsFindings = findings.filter((f) => rlsIds.has(f.checkId));
  if (rlsFindings.length) {
    patches = patches.filter((p) => !p.relativePath.includes("rls-hardening"));
    patches.push(...rlsHardeningFix(rlsFindings, files));
  }
  const uniquePatches = new Map<string, (typeof patches)[number]>();
  for (const p of patches) {
    if (!uniquePatches.has(p.relativePath)) uniquePatches.set(p.relativePath, p);
  }
  patches = [...uniquePatches.values()];

  const report: ScanReport = {
    generatedAt: new Date().toISOString(),
    tool: { name: "ondelan-scan", version: getVersion() },
    target: {
      path: root,
      db: Boolean(opts.db),
      active: Boolean(active),
      activeOrigin: active?.origin,
    },
    stats: {
      files: files.length,
      durationMs: Date.now() - startedAt,
    },
    findings: findings.map((f) => ({
      ...f,
      title: redactText(f.title),
      evidence: redactText(f.evidence),
      message: redactText(f.message),
      fix: redactText(labelUnreviewed(f.fix)),
    })),
    suppressed,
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
    const color = r.id === "terminal" && extras.color === true;
    const body = redactText(r.render(redactDeep(report), { color, verbose: opts.verbose }));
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
    const dest = destForReporter(r.id, r.filename, opts, outDir);
    if (!dest) continue;
    if (!mayWriteDest(dest, opts, root)) continue;
    mkdirSync(dirname(dest), { recursive: true });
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
            : format === "prompt"
              ? (rendered.get("prompt") ?? "")
              : terminal;

  return { report, filesWritten, fixBranch, terminal, stdout };
}
