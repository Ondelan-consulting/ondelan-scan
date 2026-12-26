// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { resolve } from "node:path";
import { printBanner } from "./banner.js";
import { formatCheckList, loadChecks } from "./checks/loader.js";
import { colorEnabled, isWritableTty } from "./color.js";
import { runScan } from "./engine.js";
import { exitCodeFor } from "./exit-code.js";
import { gitignoreIgnoresOndelan } from "./ignore.js";
import { generateOwnershipToken, parseHttpUrl, proveOwnershipInstructions } from "./ownership.js";
import { initAgentFiles } from "./init-agent.js";
import { helpText, parseArgs, type CliOptions, type OutputFormat } from "./parse-args.js";
import { createProgress, type ProgressStream } from "./progress.js";
import { redactText } from "./redact.js";
import { getVersion } from "./version.js";

function fail(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  return redactText(raw);
}

export interface CliIo {
  stdout: NodeJS.WritableStream;
  stderr: ProgressStream;
  env?: NodeJS.ProcessEnv;
}

const MACHINE = new Set(["json", "sarif", "md", "html", "prompt"]);
const PIPE_SKIP_FORMATS = new Set<OutputFormat>(["json", "sarif"]);
const HUMAN_FORMATS = new Set<OutputFormat>(["terminal", "text"]);

/** Skip default report files when piping json/sarif unless the user asked for a path. */
export function skipDefaultWrites(opts: CliOptions, stdout: NodeJS.WritableStream): boolean {
  if (opts.noWrite) return false;
  if (opts.jsonExplicit) return false;
  if (!PIPE_SKIP_FORMATS.has(opts.format)) return false;
  if (isWritableTty(stdout)) return false;
  if (opts.outExplicit || opts.htmlFile || opts.mdFile) return false;
  return true;
}

function writeScanFooter(
  io: CliIo,
  opts: CliOptions,
  filesWritten: string[],
  fixBranch: string | undefined,
  skippedForPipe: boolean,
): void {
  if (filesWritten.length) {
    const html = filesWritten.find((f) => /\.html$/i.test(f));
    if (html) {
      io.stderr.write(`\nReport saved: ${html}  (open in browser; pass --no-write to skip)\n`);
      const others = filesWritten.filter((f) => f !== html);
      if (others.length) {
        io.stderr.write(`Also wrote:\n${others.map((f) => `  ${f}`).join("\n")}\n`);
      }
    } else {
      io.stderr.write(`\nWrote:\n${filesWritten.map((f) => `  ${f}`).join("\n")}\n`);
    }
    if (
      filesWritten.some((f) => f.replace(/\\/g, "/").includes("/.ondelan/")) &&
      !gitignoreIgnoresOndelan(resolve(opts.path))
    ) {
      io.stderr.write(
        "Add .ondelan/ to .gitignore to keep reports out of git. The scanner does not edit .gitignore.\n",
      );
    }
    if (fixBranch) {
      io.stderr.write(`Local fix branch: ${fixBranch} (not pushed)\n`);
    }
    return;
  }
  if (opts.noWrite) {
    io.stderr.write("\nNo report files written (--no-write).\n");
  } else if (skippedForPipe || MACHINE.has(opts.format)) {
    io.stderr.write("\nNo report files written (stdout format only).\n");
  }
}

export async function runCli(argv: string[], io: CliIo = process): Promise<number> {
  let opts;
  try {
    opts = parseArgs(argv, io.env ?? process.env);
  } catch (err) {
    io.stderr.write(`${fail(err)}\n\n${helpText()}`);
    return 2;
  }

  if (opts.help) {
    printBanner(io.stderr);
    io.stdout.write(`${helpText()}\n`);
    return 0;
  }
  if (opts.version) {
    io.stdout.write(`${getVersion()}\n`);
    return 0;
  }
  if (opts.listChecks) {
    printBanner(io.stderr);
    const checks = await loadChecks();
    io.stdout.write(`${formatCheckList(checks)}\n`);
    return 0;
  }
  if (opts.init) {
    printBanner(io.stderr);
    if (!opts.agent) {
      io.stderr.write(`init requires --agent ${["cursor", "claude", "copilot", "codex", "gemini", "all"].join("|")}\n`);
      return 2;
    }
    let result;
    try {
      result = initAgentFiles({ root: resolve(opts.path), agent: opts.agent, dryRun: opts.dryRun });
    } catch (err) {
      io.stderr.write(`${fail(err)}\n`);
      return 2;
    }
    if (opts.dryRun) {
      io.stdout.write("Dry run. Would write (missing files only):\n");
      for (const p of result.planned) {
        const exists = result.skipped.some((s) => s.path === p);
        io.stdout.write(`  ${exists ? "skip (exists)" : "write"} ${p}\n`);
      }
    } else {
      io.stdout.write("Wrote:\n");
      if (!result.written.length) io.stdout.write("  (nothing; every target file already exists)\n");
      for (const p of result.written) io.stdout.write(`  ${p}\n`);
    }
    if (result.skipped.length) {
      io.stderr.write("\nAlready exists (not overwritten). Add this snippet by hand if needed:\n");
      for (const s of result.skipped) {
        io.stderr.write(`\n# ${s.path}\n${s.snippet.endsWith("\n") ? s.snippet : `${s.snippet}\n`}`);
      }
    }
    return 0;
  }
  if (opts.proveOwnership) {
    printBanner(io.stderr);
    if (!opts.url) {
      io.stderr.write("--prove-ownership requires --url <origin>\n");
      return 2;
    }
    const parsed = parseHttpUrl(opts.url);
    if (!parsed.ok) {
      io.stderr.write(`${parsed.reason}\n`);
      return 2;
    }
    const token = generateOwnershipToken(resolve(opts.path), parsed.url);
    io.stdout.write(`${proveOwnershipInstructions(parsed.url, token)}\n`);
    return 0;
  }

  if (!opts.quiet) printBanner(io.stderr);
  const env = io.env ?? process.env;
  const skippedForPipe = skipDefaultWrites(opts, io.stdout);
  const scanOpts = skippedForPipe ? { ...opts, noWrite: true } : opts;
  const color =
    HUMAN_FORMATS.has(opts.format) && colorEnabled(env, isWritableTty(io.stdout));
  const progress = createProgress({
    enabled: true,
    stream: io.stderr,
    env,
    quiet: opts.quiet,
    format: opts.format,
    attachSignals: io.stderr === process.stderr,
  });
  try {
    const result = await runScan(scanOpts, { progress, color });
    // Clear the TTY bar before any report / "Report saved" line.
    progress.finish();
    const silentEmpty =
      opts.quiet && HUMAN_FORMATS.has(opts.format) && result.report.summary.total === 0;
    if (!silentEmpty) {
      io.stdout.write(result.stdout.endsWith("\n") ? result.stdout : `${result.stdout}\n`);
    }
    if (!opts.quiet) {
      writeScanFooter(io, opts, result.filesWritten, result.fixBranch, skippedForPipe);
    }
    return exitCodeFor(result.report, opts.failOn);
  } catch (err) {
    progress.finish();
    io.stderr.write(`${fail(err)}\n`);
    const code = err && typeof err === "object" && "exitCode" in err ? Number((err as { exitCode: number }).exitCode) : 2;
    return Number.isFinite(code) && code > 0 ? code : 2;
  } finally {
    progress.finish();
  }
}

export { fail };
