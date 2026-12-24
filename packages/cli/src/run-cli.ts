// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { resolve } from "node:path";
import { printBanner } from "./banner.js";
import { formatCheckList, loadChecks } from "./checks/loader.js";
import { runScan } from "./engine.js";
import { exitCodeFor } from "./exit-code.js";
import { generateOwnershipToken, parseHttpUrl, proveOwnershipInstructions } from "./ownership.js";
import { helpText, parseArgs } from "./parse-args.js";
import { redactText } from "./redact.js";
import { getVersion } from "./version.js";

function fail(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  return redactText(raw);
}

export interface CliIo {
  stdout: NodeJS.WritableStream;
  stderr: NodeJS.WritableStream;
  env?: NodeJS.ProcessEnv;
}

const MACHINE = new Set(["json", "sarif", "md", "html"]);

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

  printBanner(io.stderr);
  try {
    const result = await runScan(opts);
    io.stdout.write(result.stdout.endsWith("\n") ? result.stdout : `${result.stdout}\n`);
    if (result.filesWritten.length) {
      io.stderr.write(`\nWrote:\n${result.filesWritten.map((f) => `  ${f}`).join("\n")}\n`);
      if (result.filesWritten.some((f) => f.replace(/\\/g, "/").includes("/.ondelan/"))) {
        io.stderr.write(
          "Add .ondelan/ to .gitignore to keep reports out of git. The scanner does not edit .gitignore.\n",
        );
      }
      if (result.fixBranch) {
        io.stderr.write(`Local fix branch: ${result.fixBranch} (not pushed)\n`);
      }
    } else if (opts.noWrite) {
      io.stderr.write("\nNo report files written (--no-write).\n");
    } else if (MACHINE.has(opts.format)) {
      io.stderr.write("\nNo report files written (stdout format only).\n");
    }
    return exitCodeFor(result.report, opts.failOn);
  } catch (err) {
    io.stderr.write(`${fail(err)}\n`);
    const code = err && typeof err === "object" && "exitCode" in err ? Number((err as { exitCode: number }).exitCode) : 2;
    return Number.isFinite(code) && code > 0 ? code : 2;
  }
}

export { fail };
