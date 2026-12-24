#!/usr/bin/env node
// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { resolve } from "node:path";
import { printBanner } from "./banner.js";
import { formatCheckList, loadChecks } from "./checks/loader.js";
import { runScan } from "./engine.js";
import { generateOwnershipToken, parseHttpUrl, proveOwnershipInstructions } from "./ownership.js";
import { helpText, parseArgs } from "./parse-args.js";
import { redactText } from "./redact.js";
import { getVersion } from "./version.js";

function fail(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  return redactText(raw);
}

async function main(argv: string[]): Promise<number> {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    process.stderr.write(`${fail(err)}\n\n${helpText()}`);
    return 2;
  }

  if (opts.help) {
    printBanner();
    process.stdout.write(`${helpText()}\n`);
    return 0;
  }
  if (opts.version) {
    process.stdout.write(`${getVersion()}\n`);
    return 0;
  }
  if (opts.listChecks) {
    printBanner();
    const checks = await loadChecks();
    process.stdout.write(`${formatCheckList(checks)}\n`);
    return 0;
  }
  if (opts.proveOwnership) {
    printBanner();
    if (!opts.url) {
      process.stderr.write("--prove-ownership requires --url <origin>\n");
      return 2;
    }
    const parsed = parseHttpUrl(opts.url);
    if (!parsed.ok) {
      process.stderr.write(`${parsed.reason}\n`);
      return 2;
    }
    const token = generateOwnershipToken(resolve(opts.path), parsed.url);
    process.stdout.write(`${proveOwnershipInstructions(parsed.url, token)}\n`);
    return 0;
  }

  printBanner();
  try {
    const result = await runScan(opts);
    process.stdout.write(`${result.terminal}\n`);
    process.stderr.write(
      `\nWrote ${result.filesWritten.map((f) => f.split(/[/\\]/).pop()).join(", ")}${result.fixBranch ? `\nLocal fix branch: ${result.fixBranch} (not pushed)` : ""}\n`,
    );
    return result.report.summary.critical + result.report.summary.high > 0 ? 1 : 0;
  } catch (err) {
    process.stderr.write(`${fail(err)}\n`);
    return 2;
  }
}

main(process.argv.slice(2)).then(
  (code) => process.exit(code),
  (err) => {
    process.stderr.write(`${fail(err)}\n`);
    process.exit(2);
  },
);
