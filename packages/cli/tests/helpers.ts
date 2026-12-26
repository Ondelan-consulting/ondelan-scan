import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { runScan } from "../src/engine.js";
import { loadChecks } from "../src/checks/loader.js";
import type { CliOptions } from "../src/parse-args.js";

const here = fileURLToPath(new URL(".", import.meta.url));

export function fixture(id: string, kind: "vulnerable" | "safe"): string {
  return resolve(here, "fixtures", id, kind);
}

export function baseOpts(path: string, extra: Partial<CliOptions> = {}): CliOptions {
  return {
    help: false,
    version: false,
    listChecks: false,
    init: false,
    dryRun: false,
    path,
    out: extra.out ?? mkdtempSync(join(tmpdir(), "ondelan-out-")),
    outExplicit: extra.outExplicit ?? true,
    json: true,
    jsonExplicit: extra.jsonExplicit ?? false,
    fix: false,
    fixCommit: false,
    active: false,
    iOwnThis: false,
    proveOwnership: false,
    online: false,
    verbose: false,
    quiet: false,
    format: "terminal",
    failOn: "high",
    noWrite: false,
    only: [],
    skip: [],
    exclude: [],
    maxFiles: 8000,
    maxBytes: 50 * 1024 * 1024,
    maxFileBytes: 2 * 1024 * 1024,
    ...extra,
  };
}

export async function scanCheck(id: string, kind: "vulnerable" | "safe") {
  const result = await runScan(baseOpts(fixture(id, kind)));
  return result.report.findings.filter((f) => f.checkId === id);
}

export { loadChecks };
