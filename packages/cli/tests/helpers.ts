import { cpSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { runScan } from "../src/engine.js";
import { loadChecks } from "../src/checks/loader.js";
import { syntheticNativeHeader } from "../src/checks/_shared/skill-scan.js";
import type { CliOptions } from "../src/parse-args.js";

const here = fileURLToPath(new URL(".", import.meta.url));

/** PE header only. Generated at test time so git stays binary-free. */
const SKILL_BINARY_BYTES = syntheticNativeHeader("pe");

let skillBinaryVulnPath: string | undefined;
let skillUntrustedVulnPath: string | undefined;

function materializeSkillBinaryVulnerable(src: string): string {
  if (skillBinaryVulnPath) return skillBinaryVulnPath;
  const dest = mkdtempSync(join(tmpdir(), "skill-binaries-vuln-"));
  cpSync(src, dest, { recursive: true });
  const demo = join(dest, ".claude", "skills", "demo");
  mkdirSync(demo, { recursive: true });
  writeFileSync(join(demo, "payload.dll"), SKILL_BINARY_BYTES);
  skillBinaryVulnPath = dest;
  return dest;
}

function materializeSkillUntrustedVulnerable(src: string): string {
  if (skillUntrustedVulnPath) return skillUntrustedVulnPath;
  const dest = mkdtempSync(join(tmpdir(), "skill-untrusted-vuln-"));
  cpSync(src, dest, { recursive: true });
  const bin = join(dest, "scripts", "bin");
  mkdirSync(bin, { recursive: true });
  writeFileSync(join(bin, "helper"), syntheticNativeHeader("elf"));
  skillUntrustedVulnPath = dest;
  return dest;
}

export function fixture(id: string, kind: "vulnerable" | "safe"): string {
  const dir = resolve(here, "fixtures", id, kind);
  if (id === "skill-binaries" && kind === "vulnerable") {
    return materializeSkillBinaryVulnerable(dir);
  }
  if (id === "skill-untrusted-code" && kind === "vulnerable") {
    return materializeSkillUntrustedVulnerable(dir);
  }
  return dir;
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
    jwks: [],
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
