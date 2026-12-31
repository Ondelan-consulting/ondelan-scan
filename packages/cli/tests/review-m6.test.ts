import { mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { runCli } from "../src/run-cli.js";
import { exitCodeFor } from "../src/exit-code.js";
import { handleMcp } from "../src/mcp-rpc.js";
import { parseArgs } from "../src/parse-args.js";
import { REPORT_SCHEMA_ID } from "../src/reporters/json.js";
import { renderSarif } from "../src/reporters/sarif.js";
import { runScan } from "../src/engine.js";
import { baseOpts, fixture } from "./helpers.js";
import type { ScanReport } from "../src/reporters/types.js";

const here = fileURLToPath(new URL(".", import.meta.url));
const repoRoot = join(here, "../../..");
const FAKE_KEY = ["sk", "test", "FAKE" + "0".repeat(32)].join("_");

function mem() {
  let out = "";
  const stream = {
    write(chunk: string | Uint8Array) {
      out += String(chunk);
      return true;
    },
  } as NodeJS.WritableStream;
  return { stream, text: () => out };
}

function fakeReport(severities: ScanReport["findings"][number]["severity"][]): ScanReport {
  return {
    generatedAt: "2026-01-01T00:00:00.000Z",
    tool: { name: "ondelan-scan", version: "0.1.0" },
    target: { path: "/tmp", db: false, active: false },
    findings: severities.map((severity, i) => ({
      checkId: "example",
      title: "t",
      severity,
      category: "exposed-keys",
      evidence: `f.ts:${i + 1}`,
      message: "m",
      fix: "f",
    })),
    checked: ["example"],
    notChecked: [],
      paidReview: [],
      summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: severities.length },
      notes: [],
      skipped: [],
      suppressed: [],
  };
}

describe("M6 npm bin always runs", () => {
  it("cli.ts invokes runCli without an isDirectRun guard (npm .bin shims are not named cli.js)", () => {
    const src = readFileSync(join(here, "../src/cli.ts"), "utf8");
    expect(src).toContain("runCli(process.argv.slice(2))");
    expect(src).not.toContain("isDirectRun");
  });
});

describe("M6 --fail-on", () => {
  it("exits 1 at default high when critical findings exist, 0 for --fail-on none", () => {
    const critical = fakeReport(["critical"]);
    const medium = fakeReport(["medium"]);
    expect(exitCodeFor(critical, "high")).toBe(1);
    expect(exitCodeFor(critical, "critical")).toBe(1);
    expect(exitCodeFor(medium, "high")).toBe(0);
    expect(exitCodeFor(medium, "medium")).toBe(1);
    expect(exitCodeFor(critical, "none")).toBe(0);
    expect(exitCodeFor(fakeReport([]), "low")).toBe(0);
  });
});

describe("M6 --format json|sarif is pipeable", () => {
  it("puts parseable JSON on stdout and keeps the banner off stdout", async () => {
    const stdout = mem();
    const stderr = mem();
    const code = await runCli(
      ["--path", fixture("secrets-client-exposure", "vulnerable"), "--format", "json", "--no-write", "--fail-on", "none"],
      { stdout: stdout.stream, stderr: stderr.stream, env: {} },
    );
    expect(code).toBe(0);
    const body = stdout.text();
    expect(body.trim().startsWith("{")).toBe(true);
    expect(body).not.toContain("ONLY SCAN PROJECTS YOU OWN");
    expect(body).not.toMatch(/Ondelan Scan v/);
    const parsed = JSON.parse(body) as { $schema: string; findings: unknown[] };
    expect(parsed.$schema).toBe(REPORT_SCHEMA_ID);
    expect(Array.isArray(parsed.findings)).toBe(true);
    expect(parsed.findings.length).toBeGreaterThan(0);
    expect(stderr.text()).toMatch(/ONLY SCAN PROJECTS YOU OWN/);
  });

  it("emits SARIF 2.1.0 with ruleId on stdout", async () => {
    const stdout = mem();
    const stderr = mem();
    const code = await runCli(
      ["--path", fixture("secrets-client-exposure", "vulnerable"), "--format", "sarif", "--no-write", "--fail-on", "none"],
      { stdout: stdout.stream, stderr: stderr.stream, env: {} },
    );
    expect(code).toBe(0);
    const doc = JSON.parse(stdout.text()) as {
      version: string;
      $schema: string;
      runs: { results: { ruleId: string }[]; tool: { driver: { name: string } } }[];
    };
    expect(doc.version).toBe("2.1.0");
    expect(doc.$schema).toMatch(/sarif/i);
    expect(doc.$schema).toMatch(/2\.1\.0/);
    expect(doc.runs[0]?.tool.driver.name).toBe("ondelan-scan");
    expect(doc.runs[0]?.results.some((r) => r.ruleId === "secrets-client-exposure")).toBe(true);
  });

  it("renderSarif stays 2.1.0 after a scan", async () => {
    const result = await runScan(baseOpts(fixture("secrets-client-exposure", "vulnerable"), { noWrite: true }));
    const doc = JSON.parse(renderSarif(result.report)) as { version: string };
    expect(doc.version).toBe("2.1.0");
  });
});

describe("M6 --no-write", () => {
  it("does not write report files into --out", async () => {
    const out = mkdtempSync(join(tmpdir(), "m6-out-"));
    const result = await runScan(
      baseOpts(fixture("secrets-client-exposure", "vulnerable"), { out, noWrite: true, json: true, format: "json" }),
    );
    expect(result.filesWritten).toEqual([]);
    expect(readdirSync(out)).toEqual([]);
  });
});

describe("M6 --only / --skip / --exclude", () => {
  it("runs only the selected check ids", async () => {
    const result = await runScan(
      baseOpts(fixture("secrets-client-exposure", "vulnerable"), {
        only: ["secrets-client-exposure"],
        noWrite: true,
      }),
    );
    expect(result.report.checked).toEqual(["secrets-client-exposure"]);
    expect(result.report.findings.every((f) => f.checkId === "secrets-client-exposure")).toBe(true);
    expect(result.report.notChecked.some((n) => n.reason.includes("--only"))).toBe(true);
  });

  it("skips listed checks", async () => {
    const result = await runScan(
      baseOpts(fixture("secrets-client-exposure", "vulnerable"), {
        skip: ["secrets-client-exposure"],
        noWrite: true,
      }),
    );
    expect(result.report.checked.includes("secrets-client-exposure")).toBe(false);
    expect(result.report.findings.some((f) => f.checkId === "secrets-client-exposure")).toBe(false);
    expect(result.report.notChecked.some((n) => n.checkId === "secrets-client-exposure" && n.reason.includes("--skip"))).toBe(
      true,
    );
  });
});

describe("M6 inline ondelan-ignore requires a reason", () => {
  it("suppresses a finding only when the comment includes a reason", async () => {
    const dir = mkdtempSync(join(tmpdir(), "m6-ignore-"));
    mkdirSync(join(dir, "src"));
    writeFileSync(
      join(dir, "src", "App.tsx"),
      `"use client";\nconst stripe = "${FAKE_KEY}"; // ondelan-ignore secrets-client-exposure -- reason: fixture key, not a real secret\nexport default function App() { return <div>{stripe}</div>; }\n`,
    );
    const quiet = await runScan(baseOpts(dir, { only: ["secrets-client-exposure"], noWrite: true }));
    expect(quiet.report.findings.filter((f) => f.checkId === "secrets-client-exposure")).toEqual([]);

    const noisyDir = mkdtempSync(join(tmpdir(), "m6-ignore-bad-"));
    mkdirSync(join(noisyDir, "src"));
    writeFileSync(
      join(noisyDir, "src", "App.tsx"),
      `"use client";\nconst stripe = "${FAKE_KEY}"; // ondelan-ignore secrets-client-exposure\nexport default function App() { return <div>{stripe}</div>; }\n`,
    );
    const noisy = await runScan(baseOpts(noisyDir, { only: ["secrets-client-exposure"], noWrite: true }));
    expect(noisy.report.findings.some((f) => f.checkId === "secrets-client-exposure")).toBe(true);
  });
});

describe("M6 JSON schema, Action, pre-commit, MCP", () => {
  it("ships a JSON schema with required report fields", () => {
    const schemaPath = join(here, "../src/schema/ondelan-scan-report.schema.json");
    const schema = JSON.parse(readFileSync(schemaPath, "utf8")) as {
      required: string[];
      properties: Record<string, unknown>;
    };
    for (const key of ["generatedAt", "tool", "target", "findings", "checked", "notChecked", "summary"]) {
      expect(schema.required).toContain(key);
      expect(schema.properties[key]).toBeTruthy();
    }
  });

  it("pins setup-node by SHA in action.yml", () => {
    const yml = readFileSync(join(repoRoot, "action.yml"), "utf8");
    expect(yml).toMatch(/actions\/setup-node@[0-9a-f]{40}/);
    expect(yml).toContain("--no-write");
    expect(yml).toContain("--format");
    expect(yml).toContain("--fail-on");
    const runBlock = yml.split("run: |")[1]?.split("\n    - name:")[0] ?? "";
    expect(runBlock).toContain("$ONDELAN_PATH");
    expect(runBlock).not.toMatch(/\$\{\{\s*inputs\./);
  });

  it("declares a pre-commit hook that does not write files", () => {
    const yml = readFileSync(join(repoRoot, ".pre-commit-hooks.yaml"), "utf8");
    expect(yml).toMatch(/id:\s*ondelan-scan/);
    expect(yml).toContain("--no-write");
    expect(yml).toContain("--fail-on high");
  });

  it("MCP initialize and tools/list speak JSON-RPC 2.0", async () => {
    const lines: string[] = [];
    const orig = process.stdout.write.bind(process.stdout);
    process.stdout.write = ((chunk: string | Uint8Array) => {
      lines.push(String(chunk));
      return true;
    }) as typeof process.stdout.write;
    try {
      await handleMcp({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
      await handleMcp({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
    } finally {
      process.stdout.write = orig;
    }
    const init = JSON.parse(lines[0] ?? "{}") as { result: { protocolVersion: string } };
    const list = JSON.parse(lines[1] ?? "{}") as { result: { tools: { name: string }[] } };
    expect(init.result.protocolVersion).toBe("2024-11-05");
    expect(list.result.tools[0]?.name).toBe("ondelan_scan");
  });
});

describe("M6 parseArgs", () => {
  it("parses --format, --fail-on, --no-write, --only, --skip, --exclude", () => {
    const o = parseArgs(
      ["--format", "sarif", "--fail-on", "none", "--no-write", "--only", "a,b", "--skip", "c", "--exclude", "docs/**"],
      {},
    );
    expect(o.format).toBe("sarif");
    expect(o.failOn).toBe("none");
    expect(o.noWrite).toBe(true);
    expect(o.only).toEqual(["a", "b"]);
    expect(o.skip).toEqual(["c"]);
    expect(o.exclude).toEqual(["docs/**"]);
  });

  it("rejects unknown --format and --fail-on", () => {
    expect(() => parseArgs(["--format", "xml"], {})).toThrow(/--format must be terminal\|text\|json\|sarif\|md\|html\|prompt/);
    expect(() => parseArgs(["--fail-on", "urgent"], {})).toThrow(/--fail-on/);
  });
});
