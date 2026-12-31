// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { colorEnabled, formatDuration, hasAnsi } from "../src/color.js";
import { helpText, parseArgs } from "../src/parse-args.js";
import { htmlReporter } from "../src/reporters/html.js";
import { jsonReporter } from "../src/reporters/json.js";
import { markdownReporter } from "../src/reporters/markdown.js";
import { promptReporter } from "../src/reporters/prompt.js";
import { renderSarif } from "../src/reporters/sarif.js";
import { renderTerminal, terminalReporter } from "../src/reporters/terminal.js";
import { runCli } from "../src/run-cli.js";
import { runScan } from "../src/engine.js";
import type { ScanReport } from "../src/reporters/types.js";
import { baseOpts, fixture } from "./helpers.js";

const ANSI = new RegExp(`\\u001b\\[[0-9;]*[A-Za-z]`);
const CDN = /cdn\.|unpkg\.|jsdelivr|googleapis|gstatic|cloudflare|fontawesome|jsdelivr/i;
const REMOTE_ASSET = /<(?:link|script|img|iframe)\b[^>]*(?:src|href)\s*=\s*["']https?:/i;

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

function ttyMem() {
  let out = "";
  const stream = {
    isTTY: true,
    write(chunk: string | Uint8Array) {
      out += String(chunk);
      return true;
    },
  } as NodeJS.WritableStream & { isTTY: boolean };
  return { stream, text: () => out };
}

function emptyProject(): string {
  const dir = mkdtempSync(join(tmpdir(), "ondelan-report-"));
  writeFileSync(join(dir, "README.md"), "# app\n");
  return dir;
}

function fakeReport(overrides: Partial<ScanReport> = {}): ScanReport {
  return {
    generatedAt: "2026-01-01T00:00:00.000Z",
    tool: { name: "ondelan-scan", version: "0.1.0" },
    target: { path: "/tmp/app", db: false, active: false },
    findings: [
      {
        checkId: "secrets-client-exposure",
        title: "Stripe secret in client bundle",
        severity: "critical",
        category: "exposed-keys",
        evidence: "src/App.tsx:4",
        message: "A Stripe secret key is in a client file.",
        fix: "Move the key to a server-only module. (suggested, unreviewed)",
      },
      {
        checkId: "llm-rate-limit",
        title: "LLM route has no rate limit",
        severity: "high",
        category: "llm-spend",
        evidence: "app/api/chat/route.ts:12",
        message: "Anyone can hammer the model.",
        fix: "Add a per-user rate limit. (suggested, unreviewed)",
      },
      {
        checkId: "open-cors",
        title: "CORS allows any origin",
        severity: "medium",
        category: "cors",
        evidence: "src/server.ts:8",
        message: "origin * on an authenticated API.",
        fix: "Restrict Access-Control-Allow-Origin. (suggested, unreviewed)",
      },
      {
        checkId: "platform-advisory",
        title: "Checklist item",
        severity: "low",
        category: "checklist",
        evidence: "README.md:1",
        message: "Advisory only.",
        fix: "Read the note. (suggested, unreviewed)",
      },
    ],
    checked: ["secrets-client-exposure"],
    notChecked: [{ checkId: "live-db-rls", reason: "Pass --db" }],
    paidReview: [{ id: "s2", title: "Two-account IDOR", reason: "Human work" }],
    summary: { critical: 1, high: 1, medium: 1, low: 1, info: 0, total: 4 },
    notes: ["Only scan projects you own."],
    skipped: [],
    suppressed: [],
    stats: { files: 12, durationMs: 184 },
    ...overrides,
  };
}

describe("colorEnabled", () => {
  it("requires TTY unless FORCE_COLOR is set, and honors NO_COLOR / TERM=dumb / FORCE_COLOR=0", () => {
    expect(colorEnabled({}, true)).toBe(true);
    expect(colorEnabled({}, false)).toBe(false);
    expect(colorEnabled({ NO_COLOR: "1" }, true)).toBe(false);
    expect(colorEnabled({ NO_COLOR: "" }, true)).toBe(true);
    expect(colorEnabled({ TERM: "dumb" }, true)).toBe(false);
    expect(colorEnabled({ FORCE_COLOR: "0" }, true)).toBe(false);
    expect(colorEnabled({ FORCE_COLOR: "1" }, false)).toBe(true);
    expect(colorEnabled({ FORCE_COLOR: "1", TERM: "dumb" }, false)).toBe(true);
    expect(colorEnabled({ NO_COLOR: "1", FORCE_COLOR: "1" }, true)).toBe(false);
  });

  it("formatDuration stays human", () => {
    expect(formatDuration(0)).toBe("0ms");
    expect(formatDuration(184)).toBe("184ms");
    expect(formatDuration(1200)).toBe("1.2s");
    expect(formatDuration(12_000)).toBe("12s");
  });
});

describe("terminal reporter ANSI", () => {
  it("emits severity colors when color: true and never when color: false", () => {
    const report = fakeReport();
    const on = renderTerminal(report, { color: true });
    const off = renderTerminal(report, { color: false });
    expect(on).toMatch(ANSI);
    expect(hasAnsi(on)).toBe(true);
    expect(on).toContain("\x1b[1;31m");
    expect(on).toContain("\x1b[33m");
    expect(on).toContain("\x1b[36m");
    expect(on).toContain("\x1b[2m");
    expect(off).not.toMatch(ANSI);
    expect(hasAnsi(off)).toBe(false);
    expect(off).toMatch(/Findings: 4/);
    expect(off).toMatch(/12 files · 184ms/);
    expect(off).toContain("src/App.tsx:4");
    expect(off).toMatch(/Why it matters:/);
    expect(off).toMatch(/Fix:/);
    expect(off).not.toMatch(/is secure|is safe/i);
  });

  it("green clean summary never claims the app is secure", () => {
    const report = fakeReport({
      findings: [],
      summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
    });
    const on = renderTerminal(report, { color: true });
    expect(on).toContain("\x1b[32m");
    expect(on).toMatch(/No issues found by these checks/);
    expect(on).toMatch(/not a statement that the app is secure/);
    expect(on.toLowerCase()).not.toMatch(/your app is secure|is now secure|the app is safe/);
  });

  it("terminalReporter defaults to no color unless options.color is true", () => {
    const report = fakeReport();
    expect(hasAnsi(terminalReporter.render(report))).toBe(false);
    expect(hasAnsi(terminalReporter.render(report, { color: true }))).toBe(true);
  });
});

describe("machine formats never include ANSI", () => {
  it("json, sarif, md, html, and prompt have zero escape codes even for a colored-capable report", async () => {
    const result = await runScan(
      baseOpts(fixture("secrets-client-exposure", "vulnerable"), { noWrite: true, json: true }),
      { color: true },
    );
    expect(hasAnsi(result.terminal)).toBe(true);
    expect(hasAnsi(jsonReporter.render(result.report))).toBe(false);
    expect(hasAnsi(renderSarif(result.report))).toBe(false);
    expect(hasAnsi(markdownReporter.render(result.report))).toBe(false);
    expect(hasAnsi(htmlReporter.render(result.report))).toBe(false);
    expect(hasAnsi(promptReporter.render(result.report))).toBe(false);
  });

  it("runCli --format json|sarif|md|html|prompt emits no ANSI on stdout even on a TTY with FORCE_COLOR=1", async () => {
    const path = fixture("secrets-client-exposure", "vulnerable");
    for (const format of ["json", "sarif", "md", "html", "prompt"] as const) {
      const stdout = ttyMem();
      const stderr = mem();
      const code = await runCli(["--path", path, "--format", format, "--no-write", "--fail-on", "none"], {
        stdout: stdout.stream,
        stderr: stderr.stream,
        env: { FORCE_COLOR: "1" },
      });
      expect(code).toBe(0);
      expect(hasAnsi(stdout.text()), format).toBe(false);
      expect(stdout.text()).not.toMatch(ANSI);
    }
  });

  it("runCli default terminal colors on TTY and stays plain when NO_COLOR=1 or non-TTY", async () => {
    const path = fixture("secrets-client-exposure", "vulnerable");
    const colored = ttyMem();
    await runCli(["--path", path, "--no-write", "--fail-on", "none"], {
      stdout: colored.stream,
      stderr: mem().stream,
      env: {},
    });
    expect(hasAnsi(colored.text())).toBe(true);

    const noColor = ttyMem();
    await runCli(["--path", path, "--no-write", "--fail-on", "none"], {
      stdout: noColor.stream,
      stderr: mem().stream,
      env: { NO_COLOR: "1" },
    });
    expect(hasAnsi(noColor.text())).toBe(false);

    const piped = mem();
    await runCli(["--path", path, "--no-write", "--fail-on", "none"], {
      stdout: piped.stream,
      stderr: mem().stream,
      env: {},
    });
    expect(hasAnsi(piped.text())).toBe(false);

    const forced = mem();
    await runCli(["--path", path, "--no-write", "--fail-on", "none"], {
      stdout: forced.stream,
      stderr: mem().stream,
      env: { FORCE_COLOR: "1" },
    });
    expect(hasAnsi(forced.text())).toBe(true);

    const dumb = ttyMem();
    await runCli(["--path", path, "--no-write", "--fail-on", "none"], {
      stdout: dumb.stream,
      stderr: mem().stream,
      env: { TERM: "dumb" },
    });
    expect(hasAnsi(dumb.text())).toBe(false);
  });
});

describe("HTML report file", () => {
  it("writes a self-contained HTML report under <project>/.ondelan/ and prints the path", async () => {
    const project = mkdtempSync(join(tmpdir(), "ondelan-html-proj-"));
    mkdirSync(join(project, "src"));
    writeFileSync(
      join(project, "src", "App.tsx"),
      `"use client";\nexport const k = "sk_test_FAKE${"0".repeat(32)}";\n`,
    );
    const stdout = mem();
    const stderr = mem();
    const code = await runCli(["--path", project, "--fail-on", "none"], {
      stdout: stdout.stream,
      stderr: stderr.stream,
      env: {},
    });
    expect(code).toBe(0);
    const htmlPath = join(project, ".ondelan", "ondelan-scan-report.html");
    expect(existsSync(htmlPath)).toBe(true);
    expect(stderr.text()).toContain(`Report saved: ${htmlPath}  (open in browser; pass --no-write to skip)`);
    const html = readFileSync(htmlPath, "utf8");
    expect(html).toMatch(/<div class="counts">/);
    expect(html).toMatch(/class="badge sev"/);
    expect(html).toMatch(/<details class="finding/);
    expect(html).toMatch(/id="sev-all"/);
    expect(html).not.toMatch(CDN);
    expect(html).not.toMatch(REMOTE_ASSET);
    expect(html).not.toMatch(/is now secure|your app is secure|your app is safe/i);
    expect(html).not.toContain("FAKE000000");
  });

  it("HTML reporter itself is offline (no CDN / remote assets) and filterable", () => {
    const html = htmlReporter.render(fakeReport());
    expect(html).not.toMatch(CDN);
    expect(html).not.toMatch(REMOTE_ASSET);
    expect(html).toContain('id="sev-critical"');
    expect(html).toContain("<details");
    expect(html).toContain("Filter by severity");
    expect(html).toMatch(/12 files · 184ms/);
    expect(html).toMatch(/<span class="badge sev">critical<\/span>/);
  });

  it("--no-write and --no-report skip file creation", async () => {
    for (const flag of ["--no-write", "--no-report"] as const) {
      const project = emptyProject();
      const stderr = mem();
      const code = await runCli(["--path", project, flag, "--fail-on", "none"], {
        stdout: mem().stream,
        stderr: stderr.stream,
        env: {},
      });
      expect(code).toBe(0);
      expect(existsSync(join(project, ".ondelan"))).toBe(false);
      expect(stderr.text()).toMatch(/No report files written \(--no-write\)/);
    }
  });

  it("piped --format json|sarif does not scatter report files; --out still writes", async () => {
    const jsonProj = emptyProject();
    await runCli(["--path", jsonProj, "--format", "json", "--fail-on", "none"], {
      stdout: mem().stream,
      stderr: mem().stream,
      env: {},
    });
    expect(existsSync(join(jsonProj, ".ondelan"))).toBe(false);

    const sarifProj = emptyProject();
    await runCli(["--path", sarifProj, "--format", "sarif", "--fail-on", "none"], {
      stdout: mem().stream,
      stderr: mem().stream,
      env: {},
    });
    expect(existsSync(join(sarifProj, ".ondelan"))).toBe(false);

    const withOut = emptyProject();
    const out = mkdtempSync(join(tmpdir(), "ondelan-out-explicit-"));
    await runCli(["--path", withOut, "--format", "json", "--out", out, "--fail-on", "none"], {
      stdout: mem().stream,
      stderr: mem().stream,
      env: {},
    });
    expect(readdirSync(out).some((f) => f.endsWith(".html"))).toBe(true);
  });
});

describe("--no-report alias", () => {
  it("parseArgs treats --no-report like --no-write", () => {
    expect(parseArgs(["--no-report"], {}).noWrite).toBe(true);
    expect(parseArgs(["--no-write"], {}).noWrite).toBe(true);
    expect(helpText()).toMatch(/--no-report/);
  });
});

describe("runScan stats", () => {
  it("records file count and duration", async () => {
    const dir = emptyProject();
    mkdirSync(join(dir, "src"));
    writeFileSync(join(dir, "src", "a.ts"), "export const n = 1;\n");
    const result = await runScan(baseOpts(dir, { noWrite: true }));
    expect(result.report.stats?.files).toBeGreaterThan(0);
    expect(result.report.stats?.durationMs).toBeGreaterThanOrEqual(0);
    expect(result.terminal).toMatch(/\d+ files? · /);
  });
});
