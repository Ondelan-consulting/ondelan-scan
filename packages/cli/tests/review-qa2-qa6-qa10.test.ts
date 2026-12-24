import { chmodSync, mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { indexProject, ScanPathError } from "../src/walk.js";
import { net } from "../src/net.js";
import { runScan } from "../src/engine.js";
import { baseOpts } from "./helpers.js";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("QA2 bad --path must fail closed", () => {
  it("QA2: ScanPathError is the fail-closed exit 2 signal", () => {
    expect(new ScanPathError("x").exitCode).toBe(2);
  });

  it("QA2: missing path throws ScanPathError (exit 2), not a clean report", async () => {
    const missing = join(tmpdir(), `ondelan-missing-${Date.now()}`);
    await expect(runScan(baseOpts(missing))).rejects.toBeInstanceOf(ScanPathError);
    await expect(runScan(baseOpts(missing))).rejects.toThrow(/not found/);
  });

  it("QA2: a file used as --path throws, not 'No issues found'", async () => {
    const dir = mkdtempSync(join(tmpdir(), "qa2-file-"));
    const file = join(dir, "README.md");
    writeFileSync(file, "# not a dir\n");
    await expect(runScan(baseOpts(file))).rejects.toThrow(/not a directory/);
  });

  it("QA2: chmod 000 project dir throws not readable (skip if running as root)", async () => {
    if (typeof process.getuid === "function" && process.getuid() === 0) return;
    const dir = mkdtempSync(join(tmpdir(), "qa2-chmod-"));
    writeFileSync(join(dir, "README.md"), "# x\n");
    chmodSync(dir, 0);
    try {
      await expect(runScan(baseOpts(dir))).rejects.toThrow(/not readable/);
    } finally {
      chmodSync(dir, 0o700);
    }
  });

  it("QA2: unreadable files inside a project are skipped, not silent", async () => {
    if (typeof process.getuid === "function" && process.getuid() === 0) return;
    const dir = mkdtempSync(join(tmpdir(), "qa2-inner-"));
    writeFileSync(join(dir, "README.md"), "# ok\n");
    const secret = join(dir, "hidden.ts");
    writeFileSync(secret, "export const x = 1;\n");
    chmodSync(secret, 0);
    try {
      const result = await runScan(baseOpts(dir, { verbose: true }));
      expect(result.report.skipped.some((s) => s.relPath.includes("hidden.ts") && /unreadable/.test(s.reason))).toBe(
        true,
      );
      expect(result.terminal).toMatch(/Skipped paths:/);
    } finally {
      chmodSync(secret, 0o644);
    }
  });
});

describe("QA6 symlink dirs", () => {
  it("QA6: follows in-root symlinks and reports escaping or cyclic ones as skipped", async () => {
    const dir = mkdtempSync(join(tmpdir(), "qa6-"));
    mkdirSync(join(dir, "inner"));
    writeFileSync(join(dir, "inner", "app.ts"), "export const n = 1;\n");
    symlinkSync(join(dir, "inner"), join(dir, "alias"));
    symlinkSync(dir, join(dir, "loop"));
    const outside = mkdtempSync(join(tmpdir(), "qa6-out-"));
    writeFileSync(join(outside, "leak.ts"), "export const leak = 1;\n");
    symlinkSync(outside, join(dir, "escape"));

    const indexed = await indexProject(dir);
    expect(indexed.files.some((f) => f.content.includes("export const n = 1"))).toBe(true);
    expect(indexed.files.every((f) => !f.relPath.includes("leak.ts"))).toBe(true);

    const result = await runScan(baseOpts(dir, { verbose: true }));
    const rels = result.report.skipped.map((s) => `${s.relPath}:${s.reason}`);
    expect(rels.some((r) => r.includes("loop") && /cycle/.test(r))).toBe(true);
    expect(rels.some((r) => r.includes("escape") && /escapes/.test(r))).toBe(true);
    expect(result.report.findings.every((f) => !/leak\.ts/.test(f.evidence))).toBe(true);
  });
});

describe("QA10 --online when the registry is unreachable", () => {
  it("QA10: reports skipped (network unavailable), not a clean registry pass", async () => {
    const dir = mkdtempSync(join(tmpdir(), "qa10-"));
    writeFileSync(
      join(dir, "package.json"),
      JSON.stringify({ name: "app", dependencies: { "definitely-not-a-real-pkg-xyz": "1.0.0" } }),
    );
    vi.spyOn(net, "fetch").mockRejectedValue(new Error("ECONNREFUSED"));
    const result = await runScan(baseOpts(dir, { online: true }));
    expect(
      result.report.notChecked.some(
        (n) => n.checkId === "slopsquat-packages:registry" && /skipped \(network unavailable\)/.test(n.reason),
      ),
    ).toBe(true);
    expect(result.report.notChecked.find((n) => n.checkId === "slopsquat-packages:registry")?.reason).not.toMatch(
      /Pass --online/,
    );
  });
});
