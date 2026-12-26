// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parseArgs } from "../src/parse-args.js";
import { runScan } from "../src/engine.js";
import { indexProject } from "../src/walk.js";
import { assertSafeInitDest, initAgentFiles, InitJailError } from "../src/init-agent.js";
import { runCli } from "../src/run-cli.js";
import { markdownReporter } from "../src/reporters/markdown.js";
import { htmlReporter } from "../src/reporters/html.js";
import { jsonReporter } from "../src/reporters/json.js";
import { renderSarif } from "../src/reporters/sarif.js";
import { renderFixPrompt } from "../src/reporters/prompt.js";
import { baseOpts } from "./helpers.js";

function tmp(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function mem() {
  let out = "";
  let err = "";
  const stdout = { write(c: string | Uint8Array) { out += String(c); return true; } } as NodeJS.WritableStream;
  const stderr = { write(c: string | Uint8Array) { err += String(c); return true; } } as NodeJS.WritableStream;
  return { stdout, stderr, text: () => out, errText: () => err };
}

describe("R7b walk caps", () => {
  it("parses --max-files, --max-bytes, --max-file-bytes", () => {
    const o = parseArgs(["--max-files", "12", "--max-bytes", "4096", "--max-file-bytes", "128"], {});
    expect(o.maxFiles).toBe(12);
    expect(o.maxBytes).toBe(4096);
    expect(o.maxFileBytes).toBe(128);
    expect(parseArgs([], {}).maxFiles).toBe(8000);
    expect(parseArgs([], {}).maxBytes).toBe(50 * 1024 * 1024);
    expect(parseArgs([], {}).maxFileBytes).toBe(2 * 1024 * 1024);
    expect(() => parseArgs(["--max-files", "0"], {})).toThrow(/positive integer/);
  });

  it("synthetic large tree: --max-files truncates and every format notes it", async () => {
    const dir = tmp("r7b-files-");
    for (let i = 0; i < 30; i++) {
      writeFileSync(join(dir, `f${String(i).padStart(2, "0")}.ts`), `export const n${i} = ${i};\n`);
    }
    mkdirSync(join(dir, "node_modules", "pkg"), { recursive: true });
    for (let i = 0; i < 40; i++) {
      writeFileSync(join(dir, "node_modules", "pkg", `skip${i}.js`), `module.exports = ${i};\n`);
    }
    mkdirSync(join(dir, ".git"));
    writeFileSync(join(dir, ".git", "config"), "[core]\n");

    const indexed = await indexProject(dir, { maxFiles: 5 });
    expect(indexed.files.length).toBe(5);
    expect(indexed.truncated).toMatch(/^Scan truncated: reached --max-files \(5\)/);
    expect(indexed.files.every((f) => !f.relPath.includes("node_modules"))).toBe(true);
    expect(indexed.files.every((f) => !f.relPath.includes(".git"))).toBe(true);

    const result = await runScan(baseOpts(dir, { maxFiles: 5, noWrite: true, format: "json" }));
    expect(result.report.notes.some((n) => /^Scan truncated/.test(n))).toBe(true);
    expect(result.terminal).toMatch(/Scan truncated/);
    expect(result.stdout).toMatch(/Scan truncated/);
    expect(markdownReporter.render(result.report)).toMatch(/Scan truncated/);
    expect(htmlReporter.render(result.report)).toMatch(/Scan truncated/);
    expect(jsonReporter.render(result.report)).toMatch(/Scan truncated/);
    expect(renderSarif(result.report)).toMatch(/Scan truncated/);
  });

  it("synthetic large tree: --max-bytes truncates; --max-file-bytes skips one file", async () => {
    const dir = tmp("r7b-bytes-");
    writeFileSync(join(dir, "tiny.ts"), "export const a = 1;\n");
    writeFileSync(join(dir, "huge.ts"), `${"x".repeat(400)}\n`);
    writeFileSync(join(dir, "mid.ts"), `${"y".repeat(80)}\n`);

    const perFile = await indexProject(dir, { maxFileBytes: 50 });
    expect(perFile.files.every((f) => f.relPath !== "huge.ts")).toBe(true);
    expect(perFile.skipped.some((s) => s.relPath === "huge.ts" && /too large/.test(s.reason))).toBe(true);
    expect(perFile.truncated).toBeUndefined();

    const total = await indexProject(dir, { maxBytes: 40, maxFileBytes: 10_000 });
    expect(total.truncated).toMatch(/^Scan truncated: reached --max-bytes \(40\)/);
    expect(total.files.length).toBeLessThan(3);
  });
});

describe("R7b --format prompt includes suppressed with reasons", () => {
  it("lists suppressed findings the same way the CLI does", async () => {
    const dir = tmp("r7b-sup-");
    mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
    writeFileSync(
      join(dir, "supabase/migrations/001_messages.sql"),
      `CREATE TABLE public.messages (id uuid PRIMARY KEY, body text); -- ondelan-ignore supabase-migration-rls -- reason: fixture table, not production\n`,
    );
    writeFileSync(
      join(dir, "supabase/migrations/002_profiles.sql"),
      `CREATE TABLE public.profiles (id uuid PRIMARY KEY, user_id uuid);\n`,
    );
    const result = await runScan(
      baseOpts(dir, { format: "prompt", noWrite: true, only: ["supabase-migration-rls"] }),
    );
    expect(result.report.suppressed.length).toBeGreaterThan(0);
    const prompt = result.stdout;
    expect(prompt).toBe(renderFixPrompt(result.report));
    expect(prompt).toMatch(/Suppressed findings/);
    expect(prompt).toMatch(/supabase-migration-rls/);
    expect(prompt).toMatch(/fixture table/);
    expect(prompt).toMatch(/inSource/);
  });
});

describe("R7b init --agent jail", () => {
  it("never overwrites, refuses a symlinked directory, refuses a symlinked file, refuses outside root", async () => {
    const root = tmp("r7b-init-");
    const first = initAgentFiles({ root, agent: "cursor", dryRun: false });
    const expected = first.written.length;
    expect(expected).toBeGreaterThanOrEqual(3);
    writeFileSync(join(root, "AGENTS.md"), "# keep\n");
    const second = initAgentFiles({ root, agent: "cursor", dryRun: false });
    expect(second.written.length).toBe(0);
    expect(second.skipped.length).toBe(expected);

    const dirRoot = tmp("r7b-init-dirlink-");
    const outside = tmp("r7b-init-out-");
    symlinkSync(outside, join(dirRoot, ".cursor"));
    expect(() => initAgentFiles({ root: dirRoot, agent: "cursor", dryRun: false })).toThrow(InitJailError);
    expect(() => initAgentFiles({ root: dirRoot, agent: "cursor", dryRun: false })).toThrow(/symlink/);

    const fileRoot = tmp("r7b-init-filelink-");
    const target = join(outside, "AGENTS.md");
    writeFileSync(target, "# outside\n");
    symlinkSync(target, join(fileRoot, "AGENTS.md"));
    expect(() => initAgentFiles({ root: fileRoot, agent: "cursor", dryRun: false })).toThrow(/symlink/);

    const io = mem();
    const code = await runCli(["init", "--agent", "cursor", "--path", dirRoot], {
      stdout: io.stdout,
      stderr: io.stderr,
    });
    expect(code).toBe(2);
    expect(io.errText()).toMatch(/symlink/);

    expect(() => assertSafeInitDest(root, "../outside.md")).toThrow(/outside the project root/);
  });
});
