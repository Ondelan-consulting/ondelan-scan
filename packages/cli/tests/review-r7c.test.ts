// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { mkdtempSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { AGENTS_SECTION, initAgentFiles } from "../src/init-agent.js";
import { runScan } from "../src/engine.js";
import { renderFixPrompt } from "../src/reporters/prompt.js";
import { runCli } from "../src/run-cli.js";
import { baseOpts } from "./helpers.js";

const here = fileURLToPath(new URL(".", import.meta.url));
const repoRoot = resolve(here, "../../..");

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

function readJson(rel: string): Record<string, unknown> {
  return JSON.parse(readFileSync(join(repoRoot, rel), "utf8")) as Record<string, unknown>;
}

describe("R7c version fields match", () => {
  it("cli, mcp, server.json, plugin.json, and marketplace versions are the same", () => {
    const cli = readJson("packages/cli/package.json").version;
    const mcp = readJson("packages/mcp/package.json").version;
    const server = readJson("distribution/mcp-registry/server.json");
    const plugin = readJson("distribution/claude-code/plugin/.claude-plugin/plugin.json").version;
    const marketplace = readJson("distribution/claude-code/.claude-plugin/marketplace.json");
    const plugins = marketplace.plugins as { version?: string }[];
    const serverPkg = (server.packages as { version?: string }[])[0];
    expect(typeof cli).toBe("string");
    expect(cli).toMatch(/^\d+\.\d+\.\d+$/);
    expect(mcp).toBe(cli);
    expect(server.version).toBe(cli);
    expect(serverPkg?.version).toBe(cli);
    expect(plugin).toBe(cli);
    expect(plugins[0]?.version).toBe(cli);
  });
});

describe("R7c init AGENTS.md from-source note", () => {
  it("generated AGENTS.md says ondelan-scan is on npm and ondelan-scan-mcp is from-source", () => {
    expect(AGENTS_SECTION).toMatch(/`ondelan-scan` is on npm/);
    expect(AGENTS_SECTION).toMatch(/`ondelan-scan-mcp` is not yet on npm/i);
    expect(AGENTS_SECTION).toMatch(/use from source/i);
    expect(AGENTS_SECTION).not.toContain("node packages/cli/dist/cli.js");
    expect(AGENTS_SECTION).toContain("node packages/mcp/dist/index.js");
    const dir = tmp("r7c-agents-");
    initAgentFiles({ root: dir, agent: "cursor", dryRun: false });
    const written = readFileSync(join(dir, "AGENTS.md"), "utf8");
    expect(written).toMatch(/`ondelan-scan` is on npm/);
    expect(written).toMatch(/`ondelan-scan-mcp` is not yet on npm/i);
    expect(written).toMatch(/use from source/i);
    expect(written).toContain("node packages/mcp/dist/index.js");
  });
});

describe("R7c dangling symlink init", () => {
  it("refuses a dangling dest symlink with exit 2 and no raw EEXIST/errno/stack", async () => {
    const root = tmp("r7c-dangle-");
    symlinkSync(join(root, "does-not-exist-agents"), join(root, "AGENTS.md"));
    const io = mem();
    const code = await runCli(["init", "--agent", "cursor", "--path", root], {
      stdout: io.stdout,
      stderr: io.stderr,
    });
    expect(code).toBe(2);
    const err = io.errText();
    expect(err).toMatch(/refuse|symlink/i);
    expect(err).not.toMatch(/EEXIST/);
    expect(err).not.toMatch(/errno/i);
    expect(err).not.toMatch(/^\s+at\s+\S+/m);
    expect(() => initAgentFiles({ root, agent: "cursor", dryRun: false })).toThrow(/symlink|existing path/i);
  });
});

describe("R7c --format prompt includes Scan truncated", () => {
  it("emits the Scan truncated note when a walk cap is hit", async () => {
    const dir = tmp("r7c-prompt-trunc-");
    for (let i = 0; i < 20; i++) {
      writeFileSync(join(dir, `f${i}.ts`), `export const n${i} = ${i};\n`);
    }
    const result = await runScan(baseOpts(dir, { maxFiles: 3, noWrite: true, format: "prompt" }));
    expect(result.report.notes.some((n) => /^Scan truncated/.test(n))).toBe(true);
    expect(result.stdout).toMatch(/Scan truncated/);
    expect(renderFixPrompt(result.report)).toMatch(/Scan truncated/);
  });
});
