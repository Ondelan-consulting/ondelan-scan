// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { AGENT_KINDS, filesForAgent, initAgentFiles } from "../src/init-agent.js";
import { parseArgs } from "../src/parse-args.js";
import { runCli } from "../src/run-cli.js";

function mem() {
  let out = "";
  let err = "";
  const stdout = { write(c: string | Uint8Array) { out += String(c); return true; } } as NodeJS.WritableStream;
  const stderr = { write(c: string | Uint8Array) { err += String(c); return true; } } as NodeJS.WritableStream;
  return { stdout, stderr, text: () => out, errText: () => err };
}

function tmp(): string {
  return mkdtempSync(join(tmpdir(), "ondelan-init-"));
}

describe("init --agent", () => {
  it("parses the init subcommand, --agent, and --dry-run", () => {
    const o = parseArgs(["init", "--agent", "cursor", "--dry-run", "--path", "/tmp/app"], {});
    expect(o.init).toBe(true);
    expect(o.agent).toBe("cursor");
    expect(o.dryRun).toBe(true);
    expect(o.path).toBe("/tmp/app");
  });

  it("rejects unknown --agent", () => {
    expect(() => parseArgs(["init", "--agent", "windsurf"], {})).toThrow(/--agent/);
  });

  it("lists files for every agent kind including all", () => {
    for (const kind of AGENT_KINDS) {
      const files = filesForAgent(kind);
      expect(files.length).toBeGreaterThan(0);
      expect(files.some((f) => f.relativePath === "AGENTS.md")).toBe(true);
    }
    const allPaths = filesForAgent("all").map((f) => f.relativePath);
    expect(allPaths).toContain(".cursor/mcp.json");
    expect(allPaths).toContain(".cursor/rules/ondelan-scan.mdc");
    expect(allPaths).toContain("CLAUDE.md");
    expect(allPaths).toContain(".mcp.json");
    expect(allPaths).toContain(".github/copilot-instructions.md");
    expect(allPaths).toContain(".vscode/mcp.json");
    expect(allPaths).toContain(".codex/config.toml");
    expect(allPaths).toContain("GEMINI.md");
    expect(allPaths).toContain(".gemini/settings.json");
    expect(allPaths.some((p) => p.startsWith(".cursor/skills/") && p.endsWith("/SKILL.md"))).toBe(true);
    expect(allPaths.some((p) => p.startsWith(".claude/skills/") && p.endsWith("/SKILL.md"))).toBe(true);
    expect(new Set(allPaths).size).toBe(allPaths.length);
  });

  it("writes missing files and never overwrites", () => {
    const root = tmp();
    const expected = filesForAgent("cursor");
    const first = initAgentFiles({ root, agent: "cursor", dryRun: false });
    expect(first.written.length).toBe(expected.length);
    expect(first.skipped.length).toBe(0);
    for (const p of first.written) expect(existsSync(p)).toBe(true);
    writeFileSync(join(root, "AGENTS.md"), "# keep me\n", "utf8");
    const second = initAgentFiles({ root, agent: "cursor", dryRun: false });
    expect(second.written.length).toBe(0);
    expect(second.skipped.length).toBe(expected.length);
    expect(readFileSync(join(root, "AGENTS.md"), "utf8")).toBe("# keep me\n");
  });

  it("dry-run prints paths and creates nothing", async () => {
    const root = tmp();
    mkdirSync(root, { recursive: true });
    const io = mem();
    const code = await runCli(["init", "--agent", "all", "--dry-run", "--path", root], {
      stdout: io.stdout,
      stderr: io.stderr,
    });
    expect(code).toBe(0);
    expect(io.text()).toMatch(/Dry run/);
    expect(io.text()).toMatch(/AGENTS.md/);
    expect(existsSync(join(root, "AGENTS.md"))).toBe(false);
    expect(existsSync(join(root, ".cursor/mcp.json"))).toBe(false);
  });

  it("runCli init writes every path and requires --agent", async () => {
    const root = tmp();
    const missing = mem();
    expect(await runCli(["init", "--path", root], { stdout: missing.stdout, stderr: missing.stderr })).toBe(2);
    expect(missing.errText()).toMatch(/--agent/);

    const io = mem();
    const code = await runCli(["init", "--agent", "copilot", "--path", root], {
      stdout: io.stdout,
      stderr: io.stderr,
    });
    expect(code).toBe(0);
    expect(io.text()).toMatch(/Wrote:/);
    expect(existsSync(join(root, ".vscode/mcp.json"))).toBe(true);
    expect(existsSync(join(root, ".mcp.json"))).toBe(true);
    expect(existsSync(join(root, ".github/copilot-instructions.md"))).toBe(true);
    expect(readFileSync(join(root, ".mcp.json"), "utf8")).toMatch(/ondelan-scan-mcp/);
    expect(readFileSync(join(root, ".vscode/mcp.json"), "utf8")).toMatch(/"servers"/);
  });
});
