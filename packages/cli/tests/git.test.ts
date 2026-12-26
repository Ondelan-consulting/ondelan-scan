import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { describe, expect, it } from "vitest";
import {
  GIT_DEFAULT_MAX_BUFFER,
  GIT_GREP_MAX_BUFFER,
  GIT_GREP_TIMEOUT_MS,
  GIT_READ_TIMEOUT_MS,
  gitChildEnv,
  gitIo,
  gitSpawnOptions,
  hardenGitArgs,
  runGit,
} from "../src/git.js";
import { runScan } from "../src/engine.js";
import { baseOpts } from "./helpers.js";

function gitInit(dir: string) {
  spawnSync("git", ["init"], { cwd: dir });
  spawnSync("git", ["config", "user.email", "dev@example.com"], { cwd: dir });
  spawnSync("git", ["config", "user.name", "Dev"], { cwd: dir });
}

describe("hardened git runner", () => {
  it("strips secret env vars and keeps the allowlist plus git lockdown vars", () => {
    const env = gitChildEnv({
      PATH: "/usr/bin",
      HOME: "/home/dev",
      USERPROFILE: "C:\\Users\\dev",
      SystemRoot: "C:\\Windows",
      TMPDIR: "/tmp",
      TEMP: "/tmp",
      TMP: "/tmp",
      LANG: "C",
      LC_ALL: "C",
      STRIPE_SECRET_KEY: "sk_live_should_not_leak",
      SUPABASE_SERVICE_ROLE_KEY: "eyJhbGciOiJIUzI1NiJ9.payload.sig",
      GITHUB_TOKEN: "ghp_should_not_leak",
      AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG",
      GIT_DIR: "/tmp/evil.git",
      GIT_CONFIG_PARAMETERS: "core.fsmonitor=evil",
    });
    expect(env.PATH).toBe("/usr/bin");
    expect(env.HOME).toBe("/home/dev");
    expect(env.GIT_CONFIG_NOSYSTEM).toBe("1");
    expect(env.GIT_TERMINAL_PROMPT).toBe("0");
    expect(env.GIT_OPTIONAL_LOCKS).toBe("0");
    expect(env.STRIPE_SECRET_KEY).toBeUndefined();
    expect(env.SUPABASE_SERVICE_ROLE_KEY).toBeUndefined();
    expect(env.GITHUB_TOKEN).toBeUndefined();
    expect(env.AWS_SECRET_ACCESS_KEY).toBeUndefined();
    expect(env.GIT_DIR).toBeUndefined();
    expect(env.GIT_CONFIG_PARAMETERS).toBeUndefined();
  });

  it("disables core.fsmonitor and core.hooksPath; read-only also blocks protocol.file", () => {
    const readArgs = hardenGitArgs(["ls-files", "--", ".env"], "read");
    expect(readArgs).toEqual([
      "-c",
      "core.fsmonitor=false",
      "-c",
      "core.hooksPath=/dev/null",
      "-c",
      "protocol.file.allow=never",
      "ls-files",
      "--",
      ".env",
    ]);
    const writeArgs = hardenGitArgs(["add", "--", "ondelan-scan-patches"], "write");
    expect(writeArgs[0]).toBe("-c");
    expect(writeArgs).toContain("core.fsmonitor=false");
    expect(writeArgs.join(" ")).toMatch(/core\.hooksPath=\/dev\/null/);
    expect(writeArgs).toContain("commit.gpgsign=false");
    expect(writeArgs).not.toContain("protocol.file.allow=never");
    expect(writeArgs).toContain("--");
  });

  it("passes shell: false, timeout, and maxBuffer to spawnSync", () => {
    const opts = gitSpawnOptions({
      cwd: "/tmp",
      timeout: GIT_READ_TIMEOUT_MS,
      maxBuffer: GIT_DEFAULT_MAX_BUFFER,
    });
    expect(opts.shell).toBe(false);
    expect(opts.timeout).toBe(15_000);
    expect(opts.maxBuffer).toBe(4_000_000);
    expect(opts.env?.STRIPE_SECRET_KEY).toBeUndefined();
    expect(opts.env?.GIT_CONFIG_NOSYSTEM).toBe("1");
  });

  it("runGit uses the hardened spawn options including stripped secrets", () => {
    const orig = gitIo.spawnSync;
    const calls: { args: readonly string[]; options: Record<string, unknown> }[] = [];
    gitIo.spawnSync = ((command, args, options) => {
      calls.push({ args, options: options as Record<string, unknown> });
      return orig(command, args, options);
    }) as typeof orig;
    const prev = process.env.STRIPE_SECRET_KEY;
    process.env.STRIPE_SECRET_KEY = "sk_live_injected";
    process.env.GITHUB_TOKEN = "ghp_injected";
    try {
      runGit(["rev-parse", "--is-inside-work-tree"], { cwd: process.cwd(), kind: "read" });
      runGit(["grep", "-I", "-n", "-E", "sk_test_", "HEAD"], { cwd: process.cwd(), kind: "grep" });
    } finally {
      gitIo.spawnSync = orig;
      if (prev === undefined) delete process.env.STRIPE_SECRET_KEY;
      else process.env.STRIPE_SECRET_KEY = prev;
      delete process.env.GITHUB_TOKEN;
    }
    expect(calls.length).toBe(2);
    const readCall = calls[0];
    const grepCall = calls[1];
    expect(readCall?.options.shell).toBe(false);
    expect(readCall?.options.timeout).toBe(GIT_READ_TIMEOUT_MS);
    expect(readCall?.options.maxBuffer).toBe(GIT_DEFAULT_MAX_BUFFER);
    const env = readCall?.options.env as NodeJS.ProcessEnv;
    expect(env.STRIPE_SECRET_KEY).toBeUndefined();
    expect(env.GITHUB_TOKEN).toBeUndefined();
    expect(env.GIT_CONFIG_NOSYSTEM).toBe("1");
    expect(readCall?.args).toContain("core.fsmonitor=false");
    expect(readCall?.args.join(" ")).toMatch(/core\.hooksPath=\/dev\/null/);
    expect(grepCall?.options.timeout).toBe(GIT_GREP_TIMEOUT_MS);
    expect(grepCall?.options.maxBuffer).toBe(GIT_GREP_MAX_BUFFER);
    expect(grepCall?.options.shell).toBe(false);
    expect(grepCall?.args).toContain("color.ui=never");
    expect(grepCall?.args).toContain("color.grep=never");
  });
});

describe("agent-committed-secrets batched git", () => {
  it("uses a bounded number of git processes for many agent/env files", async () => {
    const dir = mkdtempSync(join(tmpdir(), "agent-batch-"));
    mkdirSync(join(dir, ".claude"), { recursive: true });
    mkdirSync(join(dir, ".cursor"), { recursive: true });
    gitInit(dir);
    const key = "sk_test_FAKEBATCH00000000000000000000";
    const files = [
      ".env",
      ".env.local",
      ".env.production",
      ".env.development",
      ".claude/settings.local.json",
      ".claude/settings.json",
      ".cursor/mcp.json",
      ".cursor/settings.json",
    ];
    for (const rel of files) {
      writeFileSync(join(dir, rel), rel.endsWith(".json") ? JSON.stringify({ env: { KEY: key } }) : `KEY=${key}\n`);
    }
    spawnSync("git", ["add", "-A"], { cwd: dir });
    spawnSync("git", ["commit", "-m", "secrets"], { cwd: dir });

    const orig = gitIo.spawnSync;
    const gitCalls: string[][] = [];
    gitIo.spawnSync = ((command, args, options) => {
      if (command === "git") gitCalls.push([...(args as string[])]);
      return orig(command, args, options);
    }) as typeof orig;
    try {
      const result = await runScan(baseOpts(dir, { only: ["agent-committed-secrets"] }));
      expect(result.report.findings.some((f) => f.checkId === "agent-committed-secrets")).toBe(true);
    } finally {
      gitIo.spawnSync = orig;
    }

    const lsFiles = gitCalls.filter((a) => a.includes("ls-files"));
    const checkIgnore = gitCalls.filter((a) => a.includes("check-ignore"));
    const revParse = gitCalls.filter((a) => a.includes("rev-parse"));
    expect(lsFiles.length).toBe(1);
    expect(checkIgnore.length).toBe(1);
    expect(revParse.length).toBe(1);
    expect(gitCalls.length).toBeLessThanOrEqual(3);
    expect(gitCalls.length).toBeLessThan(files.length);
    expect(lsFiles[0]).toContain("--");
    expect(checkIgnore[0]).toContain("--stdin");
    const perFile = 4 * files.length;
    expect(gitCalls.length).toBeLessThan(perFile);
  });
});
