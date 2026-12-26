// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { spawnSync, type SpawnSyncOptions, type SpawnSyncReturns } from "node:child_process";
import { resolve } from "node:path";

export const GIT_READ_TIMEOUT_MS = 15_000;
export const GIT_GREP_TIMEOUT_MS = 30_000;
export const GIT_DEFAULT_MAX_BUFFER = 4_000_000;
export const GIT_GREP_MAX_BUFFER = 8_000_000;

export type GitCallKind = "read" | "write" | "grep";

const ENV_ALLOWLIST = [
  "PATH",
  "HOME",
  "USERPROFILE",
  "SystemRoot",
  "TMPDIR",
  "TEMP",
  "TMP",
  "LANG",
  "LC_ALL",
] as const;

const HOOKS_PATH = process.platform === "win32" ? "NUL" : "/dev/null";

const isGitRepoCache = new Map<string, boolean>();

/** Test seam so unit tests can assert spawn options without mocking Node internals. */
export const gitIo: {
  spawnSync: (
    command: string,
    args: readonly string[],
    options: SpawnSyncOptions,
  ) => SpawnSyncReturns<string | Buffer>;
} = {
  spawnSync,
};

export function clearGitRepoCache(): void {
  isGitRepoCache.clear();
}

/**
 * Minimal env for git subprocesses. Does not inherit tokens or secrets from
 * `process.env` (STRIPE_SECRET_KEY, GITHUB_TOKEN, and similar).
 */
export function gitChildEnv(from: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_TERMINAL_PROMPT: "0",
    GIT_OPTIONAL_LOCKS: "0",
  };
  for (const key of ENV_ALLOWLIST) {
    const value = from[key];
    if (value !== undefined) env[key] = value;
  }
  if (env.PATH === undefined && from.Path !== undefined) {
    env.PATH = from.Path;
  }
  return env;
}

/** Prepend -c overrides so an untrusted repo .git/config cannot run fsmonitor or hooks. */
export function hardenGitArgs(args: readonly string[], kind: GitCallKind = "read"): string[] {
  const prefix = ["-c", "core.fsmonitor=false", "-c", `core.hooksPath=${HOOKS_PATH}`];
  if (kind !== "write") {
    prefix.push("-c", "protocol.file.allow=never");
  }
  if (kind === "grep") {
    prefix.push("-c", "color.ui=never", "-c", "color.grep=never");
  }
  if (kind === "write") {
    // Local --fix-commit branches are unreviewed templates. Never wait on the
    // user's GPG/SSH signer (commit.gpgsign in ~/.gitconfig hangs CI).
    prefix.push("-c", "commit.gpgsign=false");
  }
  return [...prefix, ...args];
}

export function gitSpawnOptions(opts: {
  cwd: string;
  timeout: number;
  maxBuffer: number;
  input?: string;
}): SpawnSyncOptions {
  return {
    cwd: opts.cwd,
    encoding: "utf8",
    shell: false,
    timeout: opts.timeout,
    maxBuffer: opts.maxBuffer,
    env: gitChildEnv(),
    ...(opts.input !== undefined ? { input: opts.input } : {}),
  };
}

export interface GitResult {
  status: number;
  stdout: string;
  stderr: string;
}

export function runGit(
  args: readonly string[],
  opts: { cwd: string; kind?: GitCallKind; input?: string },
): GitResult {
  const kind = opts.kind ?? "read";
  const timeout = kind === "grep" ? GIT_GREP_TIMEOUT_MS : GIT_READ_TIMEOUT_MS;
  const maxBuffer = kind === "grep" ? GIT_GREP_MAX_BUFFER : GIT_DEFAULT_MAX_BUFFER;
  const r = gitIo.spawnSync(
    "git",
    hardenGitArgs(args, kind),
    gitSpawnOptions({
      cwd: opts.cwd,
      timeout,
      maxBuffer,
      input: opts.input,
    }),
  );
  return {
    status: r.status ?? 1,
    stdout: typeof r.stdout === "string" ? r.stdout : (r.stdout?.toString("utf8") ?? ""),
    stderr: typeof r.stderr === "string" ? r.stderr : (r.stderr?.toString("utf8") ?? ""),
  };
}

export function isGitRepo(cwd: string): boolean {
  const key = resolve(cwd);
  const cached = isGitRepoCache.get(key);
  if (cached !== undefined) return cached;
  const r = runGit(["rev-parse", "--is-inside-work-tree"], { cwd: key, kind: "read" });
  const ok = r.status === 0 && r.stdout.trim() === "true";
  isGitRepoCache.set(key, ok);
  return ok;
}

function splitNul(stdout: string): string[] {
  return stdout
    .split("\0")
    .map((p) => p.replace(/\\/g, "/").trim())
    .filter(Boolean);
}

/** One `git ls-files` for the candidate paths. Paths must already be `--`-safe relative paths. */
export function gitLsFiles(cwd: string, relPaths: readonly string[]): Set<string> {
  const out = new Set<string>();
  if (!relPaths.length) return out;
  const r = runGit(["ls-files", "-z", "--", ...relPaths], { cwd, kind: "read" });
  if (r.status !== 0) return out;
  for (const p of splitNul(r.stdout)) out.add(p);
  return out;
}

/**
 * One `git check-ignore --stdin` for the candidate paths.
 * `ok: false` means git failed (not a repo / fatal); callers should use .gitignore text.
 */
export function gitCheckIgnore(
  cwd: string,
  relPaths: readonly string[],
): { ok: boolean; ignored: Set<string> } {
  const ignored = new Set<string>();
  if (!relPaths.length) return { ok: true, ignored };
  const r = runGit(["check-ignore", "-z", "--stdin"], {
    cwd,
    kind: "read",
    input: `${relPaths.join("\0")}\0`,
  });
  if (r.status !== 0 && r.status !== 1) return { ok: false, ignored };
  for (const p of splitNul(r.stdout)) ignored.add(p);
  return { ok: true, ignored };
}
