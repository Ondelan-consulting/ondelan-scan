// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { spawnSync } from "node:child_process";
import type { PatchFile } from "./checks/types.js";
import { redactText } from "./redact.js";

function git(cwd: string, args: string[]): { status: number; stdout: string; stderr: string } {
  const r = spawnSync("git", args, { cwd, encoding: "utf8" });
  return {
    status: r.status ?? 1,
    stdout: r.stdout ?? "",
    stderr: r.stderr ?? "",
  };
}

export function isGitRepo(cwd: string): boolean {
  const r = git(cwd, ["rev-parse", "--is-inside-work-tree"]);
  return r.status === 0 && r.stdout.trim() === "true";
}

export function renderPatches(patches: PatchFile[]): string {
  if (!patches.length) {
    return "Suggested patches: none for these findings.\n";
  }
  const lines = [
    "Suggested patches (print-only; git branch and working tree were not changed).",
    "Pass --fix-commit to write them on a NEW local git branch. Never pushed. SQL not applied.",
    "",
  ];
  for (const p of patches) {
    lines.push(`--- ${p.relativePath}`);
    lines.push(p.description);
    lines.push(p.contents.trimEnd());
    lines.push("");
  }
  return lines.join("\n");
}

export const FIX_COMMIT_NOTICE =
  "NOTICE: --fix-commit will create a NEW local git branch and write ondelan-scan-patches/. Git was otherwise unchanged until now. Not pushed. SQL is not applied to any database.";

export function applyFixesLocalBranch(
  repoRoot: string,
  patches: PatchFile[],
): { branch: string; files: string[] } {
  if (!isGitRepo(repoRoot)) {
    throw new Error("--fix-commit requires a git repository. Initialize one first. Ondelan Scan will not push.");
  }
  const stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z").slice(0, 15);
  const branch = `ondelan-scan-fix/${stamp}`;
  const co = git(repoRoot, ["checkout", "-b", branch]);
  if (co.status !== 0) {
    throw new Error(`Could not create local branch ${branch}: ${co.stderr.trim()}`);
  }

  const written: string[] = [];
  const unique = new Map<string, PatchFile>();
  for (const p of patches) unique.set(p.relativePath, p);

  const readme = join(repoRoot, "ondelan-scan-patches", "README.md");
  mkdirSync(dirname(readme), { recursive: true });
  writeFileSync(
    readme,
    [
      "# Ondelan Scan suggested patches (unreviewed)",
      "",
      "These files were written by `ondelan-scan --fix-commit` on a **local** git branch.",
      "They are **suggested, unreviewed** templates. They are not applied to your database.",
      "They were not pushed. A human-signed fix branch is a paid review.",
      "Review, adapt table names, then apply via your usual migration flow.",
      "",
    ].join("\n"),
    "utf8",
  );
  written.push("ondelan-scan-patches/README.md");

  for (const p of unique.values()) {
    const abs = join(repoRoot, p.relativePath);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, redactText(p.contents), "utf8");
    written.push(p.relativePath);
  }

  git(repoRoot, ["add", "--", "ondelan-scan-patches"]);
  const commit = git(repoRoot, [
    "commit",
    "-m",
    "chore: ondelan-scan suggested patches (local only, not applied)",
  ]);
  if (commit.status !== 0) {
    const ident = git(repoRoot, [
      "-c",
      "user.email=scan@ondelan.com",
      "-c",
      "user.name=Ondelan Scan",
      "commit",
      "-m",
      "chore: ondelan-scan suggested patches (local only, not applied)",
    ]);
    if (ident.status !== 0) {
      throw new Error(
        `Patches written on ${branch} but git commit failed. Set user.name / user.email, then commit ondelan-scan-patches/. Git was not pushed.`,
      );
    }
  }

  return { branch, files: written };
}
