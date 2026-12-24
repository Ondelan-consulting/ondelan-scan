// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { spawnSync } from "node:child_process";
import { evidence } from "../../walk.js";
import { isGitRepo } from "../../fix.js";
import { redactSecret } from "../../redact.js";
import { matchSecrets } from "../../secrets.js";
import { finding, type Check, type Finding } from "../types.js";

const AGENT_PATH = /(^|\/)(\.claude|\.cursor|\.env)(\/|$|\.)/i;

function gitTracked(root: string, rel: string): boolean {
  if (!isGitRepo(root)) return false;
  const r = spawnSync("git", ["ls-files", "--error-unmatch", "--", rel], { cwd: root, encoding: "utf8" });
  return r.status === 0;
}

function gitIgnored(root: string, rel: string, ignoreText: string): boolean {
  if (isGitRepo(root)) {
    const r = spawnSync("git", ["check-ignore", "-q", "--", rel], { cwd: root });
    if (r.status === 0) return true;
    if (r.status === 1) return false;
  }
  const base = rel.replace(/\\/g, "/").split("/").pop() ?? rel;
  if (base.startsWith(".env") && /(^|[\n/])\.env/m.test(ignoreText)) return true;
  if (rel.replace(/\\/g, "/").includes(".claude/") && /(^|[\n/])\.claude/m.test(ignoreText)) return true;
  if (rel.replace(/\\/g, "/").includes(".cursor/") && /(^|[\n/])\.cursor/m.test(ignoreText)) return true;
  return false;
}

const check: Check = {
  meta: {
    id: "agent-committed-secrets",
    skill: "S4",
    title: "Secrets in committed agent config or .env files",
    severity: "critical",
    category: "exposed-keys",
    description:
      "Flags .claude/, .cursor/, and .env files that are git-tracked (or not gitignored) and hold actual credentials. Tracked agent files without secret material are not critical.",
    modes: ["static"],
    references: [
      {
        title: "Apiiro: secrets in public .claude/settings.local.json",
        url: "https://vibehacker.com/news/apiiro-claude-code-don-t-ask-again-left-secrets-in-1-122-public-github-copies",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    const gitignore = ctx.files.find((f) => f.relPath.replace(/\\/g, "/").endsWith(".gitignore"));
    const ignoreText = gitignore?.content ?? "";
    const ignoresEnv = /(^|[\n/])\.env/m.test(ignoreText);

    const hasEnvFile = ctx.files.some((f) => f.kind === "env" || /(^|\/)\.env(\.|$)/.test(f.relPath.replace(/\\/g, "/")));

    const envHasSecrets = ctx.files.some(
      (f) =>
        (f.kind === "env" || /(^|\/)\.env(\.|$)/.test(f.relPath.replace(/\\/g, "/"))) &&
        matchSecrets(f.content).length > 0,
    );
    if (hasEnvFile && !ignoresEnv && envHasSecrets) {
      findings.push(
        finding(check.meta, {
          ruleId: "gitignore-env",
          severity: "medium",
          title: ".env is not listed in .gitignore",
          evidence: gitignore ? `${gitignore.relPath.replace(/\\/g, "/")}:1` : ".",
          message: "Without ignoring .env, the next commit is likely to publish secrets. S5: if this key was also pasted into a builder chat, rotate it.",
          fix: "Add .env, .env.*, .claude/settings.local.json, and .cursor/*.local.* to .gitignore. Suggested, unreviewed.",
        }),
      );
    }

    for (const file of ctx.files) {
      const rel = file.relPath.replace(/\\/g, "/");
      if (!AGENT_PATH.test(rel) && file.kind !== "env") continue;
      const ignored = gitIgnored(ctx.root, rel, ignoreText);
      const tracked = gitTracked(ctx.root, rel);
      const secrets = matchSecrets(file.content);

      if (ignored && !tracked) continue;

      for (const hit of secrets) {
        findings.push(
          finding(check.meta, {
            ruleId: "credential-in-agent-file",
            title: `Credential in ${rel}`,
            evidence: evidence(file, hit.index),
            message: `${redactSecret(hit.value)} lives in an agent/env file. If this path is committed, treat the key as public and rotate it.`,
            fix: "Remove the file from git, add it to .gitignore, rotate the key. Suggested, unreviewed.",
          }),
        );
      }

      if (tracked && secrets.length > 0) {
        findings.push(
          finding(check.meta, {
            ruleId: "tracked-secret-path",
            title: `git is tracking ${rel}`,
            evidence: rel,
            message: "This secret-shaped path is in the index. Untrack it (`git rm --cached`) after rotating keys.",
            fix: "git rm --cached the file, gitignore it, rotate. Suggested, unreviewed.",
          }),
        );
      }
    }

    return findings;
  },
};

export default check;
