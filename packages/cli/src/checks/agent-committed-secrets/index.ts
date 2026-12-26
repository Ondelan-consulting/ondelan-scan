// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { gitCheckIgnore, gitLsFiles, isGitRepo } from "../../git.js";
import { redactSecret } from "../../redact.js";
import { matchSecrets } from "../../secrets.js";
import { isExampleSecretPath } from "../_shared/skip-paths.js";
import { finding, type Check, type Finding } from "../types.js";

const AGENT_PATH = /(^|\/)(\.claude|\.cursor|\.env)(\/|$|\.)/i;

function fallbackIgnored(rel: string, ignoreText: string): boolean {
  const base = rel.replace(/\\/g, "/").split("/").pop() ?? rel;
  if (base.startsWith(".env") && /(^|[\n/])\.env/m.test(ignoreText)) return true;
  if (rel.replace(/\\/g, "/").includes(".claude/") && /(^|[\n/])\.claude/m.test(ignoreText)) return true;
  if (rel.replace(/\\/g, "/").includes(".cursor/") && /(^|[\n/])\.cursor/m.test(ignoreText)) return true;
  return false;
}

function isCandidate(rel: string, kind: string): boolean {
  return AGENT_PATH.test(rel) || kind === "env";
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

    const candidates = ctx.files.filter((file) => isCandidate(file.relPath.replace(/\\/g, "/"), file.kind));
    const rels = candidates.map((file) => file.relPath.replace(/\\/g, "/"));
    const inGit = isGitRepo(ctx.root);
    const tracked = inGit ? gitLsFiles(ctx.root, rels) : new Set<string>();
    const ignoreProbe = inGit ? gitCheckIgnore(ctx.root, rels) : { ok: false, ignored: new Set<string>() };

    for (const file of candidates) {
      const rel = file.relPath.replace(/\\/g, "/");
      if (isExampleSecretPath(rel)) continue;
      const ignored = ignoreProbe.ok ? ignoreProbe.ignored.has(rel) : fallbackIgnored(rel, ignoreText);
      const isTracked = tracked.has(rel);
      const secrets = matchSecrets(file.content);

      if (ignored && !isTracked) continue;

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

      if (isTracked && secrets.length > 0 && !isExampleSecretPath(rel)) {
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
