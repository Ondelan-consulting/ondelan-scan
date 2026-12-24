// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { spawnSync } from "node:child_process";
import { evidence } from "../../walk.js";
import { isGitRepo } from "../../fix.js";
import { redactSecret } from "../../redact.js";
import { finding, type Check, type Finding } from "../types.js";

const KEY = /\b(sk_(?:live|test)_[A-Za-z0-9]+|sk-ant-[A-Za-z0-9\-_]+|sk-proj-[A-Za-z0-9\-_]+|whsec_[A-Za-z0-9]+|gsk_[A-Za-z0-9]+)\b/g;

const AGENT_PATH = /(^|\/)(\.claude|\.cursor|\.env)(\/|$|\.)/i;

const check: Check = {
  meta: {
    id: "agent-committed-secrets",
    skill: "S4",
    title: "Secrets in committed agent config or .env files",
    severity: "critical",
    category: "exposed-keys",
    description: "Flags .claude/, .cursor/, and .env files that are tracked or missing from .gitignore and hold credentials.",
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
    const ignoresClaude = /(^|[\n/])\.claude/m.test(ignoreText);
    const ignoresCursor = /(^|[\n/])\.cursor/m.test(ignoreText);

    const hasEnvFile = ctx.files.some((f) => f.kind === "env" || /(^|\/)\.env(\.|$)/.test(f.relPath.replace(/\\/g, "/")));
    const hasClaude = ctx.files.some((f) => f.relPath.replace(/\\/g, "/").includes(".claude/"));
    const hasCursor = ctx.files.some((f) => f.relPath.replace(/\\/g, "/").includes(".cursor/"));

    if (hasEnvFile && !ignoresEnv) {
      findings.push(
        finding(check.meta, {
          ruleId: "gitignore-env",
          severity: "medium",
          title: ".env is not listed in .gitignore",
          evidence: gitignore ? `${gitignore.relPath}:1` : ".gitignore (missing)",
          message: "Without ignoring .env, the next commit is likely to publish secrets. S5: if this key was also pasted into a builder chat, rotate it.",
          fix: "Add .env, .env.*, .claude/settings.local.json, and .cursor/*.local.* to .gitignore. Suggested, unreviewed.",
        }),
      );
    }

    let tracked: string[] = [];
    if (isGitRepo(ctx.root)) {
      const ls = spawnSync(
        "git",
        ["ls-files", ".env", ".env.*", ".claude", ".cursor", ".claude/settings.local.json"],
        { cwd: ctx.root, encoding: "utf8" },
      );
      tracked = (ls.stdout || "").split("\n").map((s) => s.trim()).filter(Boolean);
    }

    for (const file of ctx.files) {
      const rel = file.relPath.replace(/\\/g, "/");
      if (!AGENT_PATH.test(rel) && file.kind !== "env") continue;
      KEY.lastIndex = 0;
      let m: RegExpExecArray | null;
      const re = new RegExp(KEY.source, "g");
      while ((m = re.exec(file.content)) !== null) {
        findings.push(
          finding(check.meta, {
            title: `Credential in ${rel}`,
            evidence: evidence(file, m.index),
            message: `${redactSecret(m[0])} lives in an agent/env file. If this path is committed, treat the key as public and rotate it.`,
            fix: "Remove the file from git, add it to .gitignore, rotate the key. Suggested, unreviewed.",
          }),
        );
      }
      if (hasClaude && !ignoresClaude && rel.includes(".claude/")) {
        findings.push(
          finding(check.meta, {
            ruleId: "gitignore-claude",
            severity: "medium",
            title: ".claude path present and not ignored",
            evidence: rel,
            message: "Claude local settings are a known secret dump (Apiiro 2026).",
            fix: "Gitignore .claude/settings.local.json. Suggested, unreviewed.",
          }),
        );
      }
      if (hasCursor && !ignoresCursor && rel.includes(".cursor/") && /secret|api[_-]?key/i.test(file.content)) {
        findings.push(
          finding(check.meta, {
            ruleId: "cursor-secret-field",
            title: "Cursor config looks like it holds a key",
            evidence: rel,
            message: "A .cursor file mentions api keys. Keep local MCP env out of git.",
            fix: "Use env var references, not inline keys. Suggested, unreviewed.",
          }),
        );
      }
    }

    for (const t of tracked) {
      if (t === ".gitignore") continue;
      findings.push(
        finding(check.meta, {
          ruleId: "tracked-secret-path",
          title: `git is tracking ${t}`,
          evidence: t,
          message: "This secret-shaped path is in the index. Untrack it (`git rm --cached`) after rotating keys.",
          fix: "git rm --cached the file, gitignore it, rotate. Suggested, unreviewed.",
        }),
      );
    }

    return findings;
  },
};

export default check;
