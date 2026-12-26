// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { redactText } from "../../redact.js";
import { gitHistoryPattern, matchSecrets } from "../../secrets.js";
import { isGitRepo, runGit } from "../../git.js";
import { loadScanIgnore, matchingIgnore } from "../../ignore.js";
import { finding, type Check, type Finding } from "../types.js";

const GREP_LINE = /^(HEAD|[0-9a-f]{7,40}):(.+?):(\d+):(.*)$/i;

const check: Check = {
  meta: {
    id: "secrets-git-history",
    skill: "S3",
    title: "Secrets in git history",
    severity: "critical",
    category: "exposed-keys",
    description:
      "Searches recent git history for actual key material (JWT shape, sb_secret_, sk_, AIza, postgres://user:pass@, …). Env names such as SERVICE_ROLE are not secrets.",
    modes: ["static"],
    references: [
      {
        title: "Reeve 2026: secrets in public vibe-coded apps",
        url: "https://reeve.page/research/vibe-coded-app-security-2026",
      },
    ],
  },
  async detect(ctx) {
    if (!isGitRepo(ctx.root)) return [];
    const list = runGit(["rev-list", "--all", "--max-count=200"], { cwd: ctx.root, kind: "read" });
    if (list.status !== 0) return [];
    const commits = list.stdout.split("\n").map((s) => s.trim()).filter(Boolean);
    if (!commits.length) return [];
    const pattern = gitHistoryPattern();
    const gre = runGit(["grep", "-I", "-n", "-E", "-e", pattern, ...commits], {
      cwd: ctx.root,
      kind: "grep",
    });
    const headSha = runGit(["rev-parse", "HEAD"], { cwd: ctx.root, kind: "read" }).stdout.trim();
    const ignoreRules = loadScanIgnore(ctx.root);
    const headValues = new Set<string>();
    const parsed: { commit: string; file: string; ln: string; raw: string }[] = [];
    for (const line of (gre.stdout || "").split("\n")) {
      if (!line) continue;
      const m = GREP_LINE.exec(line);
      if (!m) continue;
      const commit = m[1] ?? "";
      const file = (m[2] ?? "").replace(/\\/g, "/");
      const ln = m[3] ?? "?";
      const raw = (m[4] ?? "").trim();
      parsed.push({ commit, file, ln, raw });
      const isHead = Boolean(headSha) && (commit === headSha || headSha.startsWith(commit) || commit.startsWith(headSha));
      if (isHead) {
        for (const hit of matchSecrets(raw)) headValues.add(hit.value);
      }
    }
    const findings: Finding[] = [];
    const seen = new Set<string>();
    for (const row of parsed) {
      const key = `${row.file}:${row.ln}`;
      if (seen.has(key)) continue;
      seen.add(key);
      if (matchingIgnore(row.file, ignoreRules)) continue;
      const hits = matchSecrets(row.raw);
      if (!hits.length) continue;
      if (hits.some((h) => headValues.has(h.value))) continue;
      const commit = row.commit.slice(0, 12);
      const file = row.file;
      const ln = row.ln;
      const raw = row.raw;
      const snippet = redactText(hits[0]?.value ?? raw);
      findings.push(
        finding(check.meta, {
          title: `Secret-like token in git history (${file})`,
          evidence: `${file}:${ln} (commit ${commit})`,
          message: `History still contains ${snippet || "a secret-like token"}. Deleting it from HEAD is not enough. Rotate the key.`,
          fix: "Rotate the credential. Rewrite history only if you understand the cost, or treat the key as public. Suggested, unreviewed.",
        }),
      );
      if (findings.length >= 15) break;
    }
    return findings;
  },
};

export default check;
