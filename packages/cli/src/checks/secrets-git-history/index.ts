// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { stripAnsi } from "../../color.js";
import { redactText } from "../../redact.js";
import { gitHistoryPattern, isLocalDevUrl, isPlaceholderSecret, matchSecrets } from "../../secrets.js";
import { isGitRepo, runGit } from "../../git.js";
import { loadScanIgnore, matchingIgnore } from "../../ignore.js";
import { finding, type Check, type Finding } from "../types.js";

/** `sha:path:line:text` when grepping several commits; `path:line:text` on a single-tree / shallow clone. */
const GREP_WITH_REV = /^(HEAD|[0-9a-f]{7,40}):(.+?):(\d+):(.*)$/i;
const GREP_NO_REV = /^(.+?):(\d+):(.*)$/;

function normalizeGitPath(p: string): string {
  let n = p.replace(/\\/g, "/").trim();
  if (n.length >= 2 && n.startsWith('"') && n.endsWith('"')) {
    n = n
      .slice(1, -1)
      .replace(/\\"/g, '"')
      .replace(/\\\\/g, "\\");
  }
  if (n.startsWith("./")) n = n.slice(2);
  return n;
}

function parseGrepLine(
  line: string,
  headSha: string,
): { commit: string; file: string; ln: string; raw: string } | undefined {
  const cleaned = stripAnsi(line);
  const withRev = GREP_WITH_REV.exec(cleaned);
  if (withRev) {
    return {
      commit: withRev[1] ?? "",
      file: normalizeGitPath(withRev[2] ?? ""),
      ln: withRev[3] ?? "?",
      raw: (withRev[4] ?? "").trim(),
    };
  }
  const noRev = GREP_NO_REV.exec(cleaned);
  if (!noRev) return undefined;
  return {
    commit: headSha || "HEAD",
    file: normalizeGitPath(noRev[1] ?? ""),
    ln: noRev[2] ?? "?",
    raw: (noRev[3] ?? "").trim(),
  };
}

function isHeadCommit(commit: string, headSha: string): boolean {
  if (!commit) return false;
  if (commit === "HEAD") return true;
  if (!headSha) return false;
  return commit === headSha || headSha.startsWith(commit) || commit.startsWith(headSha);
}

function isLoopbackSecretLine(line: string, raw: string, value?: string): boolean {
  if (isLocalDevUrl(line) || isLocalDevUrl(raw) || isLocalDevUrl(stripAnsi(line))) return true;
  if (value && (isLocalDevUrl(value) || isPlaceholderSecret(value))) return true;
  return false;
}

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
    // HEAD plus local branches. Not `--all`: GitHub Actions `fetch-depth: 0`
    // populates refs/remotes/origin/* and tags for every open PR, so a sibling
    // branch's fixture keys would fail this repo's self-scan.
    const list = runGit(["rev-list", "--max-count=200", "HEAD", "--branches"], {
      cwd: ctx.root,
      kind: "read",
    });
    if (list.status !== 0) return [];
    const commits = [...new Set(list.stdout.split("\n").map((s) => s.trim()).filter(Boolean))];
    if (!commits.length) return [];
    const pattern = gitHistoryPattern();
    const gre = runGit(["grep", "-I", "-n", "--full-name", "-E", "-e", pattern, ...commits], {
      cwd: ctx.root,
      kind: "grep",
    });
    const headSha = runGit(["rev-parse", "HEAD"], { cwd: ctx.root, kind: "read" }).stdout.trim();
    const ignoreRules = loadScanIgnore(ctx.root);
    const headValues = new Set<string>();
    const parsed: { commit: string; file: string; ln: string; raw: string; line: string }[] = [];
    for (const line of (gre.stdout || "").split("\n")) {
      if (!line) continue;
      if (isLocalDevUrl(line)) continue;
      const row = parseGrepLine(line, headSha);
      if (!row) continue;
      if (isLoopbackSecretLine(line, row.raw)) continue;
      parsed.push({ ...row, line });
      if (isHeadCommit(row.commit, headSha)) {
        for (const hit of matchSecrets(row.raw)) {
          if (!isPlaceholderSecret(hit.value) && !isLocalDevUrl(hit.value)) headValues.add(hit.value);
        }
      }
    }
    const findings: Finding[] = [];
    const seen = new Set<string>();
    for (const row of parsed) {
      const key = `${row.file}:${row.ln}`;
      if (seen.has(key)) continue;
      seen.add(key);
      if (matchingIgnore(row.file, ignoreRules)) continue;
      if (isLoopbackSecretLine(row.line, row.raw)) continue;
      const hits = matchSecrets(row.raw).filter((h) => !isPlaceholderSecret(h.value) && !isLocalDevUrl(h.value));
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
