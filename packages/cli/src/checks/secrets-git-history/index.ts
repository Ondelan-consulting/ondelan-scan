// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { redactText } from "../../redact.js";
import { gitHistoryPattern, matchSecrets } from "../../secrets.js";
import { isGitRepo, runGit } from "../../git.js";
import { finding, type Check, type Finding } from "../types.js";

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
    const gre = runGit(["grep", "-I", "-n", "-E", gitHistoryPattern(), ...commits], {
      cwd: ctx.root,
      kind: "grep",
    });
    const headValues = new Set<string>();
    const headGre = runGit(["grep", "-I", "-n", "-E", gitHistoryPattern(), "HEAD"], {
      cwd: ctx.root,
      kind: "grep",
    });
    if (headGre.status === 0) {
      for (const line of (headGre.stdout || "").split("\n")) {
        if (!line) continue;
        const parts = line.split(":");
        const raw = parts.slice(3).join(":").trim() || parts.slice(2).join(":").trim();
        for (const hit of matchSecrets(raw)) headValues.add(hit.value);
      }
    }
    const findings: Finding[] = [];
    const seen = new Set<string>();
    for (const line of (gre.stdout || "").split("\n")) {
      if (!line) continue;
      const parts = line.split(":");
      const commit = parts[0]?.slice(0, 12) ?? "";
      const file = parts[1] ?? "";
      const ln = parts[2] ?? "?";
      const key = `${file}:${ln}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const raw = parts.slice(3).join(":").trim();
      const hits = matchSecrets(raw);
      if (!hits.length) continue;
      if (hits.some((h) => headValues.has(h.value))) continue;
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
