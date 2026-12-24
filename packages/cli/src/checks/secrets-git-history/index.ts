// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { spawnSync } from "node:child_process";
import { redactText } from "../../redact.js";
import { gitHistoryPattern, matchSecrets } from "../../secrets.js";
import { isGitRepo } from "../../fix.js";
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
    const list = spawnSync("git", ["rev-list", "--all", "--max-count=200"], {
      cwd: ctx.root,
      encoding: "utf8",
    });
    if (list.status !== 0) return [];
    const commits = list.stdout.split("\n").map((s) => s.trim()).filter(Boolean);
    if (!commits.length) return [];
    const gre = spawnSync("git", ["grep", "-I", "-n", "-E", gitHistoryPattern(), ...commits], {
      cwd: ctx.root,
      encoding: "utf8",
      maxBuffer: 8_000_000,
    });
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
