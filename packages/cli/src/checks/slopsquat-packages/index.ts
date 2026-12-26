// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { finding, type Check, type Finding } from "../types.js";
import { evidence } from "../../walk.js";
import { net } from "../../net.js";

/** Popular packages vibe-coded apps actually depend on. Offline baseline for typosquat. */
export const POPULAR = [
  "react",
  "react-dom",
  "next",
  "vue",
  "nuxt",
  "svelte",
  "express",
  "fastify",
  "hono",
  "stripe",
  "openai",
  "ai",
  "zod",
  "typescript",
  "eslint",
  "vite",
  "webpack",
  "lodash",
  "axios",
  "uuid",
  "dotenv",
  "pg",
  "prisma",
  "drizzle-orm",
  "tailwindcss",
  "postcss",
  "firebase",
  "firebase-admin",
  "graphql",
  "ws",
  "cors",
  "jsonwebtoken",
  "bcrypt",
  "dayjs",
  "date-fns",
  "clsx",
  "commander",
  "inquirer",
  "chalk",
  "nodemon",
  "prettier",
  "vitest",
  "jest",
  "playwright",
  "puppeteer",
  "supabase",
  "@supabase/supabase-js",
  "@supabase/ssr",
  "@anthropic-ai/sdk",
  "@ai-sdk/openai",
  "@ai-sdk/anthropic",
  "groq-sdk",
  "@nestjs/core",
  "@nestjs/common",
  "@types/node",
];

const TRUSTED_SCOPES = new Set([
  "@types",
  "@eslint",
  "@babel",
  "@nestjs",
  "@supabase",
  "@ai-sdk",
  "@anthropic-ai",
  "@google",
  "@mistralai",
  "@vitejs",
]);

function tooClose(dep: string, popular: string): boolean {
  const a = dep.toLowerCase();
  const b = popular.toLowerCase();
  if (a === b) return false;
  const aScoped = a.startsWith("@");
  const bScoped = b.startsWith("@");
  if (aScoped !== bScoped) return false;
  const aScope = aScoped ? a.split("/")[0] : "";
  const bScope = bScoped ? b.split("/")[0] : "";
  if (aScoped && aScope && TRUSTED_SCOPES.has(aScope) && aScope === bScope) {
    /* still compare full names so @nsetjs/core vs @nestjs/core can hit if we add a misspelling of a trusted scope */
  }
  if (aScoped && aScope && TRUSTED_SCOPES.has(aScope) && aScope !== bScope) return false;
  const d = levenshtein(a, b);
  const min = Math.min(a.length, b.length);
  if (min < 4 || d <= 0) return false;
  const maxD = min < 8 ? 1 : 2;
  return d <= maxD;
}

/** Damerau–Levenshtein (insert, delete, substitute, adjacent transpose). */
export function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i]![0] = i;
  for (let j = 0; j <= n; j++) dp[0]![j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i]![j] = Math.min(dp[i - 1]![j]! + 1, dp[i]![j - 1]! + 1, dp[i - 1]![j - 1]! + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        dp[i]![j] = Math.min(dp[i]![j]!, dp[i - 2]![j - 2]! + 1);
      }
    }
  }
  return dp[m]![n]!;
}

function depsOf(pkg: Record<string, unknown>): string[] {
  const keys = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];
  const names: string[] = [];
  for (const k of keys) {
    const rec = pkg[k];
    if (rec && typeof rec === "object") names.push(...Object.keys(rec as Record<string, string>));
  }
  return names;
}

const check: Check = {
  meta: {
    id: "slopsquat-packages",
    skill: "S18",
    title: "Hallucinated or typosquatted npm packages",
    severity: "high",
    category: "supply-chain",
    description:
      "Compares package.json names to a popular-package list (edit distance). Registry 404 checks run only with --online.",
    modes: ["static"],
    references: [
      {
        title: "USENIX Security 2025: hallucinated packages",
        url: "https://www.usenix.org/conference/usenixsecurity25/presentation/spracklen",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    const pkgFiles = ctx.files.filter((f) => f.relPath.replace(/\\/g, "/").endsWith("package.json"));
    const popular = POPULAR.map((p) => p.toLowerCase());
    const popularSet = new Set(popular);

    for (const file of pkgFiles) {
      let json: Record<string, unknown>;
      try {
        json = JSON.parse(file.content) as Record<string, unknown>;
      } catch {
        continue;
      }
      for (const name of depsOf(json)) {
        const lower = name.toLowerCase();
        if (popularSet.has(lower)) continue;
        for (const p of popular) {
          if (!tooClose(lower, p)) continue;
          const d = levenshtein(lower, p.toLowerCase());
          if (d > 0) {
            const needle = `"${name}"`;
            const idx = file.content.indexOf(needle);
            findings.push(
              finding(check.meta, {
                ruleId: "edit-distance",
                title: `Package ${name} is close to popular ${p}`,
                evidence: evidence(file, idx >= 0 ? idx : 0),
                message: `Edit distance ${d} from ${p}. This is the slopsquat/hallucinated-package pattern from LLM-generated apps.`,
                fix: `Confirm ${name} is the package you meant. Prefer ${p} if this was a typo. Suggested, unreviewed.`,
              }),
            );
            break;
          }
        }

        if (ctx.online) {
          try {
            const url = `https://registry.npmjs.org/${encodeURIComponent(name)}`;
            const res = await net.fetch(url, {
              method: "GET",
              headers: { accept: "application/json", "user-agent": "ondelan-scan/0.1 (read-only)" },
            });
            if (res.status === 404) {
              const needle = `"${name}"`;
              const idx = file.content.indexOf(needle);
              findings.push(
                finding(check.meta, {
                  ruleId: "not-on-registry",
                  title: `Package ${name} is not on the npm registry`,
                  evidence: evidence(file, idx >= 0 ? idx : 0),
                  message: "The name is not registered. Installing it later could let a squatter take it (USENIX 2025).",
                  fix: `Remove ${name} or replace it with a real package. Suggested, unreviewed.`,
                }),
              );
            }
          } catch {
            ctx.recordSkip?.("slopsquat-packages:registry", "skipped (network unavailable)");
          }
        }
      }
    }
    return findings;
  },
};

export default check;
