// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import type { IndexedFile } from "../../walk.js";
import { evidence } from "../../walk.js";

export function search(
  file: IndexedFile,
  regex: RegExp,
): { index: number; match: string; evidence: string }[] {
  const flags = regex.flags.includes("g") ? regex.flags : `${regex.flags}g`;
  const re = new RegExp(regex.source, flags);
  const out: { index: number; match: string; evidence: string }[] = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(file.content)) !== null) {
    out.push({ index: m.index, match: m[0], evidence: evidence(file, m.index) });
    if (m[0].length === 0) re.lastIndex++;
  }
  return out;
}

export function has(content: string, re: RegExp): boolean {
  re.lastIndex = 0;
  return re.test(content);
}

export function projectHas(files: IndexedFile[], re: RegExp): boolean {
  return files.some((f) => has(f.content, re));
}

export const LLM_IMPORT =
  /from\s+['"](?:openai|@anthropic-ai\/sdk|@ai-sdk\/openai|ai|groq-sdk|@google\/generative-ai|@mistralai\/mistralai)['"]|require\(['"](?:openai|@anthropic-ai\/sdk)['"]\)|https:\/\/api\.(?:openai|anthropic)\.com/i;

export const LLM_CALL =
  /\.(?:chat\.completions\.create|messages\.create|completions\.create)\s*\(|generateText\s*\(|streamText\s*\(|openai\.|anthropic\.|new\s+OpenAI\s*\(|new\s+Anthropic\s*\(/i;

export const RATE_LIMIT =
  /rateLimit|rate[_-]?limit|ratelimit|maxRequestsPerMinute|requests_today|upstash\/ratelimit|slidingWindow\s*\(/i;

export const SPEND_CAP =
  /maxDailyTokens|tokens_used|llm_usage|enforceLlmBudget|maxOutputTokens|daily.?token/i;

export const AUTH_CHECK =
  /getUser\s*\(|auth\(\s*\)|getServerSession|requireAuth|authorize\s*\(|verifyToken|getClaims\s*\(|currentUser\s*\(|auth\.protect\s*\(|getAuth\s*\(/i;

/** Test / spec paths. New high-signal checks skip these to keep false positives down. */
export function isTestPath(rel: string): boolean {
  const n = rel.replace(/\\/g, "/");
  return /(^|\/)(tests?|__tests__|spec)\//i.test(n) || /\.(test|spec)\.(t|j)sx?$/i.test(n);
}

export const GET_SESSION_ONLY = /getSession\s*\(/;

export const CODE_FILE = /\.(ts|tsx|js|jsx|mjs|cjs|sql)$/i;

export const STRIPE_SIGNATURE =
  /constructEvent(?:Async)?\s*\(/;

export const RAW_BODY =
  /\.text\s*\(\s*\)|rawBody|getRawBody|buffer\s*\(\s*req|req\.body\b/;
