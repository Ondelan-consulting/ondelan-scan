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

/** Index of the webhook handler, not an import Stripe line. */
export function webhookHandlerIndex(content: string): number {
  const patterns = [
    /\bexport\s+async\s+function\s+POST\b/,
    /\bexport\s+(?:const|let|var)\s+POST\b/,
    /\bDeno\.serve\s*\(/,
    /\b(?:req|request)\.json\s*\(/,
    /\bJSON\.parse\s*\(/,
  ];
  for (const p of patterns) {
    const idx = content.search(p);
    if (idx >= 0) return idx;
  }
  const stripe = content.search(/stripe/i);
  return stripe >= 0 ? stripe : 0;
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
  /getUser\s*\(|auth\(\s*\)|getServerSession|requireAuth|authorize\s*\(|verifyToken|getClaims\s*\(/i;

export const GET_SESSION_ONLY = /getSession\s*\(/;

export const CODE_FILE = /\.(ts|tsx|js|jsx|mjs|cjs|sql)$/i;

export const STRIPE_SIGNATURE =
  /constructEvent(?:Async)?\s*\(/;

export const RAW_BODY =
  /\.text\s*\(\s*\)|rawBody|getRawBody|buffer\s*\(\s*req|req\.body\b/;
