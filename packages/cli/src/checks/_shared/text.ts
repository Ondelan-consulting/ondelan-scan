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

/**
 * Replace comments with spaces (newlines kept) so regex indexes still map to
 * the original source. JSDoc examples must not trigger detectors.
 */
export function blankCodeComments(src: string): string {
  const out: string[] = [];
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    const n = src[i + 1];
    if (c === "/" && n === "/") {
      const nl = src.indexOf("\n", i);
      const end = nl === -1 ? src.length : nl;
      out.push(" ".repeat(end - i));
      i = end;
      continue;
    }
    if (c === "/" && n === "*") {
      const end = src.indexOf("*/", i + 2);
      const close = end === -1 ? src.length : end + 2;
      const block = src.slice(i, close);
      out.push(block.replace(/[^\n]/g, " "));
      i = close;
      continue;
    }
    if (c === "'" || c === "\"" || c === "`") {
      const q = c;
      let j = i + 1;
      while (j < src.length) {
        if (src[j] === "\\") {
          j += 2;
          continue;
        }
        if (src[j] === q) {
          j += 1;
          break;
        }
        j += 1;
      }
      out.push(src.slice(i, j));
      i = j;
      continue;
    }
    out.push(c ?? "");
    i += 1;
  }
  return out.join("");
}

/** Strip line and block comments. Strings are left intact enough for detectors. */
export function stripCodeComments(src: string): string {
  let out = "";
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    const n = src[i + 1];
    if (c === "/" && n === "/") {
      const nl = src.indexOf("\n", i);
      out += nl === -1 ? "" : "\n";
      i = nl === -1 ? src.length : nl;
      continue;
    }
    if (c === "/" && n === "*") {
      const end = src.indexOf("*/", i + 2);
      out += " ";
      i = end === -1 ? src.length : end + 2;
      continue;
    }
    if (c === "'" || c === "\"" || c === "`") {
      const q = c;
      let j = i + 1;
      while (j < src.length) {
        if (src[j] === "\\") {
          j += 2;
          continue;
        }
        if (src[j] === q) {
          j += 1;
          break;
        }
        j += 1;
      }
      out += src.slice(i, j);
      i = j;
      continue;
    }
    out += c;
    i += 1;
  }
  return out;
}

export function hasHttpHandler(content: string): boolean {
  return (
    /Deno\.serve\s*\(/.test(content) ||
    /\bserve\s*\(/.test(content) ||
    /export\s+(?:default\s+)?(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|handler)\b/.test(content) ||
    /export\s+const\s+(?:GET|POST|PUT|PATCH|DELETE)\s*=/.test(content) ||
    /\b(?:app|router|server)\.(?:get|post|put|patch|delete|use)\s*\(/.test(content)
  );
}

/** HTTP endpoints only — not `_shared` libraries, tests, or client/adapters. */
export function isHttpEndpointFile(relPath: string, content: string): boolean {
  const n = relPath.replace(/\\/g, "/");
  if (/(^|\/)_shared\//i.test(n)) return false;
  if (/\.test\.(ts|tsx|js|jsx|mjs|cjs)$|\.spec\.(ts|tsx|js|jsx|mjs|cjs)$/i.test(n)) return false;
  return hasHttpHandler(content);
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
  /getUser\s*\(|auth\(\s*\)|getServerSession|requireAuth|authorize\s*\(|verifyToken|getClaims\s*\(|currentUser\s*\(|auth\.protect\s*\(|getAuth\s*\(/i;

/** Test / spec paths. New high-signal checks skip these to keep false positives down. */
export function isTestPath(rel: string): boolean {
  const n = rel.replace(/\\/g, "/");
  return (
    /(^|\/)(tests?|__tests__|spec)\//i.test(n) ||
    /\.(test|spec)\.(t|j)sx?$/i.test(n) ||
    /_test\.go$/i.test(n) ||
    /(^|\/)test_[^/]+\.py$/i.test(n) ||
    /(^|\/)conftest\.py$/i.test(n)
  );
}

export type HashCommentKind = "python" | "yaml" | "shell";

function isYamlSingleQuoteStart(src: string, i: number): boolean {
  let j = i - 1;
  while (j >= 0 && (src[j] === " " || src[j] === "\t")) j -= 1;
  if (j < 0) return true;
  const p = src[j];
  return p === ":" || p === "-" || p === "[" || p === "{" || p === "," || p === "\n" || p === "=";
}

function isShellHashComment(src: string, i: number): boolean {
  if (i === 0) return true;
  const prev = src[i - 1];
  if (prev === "$") return false;
  if (prev === "{" && i >= 2 && src[i - 2] === "$") return false;
  return prev === "\n" || prev === " " || prev === "\t" || prev === ";" || prev === "(" || prev === "{";
}

/**
 * Replace `# ...` line comments with spaces (newlines kept) so regex indexes
 * still map to the original source. Kind-specific so YAML apostrophes and
 * shell `${#name}` / `id#prod` are not treated as comments.
 */
export function blankHashComments(src: string, kind: HashCommentKind = "python"): string {
  const out: string[] = [];
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (kind === "python" && (c === "'" || c === '"') && src[i + 1] === c && src[i + 2] === c) {
      const q = c;
      let j = i + 3;
      while (j < src.length) {
        if (src[j] === q && src[j + 1] === q && src[j + 2] === q) {
          j += 3;
          break;
        }
        j += 1;
      }
      out.push(src.slice(i, j));
      i = j;
      continue;
    }
    if (c === '"' || c === "`" || (c === "'" && (kind !== "yaml" || isYamlSingleQuoteStart(src, i)))) {
      const q = c;
      let j = i + 1;
      while (j < src.length) {
        if (kind === "yaml" && q === "'" && src[j] === "'" && src[j + 1] === "'") {
          j += 2;
          continue;
        }
        if (src[j] === "\\" && (kind === "python" || q !== "'")) {
          j += 2;
          continue;
        }
        if (src[j] === q) {
          j += 1;
          break;
        }
        if (src[j] === "\n" && kind === "yaml" && q === "'") {
          break;
        }
        j += 1;
      }
      out.push(src.slice(i, j));
      i = j;
      continue;
    }
    if (c === "#") {
      const comment = kind === "shell" ? isShellHashComment(src, i) : true;
      if (comment) {
        const nl = src.indexOf("\n", i);
        const end = nl === -1 ? src.length : nl;
        out.push(" ".repeat(end - i));
        i = end;
        continue;
      }
    }
    out.push(c ?? "");
    i += 1;
  }
  return out.join("");
}

/** Edge/cron/webhook auth that is not a user JWT. */
export const NON_JWT_AUTH =
  /timingSafeEqual|timing_safe_equal|constantTimeEqual|secureCompare|crypto\.subtle\.(?:timingSafeEqual|verify)|x-[\w-]*cron-secret|cron[-_]?secret|CRON_SECRET|verifyStripeSignature|constructEvent(?:Async)?\s*\(|stripe-signature|svix-signature|resendWebhook|validateRequest|twilio.*(?:validat|signature)|verify(?:Twilio|Resend|Svix|Stripe)|verifyOtp|verify_otp|verifyOTP|signedToken|verifySigned|hmac[-_]?sha[-_]?256|HMAC-SHA256/i;

export const GET_SESSION_ONLY = /getSession\s*\(/;

export const CODE_FILE = /\.(ts|tsx|js|jsx|mjs|cjs|sql)$/i;

/** Languages added to the walker for crypto (and similar) checks. LLM spend/rate checks skip these. */
export const AUX_INDEXED_LANG = /\.(py|go|sh|bash|zsh)$/i;

export const STRIPE_SIGNATURE =
  /constructEvent(?:Async)?\s*\(|verifyStripeSignature\s*\(/;

export const STRIPE_SIG_CUSTOM =
  /stripe-signature/i;

export const STRIPE_HMAC =
  /HMAC-SHA256|hmac[-_]?sha[-_]?256|crypto\.subtle\.verify|createHmac\s*\(/i;

export const RESEND_SVIX =
  /resendWebhook|svix-signature|svix\.verify|new\s+Webhook\s*\(|resend.*webhook/i;

export const STRIPE_IDEMPOTENCY =
  /stripe_events|stripe_webhook_events|event\.id|event_id|idempoten|processed_events|already processed|duplicate delivery|onConflict.*event|claimStripeEvent|\bduplicate\b/i;

export const RAW_BODY =
  /\.text\s*\(\s*\)|rawBody|getRawBody|buffer\s*\(\s*req|req\.body\b/;

export function matchingPair(src: string, openIndex: number): number {
  const open = src[openIndex];
  const close = open === "(" ? ")" : open === "{" ? "}" : open === "[" ? "]" : "";
  if (!close) return -1;
  let depth = 0;
  let inS = false;
  let inD = false;
  let inT = false;
  for (let i = openIndex; i < src.length; i++) {
    const c = src[i];
    if (inS) {
      if (c === "\\") {
        i += 1;
        continue;
      }
      if (c === "'") inS = false;
      continue;
    }
    if (inD) {
      if (c === "\\") {
        i += 1;
        continue;
      }
      if (c === '"') inD = false;
      continue;
    }
    if (inT) {
      if (c === "\\") {
        i += 1;
        continue;
      }
      if (c === "`") inT = false;
      continue;
    }
    if (c === "'") {
      inS = true;
      continue;
    }
    if (c === '"') {
      inD = true;
      continue;
    }
    if (c === "`") {
      inT = true;
      continue;
    }
    if (c === open) depth += 1;
    else if (c === close) {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

/** Span of the HTTP handler body (Deno.serve callback or exported GET/POST/...). */
export function handlerSpan(src: string): { start: number; end: number } | undefined {
  const starts = [
    /Deno\.serve\s*\(/,
    /export\s+async\s+function\s+(?:GET|POST|PUT|PATCH|DELETE)\b/,
    /export\s+function\s+(?:GET|POST|PUT|PATCH|DELETE)\b/,
    /export\s+const\s+(?:GET|POST|PUT|PATCH|DELETE)\s*=/,
  ];
  let hit = -1;
  for (const re of starts) {
    const idx = src.search(re);
    if (idx >= 0 && (hit < 0 || idx < hit)) hit = idx;
  }
  if (hit < 0) return undefined;
  const brace = src.indexOf("{", hit);
  if (brace < 0) return undefined;
  const end = matchingPair(src, brace);
  if (end < 0) return undefined;
  return { start: brace, end };
}
