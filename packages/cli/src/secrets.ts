// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { stripAnsi } from "./color.js";

/** Unified secret-material patterns. Identifiers (SERVICE_ROLE, env names) are not secrets. */

export interface SecretHit {
  id: string;
  title: string;
  value: string;
  index: number;
}

interface Spec {
  id: string;
  title: string;
  /** JavaScript regex with `g` for detectors. */
  js: RegExp;
  /** POSIX ERE fragment for `git grep -E`. */
  git: string;
}

export const SECRET_SPECS: Spec[] = [
  { id: "stripe-secret", title: "Stripe secret key", js: /\bsk_(?:live|test)_[A-Za-z0-9]{8,}/g, git: "sk_(live|test)_[A-Za-z0-9]{8,}" },
  { id: "stripe-restricted", title: "Stripe restricted key", js: /\brk_(?:live|test)_[A-Za-z0-9]{8,}/g, git: "rk_(live|test)_[A-Za-z0-9]{8,}" },
  { id: "stripe-webhook", title: "Stripe webhook secret", js: /\bwhsec_[A-Za-z0-9]{8,}/g, git: "whsec_[A-Za-z0-9]{8,}" },
  { id: "anthropic", title: "Anthropic API key", js: /\bsk-ant-[A-Za-z0-9_-]{8,}/g, git: "sk-ant-[A-Za-z0-9_-]{8,}" },
  { id: "openai-proj", title: "OpenAI API key", js: /\bsk-proj-[A-Za-z0-9_-]{8,}/g, git: "sk-proj-[A-Za-z0-9_-]{8,}" },
  { id: "openai-legacy", title: "OpenAI-style API key", js: /\bsk-[A-Za-z0-9]{20,}/g, git: "sk-[A-Za-z0-9]{20,}" },
  { id: "groq", title: "Groq API key", js: /\bgsk_[A-Za-z0-9]{8,}/g, git: "gsk_[A-Za-z0-9]{8,}" },
  { id: "supabase-secret", title: "Supabase secret key", js: /\bsb_secret_[A-Za-z0-9_-]{8,}/g, git: "sb_secret_[A-Za-z0-9_-]{8,}" },
  { id: "supabase-publishable-secret", title: "Supabase secret (sbp_)", js: /\bsbp_[A-Za-z0-9]{8,}/g, git: "sbp_[A-Za-z0-9]{8,}" },
  { id: "github-pat", title: "GitHub PAT", js: /\bghp_[A-Za-z0-9]{20,}/g, git: "ghp_[A-Za-z0-9]{20,}" },
  { id: "github-fine-pat", title: "GitHub fine-grained PAT", js: /\bgithub_pat_[A-Za-z0-9_]{20,}/g, git: "github_pat_[A-Za-z0-9_]{20,}" },
  { id: "aws-access", title: "AWS access key", js: /\bAKIA[0-9A-Z]{16}\b/g, git: "AKIA[0-9A-Z]{16}" },
  { id: "slack", title: "Slack token", js: /\bxox[bpas]-[A-Za-z0-9-]{10,}/g, git: "xox[bpas]-[A-Za-z0-9-]{10,}" },
  { id: "google-ai", title: "Google API key", js: /\bAIza[A-Za-z0-9_-]{20,}/g, git: "AIza[A-Za-z0-9_-]{20,}" },
  {
    id: "postgres-url",
    title: "Postgres URL with password",
    js: /\bpostgres(?:ql)?:\/\/[^\s"'`/:]+:[^\s"'`@/]{4,}@[^\s"'`/]+[^\s"'`]*/g,
    git: "postgres(ql)?://[^[:space:]\"'/:]+[:][^[:space:]\"'@/]{4,}@[^[:space:]\"'/]+",
  },
  {
    id: "mysql-url",
    title: "MySQL URL with password",
    js: /\bmysql:\/\/[^\s"'`/:]+:[^\s"'`@/]+@[^\s"'`/]+[^\s"'`]*/g,
    git: "mysql://[^[:space:]\"'/:]+[:][^[:space:]\"'@/]+@[^[:space:]\"'/]+",
  },
  {
    id: "mongo-url",
    title: "MongoDB URL with password",
    js: /\bmongodb(?:\+srv)?:\/\/[^\s"'`/:]+:[^\s"'`@/]+@[^\s"'`/]+[^\s"'`]*/g,
    git: "mongodb(\\+srv)?://[^[:space:]\"'/:]+[:][^[:space:]\"'@/]+@[^[:space:]\"'/]+",
  },
  {
    id: "jwt",
    title: "JWT",
    js: /\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g,
    git: "eyJ[A-Za-z0-9_-]+\\.eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+",
  },
];

export const SECRETISH = new RegExp(SECRET_SPECS.map((s) => s.js.source).join("|"), "g");

export function gitHistoryPattern(): string {
  return SECRET_SPECS.map((s) => s.git).join("|");
}

export function decodeJwtPayload(token: string): Record<string, unknown> | undefined {
  const parts = token.split(".");
  if (parts.length < 2 || !parts[1]) return undefined;
  try {
    const padded = parts[1].replace(/-/g, "+").replace(/_/g, "/") + "===".slice((parts[1].length + 3) % 4);
    return JSON.parse(Buffer.from(padded, "base64").toString("utf8")) as Record<string, unknown>;
  } catch {
    return undefined;
  }
}

export function jwtRole(token: string): string {
  return String(decodeJwtPayload(token)?.role ?? "");
}

/** JWT roles that are designed to be public. Never treat these as secrets. */
const PUBLISHABLE_ROLES = new Set(["anon", "authenticated"]);

/** JWT roles that are key material. */
const SECRET_ROLES = new Set(["service_role", "supabase_admin"]);

export function isSupabasePublishableJwt(token: string): boolean {
  return PUBLISHABLE_ROLES.has(jwtRole(token));
}

export function isSupabaseSecretJwt(token: string): boolean {
  return SECRET_ROLES.has(jwtRole(token));
}

export function isSupabaseSecretKey(value: string): boolean {
  if (/^sb_secret_/.test(value)) return true;
  if (/^eyJ/.test(value)) return isSupabaseSecretJwt(value);
  return false;
}

/**
 * Cheap reject: most source files contain none of these prefixes.
 * Must include hyphenated LLM prefixes (`sk-proj-`, `sk-ant-`, legacy `sk-`)
 * as well as underscore Stripe prefixes (`sk_live_`). `sk_` alone misses
 * OpenAI/Anthropic keys, so a file with only those never reached SECRET_SPECS.
 */
const SECRET_PREFIX =
  /sk_|sk-|rk_|whsec_|gsk_|sb_secret_|sbp_|ghp_|github_pat_|AKIA|xox[bpas]-|AIza|postgres(?:ql)?:\/\/|mysql:\/\/|mongodb(?:\+srv)?:\/\/|eyJ/;

const LOOPBACK_HOST =
  /127\.\d{1,3}\.\d{1,3}\.\d{1,3}|\blocalhost\b|\b0\.0\.0\.0\b|\[::1\]|(?:^|[^:0-9a-fA-F])::1(?:[^:0-9a-fA-F]|$)/i;

/**
 * Local / loopback Postgres URLs used in tests and local Supabase.
 * Matches a full URL and git-grep / naive `split(":")` fragments that lost
 * `postgres:` (e.g. `//postgres:postgres@127.0.0.1:54322/postgres`).
 */
export function isLocalDevUrl(value: string): boolean {
  if (!value) return false;
  const s = stripAnsi(value);
  if (!LOOPBACK_HOST.test(s)) return false;
  return /postgres(?:ql)?/i.test(s);
}

/** Obvious placeholders and local-dev URLs are not secrets. */
export function isPlaceholderSecret(value: string): boolean {
  const v = value.trim();
  if (!v) return true;
  if (isLocalDevUrl(v)) return true;
  if (/^postgres(?:ql)?:\/\//i.test(v)) {
    if (/^postgres(?:ql)?:\/\/postgres:postgres@/i.test(v)) return true;
  }
  if (/:\/\/[^/@\s]+:(?:password|pass|user|username|secret|required)@/i.test(v)) return true;
  const payload = v.includes("://") ? (v.split("://")[1]?.split("@")[0] ?? v) : v;
  const material = payload.replace(
    /^(?:sk_(?:live|test)_|rk_(?:live|test)_|whsec_|sk-ant-|sk-proj-|gsk_|sb_secret_|sbp_|ghp_|github_pat_|xox[bpas]-)/i,
    "",
  );
  if (/^x+$/i.test(material) || /^x{4,}/i.test(material)) return true;
  if (/example|changeme|placeholder|your_/i.test(material)) return true;
  if (/\bxxxx\b/i.test(material)) return true;
  if (/^<[^>]+>$/.test(v) || /<your[^>]*>/i.test(v)) return true;
  return false;
}

export function matchSecrets(content: string): SecretHit[] {
  if (!SECRET_PREFIX.test(content)) return [];
  const hits: SecretHit[] = [];
  for (const spec of SECRET_SPECS) {
    const re = spec.js;
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(content)) !== null) {
      const value = m[0];
      if (spec.id === "openai-legacy" && (/^sk_(?:live|test)_/.test(value) || value.startsWith("sk-ant-") || value.startsWith("sk-proj-"))) {
        continue;
      }
      if (spec.id === "jwt") {
        // Anon / publishable JWTs are public by design. Flag only service_role key material.
        if (!isSupabaseSecretJwt(value)) continue;
      }
      if (spec.id === "supabase-publishable-secret" && /^sb_publishable_/.test(value)) {
        continue;
      }
      if (isPlaceholderSecret(value)) continue;
      hits.push({ id: spec.id, title: spec.title, value, index: m.index });
    }
  }
  return hits;
}

export function containsSecretMaterial(content: string): boolean {
  return matchSecrets(content).length > 0;
}
