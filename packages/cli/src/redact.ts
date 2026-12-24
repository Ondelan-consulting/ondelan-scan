// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

const SECRETISH =
  /\b(?:sk_(?:live|test)_[A-Za-z0-9]+|rk_(?:live|test)_[A-Za-z0-9]+|whsec_[A-Za-z0-9]+|sk-ant-[A-Za-z0-9_-]+|sk-proj-[A-Za-z0-9_-]+|gsk_[A-Za-z0-9]+|AIza[A-Za-z0-9_-]{8,}|sb_secret_[A-Za-z0-9_-]+|sbp_[A-Za-z0-9]+|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+|AKIA[0-9A-Z]{16}|xox[bpas]-[A-Za-z0-9-]+|Bearer [A-Za-z0-9._\-=]+|postgres(?:ql)?:\/\/[^\s"'`]+|mysql:\/\/[^\s"'`]+|mongodb(?:\+srv)?:\/\/[^\s"'`]+|redis:\/\/[^\s"'`]+|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)/g;

const KNOWN_PREFIXES = [
  "sk_live_",
  "sk_test_",
  "rk_live_",
  "rk_test_",
  "whsec_",
  "sk-ant-",
  "sk-proj-",
  "sb_secret_",
  "sbp_",
  "gsk_",
  "AIza",
  "ghp_",
  "github_pat_",
  "AKIA",
  "xoxb-",
  "xoxp-",
  "xoxa-",
  "xoxs-",
  "Bearer ",
  "postgresql://",
  "postgres://",
  "mysql://",
  "mongodb+srv://",
  "mongodb://",
  "redis://",
] as const;

/** Keep a vendor prefix (or first 4 chars) plus the last 4 characters. */
export function redactSecret(value: string): string {
  if (!value) return "";
  if (value.length <= 8) return "****";
  const last4 = value.slice(-4);
  for (const prefix of KNOWN_PREFIXES) {
    if (value.startsWith(prefix) && value.length > prefix.length + 4) {
      return `${prefix}…${last4}`;
    }
  }
  if (value.startsWith("eyJ")) {
    return `eyJ…${last4}`;
  }
  return `${value.slice(0, 4)}…${last4}`;
}

export function redactConnectionString(value: string): string {
  try {
    const withProto = value.includes("://") ? value : `postgres://${value}`;
    const u = new URL(withProto);
    const host = u.hostname ? redactSecret(u.hostname) : "";
    const user = u.username ? redactSecret(u.username) : "";
    return `${u.protocol}//${user}@${host}/…`;
  } catch {
    return redactSecret(value);
  }
}

export function redactText(text: string): string {
  return text.replace(SECRETISH, (m) => redactSecret(m));
}

export function looksLikeSecret(value: string): boolean {
  SECRETISH.lastIndex = 0;
  return SECRETISH.test(value);
}

/** Recursively redact secret-shaped strings in JSON-able values (reports, errors). */
export function redactDeep<T>(value: T): T {
  if (typeof value === "string") return redactText(value) as T;
  if (Array.isArray(value)) return value.map((v) => redactDeep(v)) as T;
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = redactDeep(v);
    }
    return out as T;
  }
  return value;
}
