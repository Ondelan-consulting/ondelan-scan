// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { redactSecret } from "../../redact.js";
import { evidence, type IndexedFile } from "../../walk.js";
import { finding, type Check, type Finding } from "../types.js";

interface Pattern {
  id: string;
  title: string;
  re: RegExp;
  jwtRole?: string;
}

const PATTERNS: Pattern[] = [
  { id: "stripe-secret", title: "Stripe secret key", re: /\bsk_(?:live|test)_[A-Za-z0-9]{8,}/g },
  { id: "stripe-restricted", title: "Stripe restricted key", re: /\brk_(?:live|test)_[A-Za-z0-9]{8,}/g },
  { id: "stripe-webhook", title: "Stripe webhook secret", re: /\bwhsec_[A-Za-z0-9]{8,}/g },
  { id: "anthropic", title: "Anthropic API key", re: /\bsk-ant-[A-Za-z0-9\-_]{8,}/g },
  { id: "openai-proj", title: "OpenAI API key", re: /\bsk-proj-[A-Za-z0-9\-_]{8,}/g },
  { id: "groq", title: "Groq API key", re: /\bgsk_[A-Za-z0-9]{8,}/g },
  { id: "supabase-secret", title: "Supabase secret key", re: /\bsb_secret_[A-Za-z0-9_-]{8,}/g },
  {
    id: "supabase-jwt",
    title: "Supabase service_role JWT",
    re: /\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g,
    jwtRole: "service_role",
  },
  { id: "openai-legacy", title: "OpenAI-style API key", re: /\bsk-[A-Za-z0-9]{20,}/g },
];

const PUBLIC_ENV_SECRET = /\b(?:NEXT_PUBLIC|VITE|PUBLIC)_[A-Z0-9_]*(?:SERVICE_ROLE|SECRET|SECRET_KEY|PRIVATE)[A-Z0-9_]*\b/g;

function decodeJwtPayload(token: string): Record<string, unknown> | undefined {
  const parts = token.split(".");
  if (parts.length < 2 || !parts[1]) return undefined;
  try {
    const padded = parts[1].replace(/-/g, "+").replace(/_/g, "/") + "===".slice((parts[1].length + 3) % 4);
    const json = Buffer.from(padded, "base64").toString("utf8");
    return JSON.parse(json) as Record<string, unknown>;
  } catch {
    return undefined;
  }
}

function isClientExposure(file: IndexedFile): boolean {
  if (file.kind === "server" || file.kind === "migration") return false;
  if (file.kind === "env") return false;
  return true;
}

function envLineIsPublic(line: string): boolean {
  return /^(NEXT_PUBLIC_|VITE_|PUBLIC_)/.test(line.trim());
}

const check: Check = {
  meta: {
    id: "secrets-client-exposure",
    title: "Secret keys in client code or browser bundles",
    severity: "critical",
    category: "exposed-keys",
    description:
      "Flags Stripe/Supabase/LLM secret keys and service_role JWTs that would ship to the browser. Server-only files are not flagged as client exposure.",
    modes: ["static"],
    references: [
      {
        title: "Supabase service role is a secret",
        url: "https://supabase.com/docs/guides/api/api-keys",
      },
      {
        title: "Stripe secret keys",
        url: "https://docs.stripe.com/keys-best-practices",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];

    for (const file of ctx.files) {
      const publicEnv = file.kind === "env";
      const clienty = isClientExposure(file);

      if (publicEnv) {
        for (const m of file.content.matchAll(PUBLIC_ENV_SECRET)) {
          if (m.index === undefined) continue;
          findings.push(
            finding(check.meta, {
              ruleId: "public-env-secret-name",
              title: "Public env var name looks like a secret",
              evidence: evidence(file, m.index),
              message: `${m[0]} would be inlined into the client bundle. Anon/publishable keys are fine; service_role and Stripe secret keys are not.`,
              fix: "Rename the variable so it is not NEXT_PUBLIC_/VITE_/PUBLIC_, keep it server-only, rotate the key, and stop committing it.",
            }),
          );
        }
      }

      if (!clienty && file.kind !== "env") continue;

      for (const pattern of PATTERNS) {
        const re = new RegExp(pattern.re.source, pattern.re.flags.includes("g") ? pattern.re.flags : `${pattern.re.flags}g`);
        let m: RegExpExecArray | null;
        while ((m = re.exec(file.content)) !== null) {
          const raw = m[0];
          if (pattern.id === "openai-legacy" && (/^sk_(?:live|test)_/.test(raw) || raw.startsWith("sk-ant-") || raw.startsWith("sk-proj-"))) {
            continue;
          }
          if (pattern.jwtRole) {
            const payload = decodeJwtPayload(raw);
            const role = String(payload?.role ?? "");
            if (role === "anon" || role === "authenticated") continue;
            if (role !== "service_role" && role !== "supabase_admin") continue;
          }
          if (file.kind === "env" && !envLineIsPublic(lineContaining(file.content, m.index))) {
            continue;
          }
          if (!clienty) continue;

          findings.push(
            finding(check.meta, {
              ruleId: pattern.id,
              title: `${pattern.title} exposed to the client`,
              evidence: evidence(file, m.index),
              message: `${pattern.title} ${redactSecret(raw)} appears in ${file.kind} file ${file.relPath}. Anyone can extract it from the browser or a built bundle.`,
              fix: "Move the secret to a server-only env var (no NEXT_PUBLIC_/VITE_ prefix), rotate the leaked key, and keep service_role / Stripe sk_ keys off the client. Anon and pk_ keys are expected in the browser.",
            }),
          );
        }
      }
    }

    return findings;
  },
};

function lineContaining(content: string, index: number): string {
  const start = content.lastIndexOf("\n", index - 1) + 1;
  const end = content.indexOf("\n", index);
  return content.slice(start, end === -1 ? undefined : end);
}

export default check;
