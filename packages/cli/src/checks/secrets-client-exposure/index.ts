// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { redactSecret } from "../../redact.js";
import { decodeJwtPayload, matchSecrets } from "../../secrets.js";
import { evidence, type IndexedFile } from "../../walk.js";
import { finding, type Check, type Finding } from "../types.js";

const PUBLIC_ENV_SECRET = /\b(?:NEXT_PUBLIC|VITE|PUBLIC)_[A-Z0-9_]*(?:SERVICE_ROLE|SECRET|SECRET_KEY|PRIVATE)[A-Z0-9_]*\b/g;

function isClientExposure(file: IndexedFile): boolean {
  return file.kind === "client" || file.kind === "bundle";
}

function envLineIsPublic(line: string): boolean {
  return /^(NEXT_PUBLIC_|VITE_|PUBLIC_)/.test(line.trim());
}

function lineContaining(content: string, index: number): string {
  const start = content.lastIndexOf("\n", index - 1) + 1;
  const end = content.indexOf("\n", index);
  return content.slice(start, end === -1 ? undefined : end);
}

const check: Check = {
  meta: {
    id: "secrets-client-exposure",
    title: "Secret keys in client code or browser bundles",
    severity: "critical",
    category: "exposed-keys",
    description:
      "Flags Stripe/Supabase/LLM secret keys, Google AIza keys, and postgres:// URLs with passwords that would ship to the browser. Server-only files are not flagged as client exposure.",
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

      for (const hit of matchSecrets(file.content)) {
        if (hit.id === "jwt") {
          const role = String(decodeJwtPayload(hit.value)?.role ?? "");
          if (role === "anon" || role === "authenticated") continue;
          if (role !== "service_role" && role !== "supabase_admin") continue;
        }
        if (file.kind === "env" && !envLineIsPublic(lineContaining(file.content, hit.index))) {
          continue;
        }

        findings.push(
          finding(check.meta, {
            ruleId: hit.id,
            title: `${hit.title} exposed to the client`,
            evidence: evidence(file, hit.index),
            message: `${hit.title} ${redactSecret(hit.value)} appears in ${file.kind} file ${file.relPath}. Anyone can extract it from the browser or a built bundle.`,
            fix: "Move the secret to a server-only env var (no NEXT_PUBLIC_/VITE_ prefix), rotate the leaked key, and keep service_role / Stripe sk_ keys off the client. Anon and pk_ keys are expected in the browser.",
          }),
        );
      }
    }

    return findings;
  },
};

export default check;
