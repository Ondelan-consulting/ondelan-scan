// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { AUTH_CHECK, LLM_CALL, LLM_IMPORT, has } from "../_shared/text.js";
import { finding, type Check, type Finding } from "../types.js";

function parseDisabledJwt(toml: string): string[] {
  const names: string[] = [];
  const re = /\[functions\.([^\]]+)\]([\s\S]*?)(?=\n\[|\s*$)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(toml)) !== null) {
    const body = m[2] ?? "";
    if (/verify_jwt\s*=\s*false/i.test(body)) names.push(m[1]!);
  }
  return names;
}

const check: Check = {
  meta: {
    id: "edge-verify-jwt",
    skill: "S6",
    title: "Edge Function with verify_jwt=false using the service key",
    severity: "critical",
    category: "unauthenticated-routes",
    description: "Parses supabase/config.toml for verify_jwt = false and flags functions that still use SERVICE_ROLE_KEY.",
    modes: ["static"],
    references: [
      {
        title: "Scan of public Supabase repos: open Edge Functions",
        url: "https://dev.to/tahsan_ferdous_f9d8ea698b/i-scanned-200-public-vibe-coded-apps-half-the-supabase-ones-expose-their-database-tags-security-4e1j",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    const toml = ctx.files.find((f) => f.relPath.replace(/\\/g, "/").endsWith("supabase/config.toml"));
    const disabled = new Set(toml ? parseDisabledJwt(toml.content) : []);
    if (toml) {
      for (const name of disabled) {
        const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const headerIdx = toml.content.search(new RegExp(`\\[functions\\.${escaped}\\]`));
        const sliceStart = headerIdx >= 0 ? headerIdx : 0;
        const jwtRel = toml.content.slice(sliceStart).search(/verify_jwt\s*=\s*false/i);
        const idx = jwtRel >= 0 ? sliceStart + jwtRel : sliceStart;
        findings.push(
          finding(check.meta, {
            ruleId: "verify-jwt-false",
            title: `Edge Function ${name} has verify_jwt = false`,
            evidence: evidence(toml, idx),
            message: `${name} is callable without a user JWT at the gateway. The function must authenticate itself.`,
            fix: "Set verify_jwt = true, or keep it false only for webhooks that verify a provider signature. Suggested, unreviewed.",
          }),
        );
      }
    }

    for (const file of ctx.files) {
      const rel = file.relPath.replace(/\\/g, "/");
      const fn = /supabase\/functions\/([^/]+)\//.exec(rel);
      if (!fn) continue;
      const name = fn[1]!;
      const usesService = /SERVICE_ROLE|service_role|sb_secret_/.test(file.content);
      const open = disabled.has(name) || /verify_jwt\s*=\s*false/i.test(file.content);
      if (usesService && (open || !has(file.content, AUTH_CHECK))) {
        findings.push(
          finding(check.meta, {
            ruleId: "open-service-role-fn",
            title: `Function ${name} uses the service key without a user check`,
            evidence: evidence(file, file.content.search(/SERVICE_ROLE|service_role/)),
            message: "Anyone who can hit this function acts as the database owner. Pairing verify_jwt = false with SERVICE_ROLE_KEY is the S6 incident pattern.",
            fix: "Use the anon/user client plus getUser(), or verify_jwt = true. Never take row ids from the client while using service_role. Suggested, unreviewed.",
          }),
        );
      }
      if (open && (has(file.content, LLM_CALL) || has(file.content, LLM_IMPORT))) {
        findings.push(
          finding(check.meta, {
            ruleId: "open-llm-fn",
            title: `LLM Edge Function ${name} is open (S13)`,
            category: "llm-spend",
            evidence: evidence(file, 0),
            message: "An unauthenticated LLM function is a bill-abuse endpoint (Sekrd, Oct 2026).",
            fix: "Require a user, a per-user rate limit, and a spend cap before the provider call. Suggested, unreviewed.",
          }),
        );
      }
    }
    return findings;
  },
};

export default check;
