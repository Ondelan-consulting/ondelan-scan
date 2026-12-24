// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { net } from "../../net.js";
import { redactSecret } from "../../redact.js";
import { finding, type Check, type Finding } from "../types.js";

const MAX_REQUESTS = 40;
const GAP_MS = 200;

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

const check: Check = {
  meta: {
    id: "active-anon-read",
    title: "Anon key can read rows or list storage (opt-in, read-only)",
    severity: "critical",
    category: "active",
    description:
      "After ownership proof, sends GET requests with the anon key to the owner's Supabase REST API to see which tables return rows. No writes, no deletes, no brute force.",
    modes: ["active"],
    references: [
      {
        title: "CVE-2025-48757 (Lovable RLS exposure)",
        url: "https://nvd.nist.gov/vuln/detail/CVE-2025-48757",
      },
    ],
  },
  async detect(ctx) {
    if (!ctx.active) return [];
    const origin = ctx.active.origin.replace(/\/$/, "");
    const anon = ctx.active.anonKey;
    if (!anon) {
      return [
        finding(check.meta, {
          severity: "low",
          title: "Active scan skipped: no anon key",
          evidence: origin,
          message:
            "Pass --anon-key (the public anon key is designed to be public) to probe which tables the anonymous role can read.",
          fix: "Re-run with --anon-key from NEXT_PUBLIC_SUPABASE_ANON_KEY. Do not pass the service_role key.",
        }),
      ];
    }

    const findings: Finding[] = [];
    const headers: Record<string, string> = {
      apikey: anon,
      authorization: `Bearer ${anon}`,
      accept: "application/json",
      "user-agent": "ondelan-scan/0.1 (active-read-only)",
      prefer: "count=exact",
    };

    const fetchFn = ctx.active.fetch ?? net.fetch;
    let used = 0;

    const openApiUrl = `${origin}/rest/v1/`;
    let spec: { paths?: Record<string, unknown> } = {};
    try {
      const res = await fetchFn(openApiUrl, { method: "GET", headers, redirect: "error" });
      used++;
      if (res.ok) {
        const json = (await res.json()) as { paths?: Record<string, unknown> };
        spec = json;
      }
    } catch {
      /* OpenAPI may be disabled */
    }

    const tables = Object.keys(spec.paths ?? {})
      .map((p) => p.replace(/^\//, "").split("/")[0] ?? "")
      .filter((t) => t && t !== "rpc" && !t.startsWith("{"));
    const unique = [...new Set(tables)].slice(0, 30);

    for (const table of unique) {
      if (used >= MAX_REQUESTS) break;
      await sleep(GAP_MS);
      used++;
      const url = `${origin}/rest/v1/${encodeURIComponent(table)}?select=*&limit=1`;
      try {
        const res = await fetchFn(url, { method: "GET", headers, redirect: "error" });
        if (res.status === 200) {
          const text = await res.text();
          let rows = 0;
          try {
            const parsed = JSON.parse(text) as unknown;
            rows = Array.isArray(parsed) ? parsed.length : 0;
          } catch {
            rows = text.trim().startsWith("[") ? 1 : 0;
          }
          const range = res.headers.get("content-range") ?? "";
          const exposed = rows > 0 || /\/[1-9]/.test(range) || /\d+-\d+\//.test(range);
          if (exposed) {
            findings.push(
              finding(check.meta, {
                title: `Anon can read ${table}`,
                evidence: `GET ${origin}/rest/v1/${table}?select=*&limit=1 -> HTTP ${res.status} content-range=${range || "n/a"} (anon key ${redactSecret(anon)})`,
                message: `The anonymous role received a 200 with data (or a non-zero content-range) for ${table}. This is the CVE-2025-48757 class: RLS missing or USING (true). The request was GET-only.`,
                fix: `Enable RLS on public.${table}, FORCE it, and replace open policies with uid-scoped ones. Then re-run --active.`,
              }),
            );
          }
        }
      } catch {
        /* skip unreachable table */
      }
    }

    if (used < MAX_REQUESTS) {
      await sleep(GAP_MS);
      used++;
      try {
        const res = await fetchFn(`${origin}/storage/v1/bucket`, {
          method: "GET",
          headers,
          redirect: "error",
        });
        if (res.ok) {
          const buckets = (await res.json()) as { name?: string; public?: boolean }[];
          for (const b of buckets) {
            if (b.public) {
              findings.push(
                finding(check.meta, {
                  ruleId: "public-bucket-live",
                  severity: "high",
                  title: `Anon sees public storage bucket ${b.name}`,
                  evidence: `GET ${origin}/storage/v1/bucket -> public bucket ${b.name}`,
                  message: "A public bucket is listable with the anon key.",
                  fix: "Mark the bucket private and add per-user object policies.",
                }),
              );
            }
          }
        }
      } catch {
        /* storage API optional */
      }
    }

    void used;
    return findings;
  },
};

export default check;
