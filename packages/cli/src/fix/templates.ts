// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { parseCreatedTables, replaySchema, isTempRelation } from "../checks/_shared/sql.js";
import type { Finding, PatchFile } from "../checks/types.js";
import type { IndexedFile } from "../walk.js";

const SKIP_REL = new Set(["auth.uid", "pg_class.relrowsecurity"]);
const SKIP_SCHEMA = new Set(["policy", "auth", "pg_class", "pg_policies", "pg_catalog"]);
const SKIP_TABLE = new Set(["relrowsecurity", "uid", "reloptions", "qual"]);

export const OWNER_COLUMN_CANDIDATES = [
  "user_id",
  "owner_id",
  "author_id",
  "profile_id",
  "account_id",
  "created_by",
] as const;

export function tablesFromRlsFindings(findings: Finding[]): { schema: string; table: string }[] {
  const out = new Map<string, { schema: string; table: string }>();
  const consider = (schema: string, table: string) => {
    const s = schema.toLowerCase();
    const t = table.toLowerCase();
    if (!s || !t) return;
    if (SKIP_REL.has(`${s}.${t}`) || SKIP_SCHEMA.has(s) || SKIP_TABLE.has(t)) return;
    if (isTempRelation(s, t)) return;
    out.set(`${s}.${t}`, { schema: s, table: t });
  };
  for (const f of findings) {
    const blob = `${f.title}\n${f.evidence}\n${f.message}`;
    const labeled = /\b(?:Table|on)\s+([a-zA-Z_][\w]*)\.([a-zA-Z_][\w]*)/gi;
    let m: RegExpExecArray | null;
    while ((m = labeled.exec(blob)) !== null) {
      consider(m[1]!, m[2]!);
    }
    const fromEvidence = /^([a-zA-Z_][\w]*)\.([a-zA-Z_][\w]*)\b/.exec(f.evidence.trim());
    if (fromEvidence) consider(fromEvidence[1]!, fromEvidence[2]!);
  }
  return [...out.values()];
}

function ownerColumn(columns: string[]): string | undefined {
  const set = new Set(columns.map((c) => c.toLowerCase()));
  return OWNER_COLUMN_CANDIDATES.find((c) => set.has(c));
}

function rlsTodoFor(schema: string, table: string, reason: string): { up: string; down: string } {
  const ident = `${schema}.${table}`;
  return {
    up: `-- TODO: ${ident}: ${reason}
-- Do NOT add extra policies here. Postgres ORs policies for the same command/role,
-- so a guessed insert/update policy would let any authenticated user attach
-- themselves to this table.
-- Review the existing policies (or the GRANT/REVOKE on this table) and replace or
-- tighten them in a human-reviewed migration. Suggested, unreviewed.
`,
    down: `-- ${ident}: no generated policies to roll back.
`,
  };
}

function rlsSqlFor(
  schema: string,
  table: string,
  owner: string | undefined,
  opts: { alreadyProtected: boolean; temporary: boolean },
): { up: string; down: string } {
  const ident = `${schema}.${table}`;
  if (opts.temporary || isTempRelation(schema, table)) {
    return {
      up: `-- SKIP: ${ident} looks like a TEMP / pg_temp table. Session-only; no patch.
`,
      down: `-- ${ident}: temp table, skipped.
`,
    };
  }
  if (opts.alreadyProtected) {
    return rlsTodoFor(
      schema,
      table,
      "already has RLS enabled and/or existing policies. A new permissive policy would be OR'd with them.",
    );
  }
  if (!owner) {
    return {
      up: `-- TODO: no owner column (${OWNER_COLUMN_CANDIDATES.join(", ")}) found on ${ident}.
-- ENABLE/FORCE RLS without guessed policies so anon/authenticated cannot read rows until you add a real owner check.
ALTER TABLE ${ident} ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${ident} FORCE ROW LEVEL SECURITY;
`,
      down: `-- ${ident}: RLS left enabled (safer than disabling). No policies were generated.
`,
    };
  }
  const p = (op: string) => `${table}_${op}_own`;
  return {
    up: `ALTER TABLE ${ident} ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${ident} FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "${p("select")}" ON ${ident};
CREATE POLICY "${p("select")}" ON ${ident}
  FOR SELECT TO authenticated
  USING (${owner} = (SELECT auth.uid()));

DROP POLICY IF EXISTS "${p("insert")}" ON ${ident};
CREATE POLICY "${p("insert")}" ON ${ident}
  FOR INSERT TO authenticated
  WITH CHECK (${owner} = (SELECT auth.uid()));

DROP POLICY IF EXISTS "${p("update")}" ON ${ident};
CREATE POLICY "${p("update")}" ON ${ident}
  FOR UPDATE TO authenticated
  USING (${owner} = (SELECT auth.uid()))
  WITH CHECK (${owner} = (SELECT auth.uid()));

DROP POLICY IF EXISTS "${p("delete")}" ON ${ident};
CREATE POLICY "${p("delete")}" ON ${ident}
  FOR DELETE TO authenticated
  USING (${owner} = (SELECT auth.uid()));
`,
    down: `DROP POLICY IF EXISTS "${p("select")}" ON ${ident};
DROP POLICY IF EXISTS "${p("insert")}" ON ${ident};
DROP POLICY IF EXISTS "${p("update")}" ON ${ident};
DROP POLICY IF EXISTS "${p("delete")}" ON ${ident};
`,
  };
}

export type WebhookRuntime = "deno" | "next";

export function detectWebhookRuntime(files: IndexedFile[] = []): WebhookRuntime {
  const deno = files.some((f) => {
    const n = f.relPath.replace(/\\/g, "/");
    return (
      /supabase\/functions\//i.test(n) ||
      /Deno\.serve\s*\(/.test(f.content) ||
      /from\s+["']https:\/\/esm\.sh\//.test(f.content)
    );
  });
  return deno ? "deno" : "next";
}

const STRIPE_EVENTS_SQL = `-- Ondelan Scan suggested, unreviewed patch (not applied)
CREATE TABLE IF NOT EXISTS public.stripe_events (
  event_id text PRIMARY KEY,
  event_type text NOT NULL,
  processed_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.stripe_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.stripe_events FORCE ROW LEVEL SECURITY;
-- Intentionally no policies for anon/authenticated: only service_role can read/write.
`;

const NEXT_STRIPE_HANDLER = `// Ondelan Conseil — suggested, unreviewed Stripe webhook handler (Next.js / Node)
// Signature verification MUST use the raw body. Claim event.id before side effects.

import { NextRequest, NextResponse } from "next/server";
import Stripe from "stripe";
import { createClient } from "@supabase/supabase-js";

export const runtime = "nodejs";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

const supabaseAdmin = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL!,
  process.env.SUPABASE_SERVICE_ROLE_KEY!,
  { auth: { persistSession: false, autoRefreshToken: false } },
);

export async function POST(req: NextRequest) {
  const signature = req.headers.get("stripe-signature");
  if (!signature) {
    return NextResponse.json({ error: "Missing stripe-signature" }, { status: 400 });
  }

  const rawBody = await req.text();
  let event: Stripe.Event;
  try {
    event = stripe.webhooks.constructEvent(
      rawBody,
      signature,
      process.env.STRIPE_WEBHOOK_SECRET!,
    );
  } catch (err) {
    console.error("Stripe signature verification failed:", (err as Error).message);
    return NextResponse.json({ error: "Invalid signature" }, { status: 400 });
  }

  const { error: claimErr } = await supabaseAdmin
    .from("stripe_events")
    .insert({ event_id: event.id, event_type: event.type });

  if (claimErr) {
    if (claimErr.code === "23505") {
      return NextResponse.json({ received: true, duplicate: true }, { status: 200 });
    }
    return NextResponse.json({ error: "Database error" }, { status: 500 });
  }

  try {
    switch (event.type) {
      case "checkout.session.completed": {
        // Map price IDs on the server. Never trust a plan name from the client.
        break;
      }
      default:
        break;
    }
    return NextResponse.json({ received: true }, { status: 200 });
  } catch (err) {
    await supabaseAdmin.from("stripe_events").delete().eq("event_id", event.id);
    console.error(\`Webhook handler failed for \${event.id}:\`, err);
    return NextResponse.json({ error: "Processing failed" }, { status: 500 });
  }
}
`;

const DENO_STRIPE_HANDLER = `// Ondelan Conseil — suggested, unreviewed Stripe webhook handler (Deno / Supabase Edge)
// Signature verification MUST use the raw body. Claim event.id before side effects.

import Stripe from "https://esm.sh/stripe@14?target=deno";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const stripe = new Stripe(Deno.env.get("STRIPE_SECRET_KEY")!, { apiVersion: "2024-06-20" });

const supabaseAdmin = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
  { auth: { persistSession: false, autoRefreshToken: false } },
);

Deno.serve(async (req) => {
  const signature = req.headers.get("stripe-signature");
  if (!signature) {
    return new Response(JSON.stringify({ error: "Missing stripe-signature" }), { status: 400 });
  }

  const rawBody = await req.text();
  let event: Stripe.Event;
  try {
    event = await stripe.webhooks.constructEventAsync(
      rawBody,
      signature,
      Deno.env.get("STRIPE_WEBHOOK_SECRET")!,
    );
  } catch (err) {
    console.error("Stripe signature verification failed:", (err as Error).message);
    return new Response(JSON.stringify({ error: "Invalid signature" }), { status: 400 });
  }

  const { error: claimErr } = await supabaseAdmin
    .from("stripe_events")
    .insert({ event_id: event.id, event_type: event.type });

  if (claimErr) {
    if (claimErr.code === "23505") {
      return new Response(JSON.stringify({ received: true, duplicate: true }), { status: 200 });
    }
    return new Response(JSON.stringify({ error: "Database error" }), { status: 500 });
  }

  try {
    switch (event.type) {
      case "checkout.session.completed": {
        break;
      }
      default:
        break;
    }
    return new Response(JSON.stringify({ received: true }), { status: 200 });
  } catch (err) {
    await supabaseAdmin.from("stripe_events").delete().eq("event_id", event.id);
    console.error(\`Webhook handler failed for \${event.id}:\`, err);
    return new Response(JSON.stringify({ error: "Processing failed" }), { status: 500 });
  }
});
`;

export function stripeWebhookFix(files: IndexedFile[] = []): PatchFile[] {
  const runtime = detectWebhookRuntime(files);
  const deno = runtime === "deno";
  return [
    {
      relativePath: "ondelan-scan-patches/stripe-events.sql",
      description: "Idempotency table for Stripe event ids (service_role only)",
      contents: STRIPE_EVENTS_SQL,
    },
    {
      relativePath: "ondelan-scan-patches/stripe-events.rollback.sql",
      description: "Rollback for stripe_events table",
      contents: `-- Rollback for stripe-events.sql
DROP TABLE IF EXISTS public.stripe_events;
`,
    },
    {
      relativePath: "ondelan-scan-patches/stripe-webhook-handler.ts",
      description: deno
        ? "Idempotent Stripe webhook (Deno / Supabase Edge) with raw-body signature verification"
        : "Idempotent Stripe webhook (Next.js / Node) with raw-body signature verification",
      contents: deno ? DENO_STRIPE_HANDLER : NEXT_STRIPE_HANDLER,
    },
  ];
}

export function llmBudgetFix(): PatchFile[] {
  return [
    {
      relativePath: "ondelan-scan-patches/llm-usage.sql",
      description: "Per-user daily LLM usage ledger",
      contents: `-- Ondelan Scan suggested, unreviewed patch (not applied)
CREATE TABLE IF NOT EXISTS public.llm_usage_daily (
  user_id uuid NOT NULL,
  day date NOT NULL DEFAULT current_date,
  tokens_used integer NOT NULL DEFAULT 0,
  requests_today integer NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id, day)
);
ALTER TABLE public.llm_usage_daily ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.llm_usage_daily FORCE ROW LEVEL SECURITY;
-- No anon/authenticated policies: service_role only.
`,
    },
    {
      relativePath: "ondelan-scan-patches/llm-usage.rollback.sql",
      description: "Rollback for llm_usage_daily",
      contents: `-- Rollback for llm-usage.sql
DROP TABLE IF EXISTS public.llm_usage_daily;
`,
    },
    {
      relativePath: "ondelan-scan-patches/llm-budget-guard.ts",
      description: "Rate limit + daily token cap before calling the provider",
      contents: `// Ondelan Conseil — suggested LLM rate-limit and budget guard
import { createClient, type SupabaseClient } from "@supabase/supabase-js";

export interface BudgetConfig {
  maxRequestsPerMinute: number;
  maxDailyTokensPerUser: number;
  maxInputChars: number;
  maxOutputTokens: number;
}

const PLAN_LIMITS: Record<string, BudgetConfig> = {
  free: { maxRequestsPerMinute: 5, maxDailyTokensPerUser: 25_000, maxInputChars: 4_000, maxOutputTokens: 800 },
  starter: { maxRequestsPerMinute: 20, maxDailyTokensPerUser: 200_000, maxInputChars: 12_000, maxOutputTokens: 2_000 },
};

export async function enforceLlmBudget(
  supabaseAdmin: SupabaseClient,
  userId: string,
  plan: string,
  rawUserInput: string,
): Promise<{ ok: true; limits: BudgetConfig; sanitizedInput: string } | { ok: false; status: number; error: string }> {
  const limits = PLAN_LIMITS[plan] ?? PLAN_LIMITS.free;

  if (!rawUserInput || rawUserInput.trim().length === 0) {
    return { ok: false, status: 400, error: "Empty prompt" };
  }
  if (rawUserInput.length > limits.maxInputChars) {
    return { ok: false, status: 413, error: \`Input exceeds \${limits.maxInputChars} characters for your plan.\` };
  }

  const today = new Date().toISOString().slice(0, 10);
  const { data: row } = await supabaseAdmin
    .from("llm_usage_daily")
    .select("tokens_used, requests_today")
    .eq("user_id", userId)
    .eq("day", today)
    .maybeSingle();

  if (row && row.tokens_used >= limits.maxDailyTokensPerUser) {
    return { ok: false, status: 429, error: "Daily AI usage limit reached." };
  }

  const sanitizedInput = [
    "<untrusted_user_input>",
    rawUserInput.replace(/<\\/?untrusted_user_input>/gi, ""),
    "</untrusted_user_input>",
  ].join("\\n");

  return { ok: true, limits, sanitizedInput };
}

export async function recordLlmUsage(
  supabaseAdmin: SupabaseClient,
  userId: string,
  totalTokens: number,
): Promise<void> {
  const today = new Date().toISOString().slice(0, 10);
  const { data: existing } = await supabaseAdmin
    .from("llm_usage_daily")
    .select("tokens_used, requests_today")
    .eq("user_id", userId)
    .eq("day", today)
    .maybeSingle();

  await supabaseAdmin.from("llm_usage_daily").upsert({
    user_id: userId,
    day: today,
    tokens_used: (existing?.tokens_used ?? 0) + totalTokens,
    requests_today: (existing?.requests_today ?? 0) + 1,
  });
}

void createClient;
`,
    },
  ];
}

export function rlsHardeningFix(findings: Finding[] = [], files: IndexedFile[] = []): PatchFile[] {
  const tables = tablesFromRlsFindings(findings);
  if (!tables.length) return [];
  const parsed = files.length ? parseCreatedTables(files) : [];
  const colMap = new Map<string, string[]>(parsed.map((t) => [`${t.schema}.${t.name}`, t.columns]));
  const snap = files.length ? replaySchema(files) : undefined;
  const chunks = tables
    .filter((t) => {
      if (isTempRelation(t.schema, t.table)) return false;
      const key = `${t.schema}.${t.table}`;
      if (snap?.tempKeys.has(key) || snap?.tempKeys.has(`public.${t.table}`)) return false;
      return true;
    })
    .map((t) => {
      const key = `${t.schema}.${t.table}`;
      const cols = colMap.get(key) ?? [];
      const alreadyProtected = Boolean(
        snap && (snap.enabled.has(key) || [...snap.policies.values()].some((p) => `${p.schema}.${p.table}` === key)),
      );
      const temporary = Boolean(snap?.tempKeys.has(key) || isTempRelation(t.schema, t.table));
      return rlsSqlFor(t.schema, t.table, ownerColumn(cols), { alreadyProtected, temporary });
    });
  if (!chunks.length) return [];
  const listed = tables.map((t) => `${t.schema}.${t.table}`).join(", ");
  return [
    {
      relativePath: "ondelan-scan-patches/rls-hardening.sql",
      description: `RLS guidance for ${listed} (no guessed INSERT/UPDATE policies)`,
      contents: `-- Ondelan Scan suggested, unreviewed patch (not applied)
-- Generated for flagged table(s): ${listed}
-- ENABLE ROW LEVEL SECURITY is suggested only for real tables that lack it.
-- Insert/update policies are never generated for tables that already have RLS
-- or policies (Postgres ORs policies; a guessed owner check would
-- privilege-escalate membership tables).

${chunks.map((c) => c.up).join("\n")}
`,
    },
    {
      relativePath: "ondelan-scan-patches/rls-hardening.rollback.sql",
      description: `Rollback notes for ${listed}. Leaves RLS enabled (safer than disabling).`,
      contents: `-- Rollback for rls-hardening.sql
-- RLS stays enabled. A table with RLS and no policies is locked for anon/authenticated.
${chunks.map((c) => c.down).join("\n")}
`,
    },
  ];
}
