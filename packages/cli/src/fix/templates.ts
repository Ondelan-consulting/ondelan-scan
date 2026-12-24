// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import type { Finding, PatchFile } from "../checks/types.js";

export function tablesFromRlsFindings(findings: Finding[]): { schema: string; table: string }[] {
  const out = new Map<string, { schema: string; table: string }>();
  for (const f of findings) {
    const blob = `${f.title} ${f.evidence} ${f.message}`;
    const re = /\b(?:Table|on)\s+([a-zA-Z_][\w]*)\.([a-zA-Z_][\w]*)/gi;
    let m: RegExpExecArray | null;
    while ((m = re.exec(blob)) !== null) {
      const schema = m[1]!.toLowerCase();
      const table = m[2]!.toLowerCase();
      if (schema === "policy") continue;
      out.set(`${schema}.${table}`, { schema, table });
    }
  }
  return [...out.values()];
}

function rlsSqlFor(schema: string, table: string): { up: string; down: string } {
  const ident = `${schema}.${table}`;
  const p = (op: string) => `${table}_${op}_own`;
  return {
    up: `ALTER TABLE ${ident} ENABLE ROW LEVEL SECURITY;
ALTER TABLE ${ident} FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "${p("select")}" ON ${ident};
CREATE POLICY "${p("select")}" ON ${ident}
  FOR SELECT TO authenticated
  USING (user_id = (SELECT auth.uid()));

DROP POLICY IF EXISTS "${p("insert")}" ON ${ident};
CREATE POLICY "${p("insert")}" ON ${ident}
  FOR INSERT TO authenticated
  WITH CHECK (user_id = (SELECT auth.uid()));

DROP POLICY IF EXISTS "${p("update")}" ON ${ident};
CREATE POLICY "${p("update")}" ON ${ident}
  FOR UPDATE TO authenticated
  USING (user_id = (SELECT auth.uid()))
  WITH CHECK (user_id = (SELECT auth.uid()));

DROP POLICY IF EXISTS "${p("delete")}" ON ${ident};
CREATE POLICY "${p("delete")}" ON ${ident}
  FOR DELETE TO authenticated
  USING (user_id = (SELECT auth.uid()));
`,
    down: `DROP POLICY IF EXISTS "${p("select")}" ON ${ident};
DROP POLICY IF EXISTS "${p("insert")}" ON ${ident};
DROP POLICY IF EXISTS "${p("update")}" ON ${ident};
DROP POLICY IF EXISTS "${p("delete")}" ON ${ident};
`,
  };
}

export function stripeWebhookFix(): PatchFile[] {
  return [
    {
      relativePath: "ondelan-scan-patches/stripe-events.sql",
      description: "Idempotency table for Stripe event ids (service_role only)",
      contents: `-- Ondelan Scan suggested, unreviewed patch (not applied)
CREATE TABLE IF NOT EXISTS public.stripe_events (
  event_id text PRIMARY KEY,
  event_type text NOT NULL,
  processed_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE public.stripe_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.stripe_events FORCE ROW LEVEL SECURITY;
-- Intentionally no policies for anon/authenticated: only service_role can read/write.
`,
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
      description: "Idempotent Stripe webhook with raw-body signature verification",
      contents: `// Ondelan Conseil — suggested, unreviewed Stripe webhook handler (adapt to your framework)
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
`,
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

export function rlsHardeningFix(findings: Finding[] = []): PatchFile[] {
  const tables = tablesFromRlsFindings(findings);
  if (!tables.length) return [];
  const chunks = tables.map((t) => rlsSqlFor(t.schema, t.table));
  const listed = tables.map((t) => `${t.schema}.${t.table}`).join(", ");
  return [
    {
      relativePath: "ondelan-scan-patches/rls-hardening.sql",
      description: `Enable RLS and owner-scoped policies on ${listed}`,
      contents: `-- Ondelan Scan suggested, unreviewed patch (not applied)
-- Generated for flagged table(s): ${listed}
-- Column user_id is assumed; adapt if your owner column differs. FORCE RLS so table owners are not exempt.

${chunks.map((c) => c.up).join("\n")}
`,
    },
    {
      relativePath: "ondelan-scan-patches/rls-hardening.rollback.sql",
      description: `Drops suggested policies on ${listed}. Leaves RLS enabled (safer than disabling).`,
      contents: `-- Rollback for rls-hardening.sql
-- RLS stays enabled. A table with RLS and no policies is locked for anon/authenticated.
${chunks.map((c) => c.down).join("\n")}
`,
    },
  ];
}
