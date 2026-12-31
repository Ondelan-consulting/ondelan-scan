// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { mkdirSync, mkdtempSync, writeFileSync, existsSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { describe, expect, it } from "vitest";
import { initSqlParser, parseCreatedTables, parsePolicies, rlsEnabledTables, sqlParserBackend } from "../src/checks/_shared/sql.js";
import { isLocalDevUrl, isPlaceholderSecret, matchSecrets } from "../src/secrets.js";
import { rlsHardeningFix, stripeWebhookFix } from "../src/fix/templates.js";
import { helpText, parseArgs } from "../src/parse-args.js";
import { renderTerminal } from "../src/reporters/terminal.js";
import { runScan } from "../src/engine.js";
import { runCli } from "../src/run-cli.js";
import { baseOpts } from "./helpers.js";
import type { Finding } from "../src/checks/types.js";
import type { IndexedFile } from "../src/walk.js";
import type { ScanReport } from "../src/reporters/types.js";

function git(cwd: string, args: string[]) {
  return spawnSync("git", args, { cwd, encoding: "utf8" });
}

function mem() {
  let out = "";
  const stream = {
    write(chunk: string | Uint8Array) {
      out += String(chunk);
      return true;
    },
  } as NodeJS.WritableStream;
  return { stream, text: () => out };
}

function sqlFiles(migrations: Record<string, string>): IndexedFile[] {
  return Object.entries(migrations).map(([name, content]) => ({
    absPath: `/tmp/supabase/migrations/${name}`,
    relPath: `supabase/migrations/${name}`,
    kind: "migration" as const,
    content,
  }));
}

function findingFor(table: string, extra: Partial<Finding> = {}): Finding {
  return {
    checkId: "supabase-policy-too-broad",
    title: `Policy x on public.${table} is always true`,
    severity: "critical",
    category: "rls-leaks",
    evidence: `supabase/migrations/001.sql:1`,
    message: `Table public.${table}`,
    fix: "review",
    ...extra,
  };
}

describe("LEA-37 --fix never privilege-escalates membership tables", () => {
  it("does not emit CREATE POLICY FOR INSERT/UPDATE on tables that already have RLS/policies", async () => {
    await initSqlParser();
    const files = sqlFiles({
      "001_members.sql": `
CREATE TABLE public.organization_members (
  organization_id uuid NOT NULL,
  profile_id uuid NOT NULL,
  role text NOT NULL
);
ALTER TABLE public.organization_members ENABLE ROW LEVEL SECURITY;
CREATE POLICY "deny_all" ON public.organization_members
  FOR ALL TO authenticated USING (false) WITH CHECK (false);
`,
    });
    const patches = rlsHardeningFix([findingFor("organization_members")], files);
    const body = patches.map((p) => p.contents).join("\n");
    expect(body).toMatch(/organization_members/);
    expect(body).toMatch(/TODO/);
    expect(body).not.toMatch(/CREATE POLICY "[^"]+" ON [\s\S]*FOR INSERT/);
    expect(body).not.toMatch(/CREATE POLICY "[^"]+" ON [\s\S]*FOR UPDATE/);
    expect(body).not.toMatch(/WITH CHECK \(profile_id = /);
  });

  it("does not ENABLE ROW LEVEL SECURITY on TEMP tables", async () => {
    await initSqlParser();
    const files = sqlFiles({
      "001_temp.sql": `
CREATE TEMP TABLE scratch (id uuid, profile_id uuid);
CREATE TEMPORARY TABLE also_scratch (id int);
`,
    });
    const patches = rlsHardeningFix(
      [
        findingFor("scratch", { title: "Table pg_temp.scratch is created without RLS" }),
        findingFor("also_scratch", { title: "Table pg_temp.also_scratch is created without RLS" }),
      ],
      files,
    );
    const body = patches.map((p) => p.contents).join("\n");
    expect(body).not.toMatch(/ALTER TABLE[\s\S]*ENABLE ROW LEVEL SECURITY/);
    expect(parseCreatedTables(files).some((t) => t.name === "scratch" || t.name === "also_scratch")).toBe(false);
  });

  it("SECURITY DEFINER snippets use SET search_path = ''", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lea37-def-"));
    mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
    writeFileSync(
      join(dir, "supabase/migrations/001.sql"),
      `CREATE FUNCTION public.bad() RETURNS boolean LANGUAGE sql SECURITY DEFINER AS $$ SELECT true; $$;\n`,
    );
    const result = await runScan(baseOpts(dir, { fix: true, noWrite: true }));
    expect(result.terminal).toMatch(/SET search_path = ''/);
    expect(result.terminal).not.toMatch(/SET search_path = public, pg_temp/);
  });

  it("prints the Stripe handler once and labels Deno vs Next.js", async () => {
    const next = stripeWebhookFix([]);
    expect(next.filter((p) => p.relativePath.endsWith("stripe-webhook-handler.ts"))).toHaveLength(1);
    expect(next.map((p) => p.contents).join("\n")).toMatch(/Next\.js \/ Node/);

    const denoFiles: IndexedFile[] = [
      {
        absPath: "/tmp/supabase/functions/stripe-webhook/index.ts",
        relPath: "supabase/functions/stripe-webhook/index.ts",
        kind: "server",
        content: "import Stripe from 'https://esm.sh/stripe'; Deno.serve(async (req) => new Response('ok'));",
      },
    ];
    const deno = stripeWebhookFix(denoFiles);
    const handler = deno.find((p) => p.relativePath.endsWith("stripe-webhook-handler.ts"));
    expect(handler?.contents).toMatch(/Deno \/ Supabase Edge/);
    expect(handler?.contents).toMatch(/Deno\.serve/);
    expect(handler?.contents).not.toMatch(/from "next\/server"/);
  });
});

describe("LEA-37 migration replay and deny/helper policies", () => {
  it("does not flag policies or tables a later migration dropped or replaced", async () => {
    await initSqlParser();
    const files = sqlFiles({
      "20240101000000_create.sql": `
CREATE TABLE public.legacy (id uuid PRIMARY KEY);
CREATE TABLE public.notes (id uuid PRIMARY KEY, user_id uuid);
ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY "open" ON public.notes FOR SELECT TO authenticated USING (true);
`,
      "20240201000000_fix.sql": `
DROP TABLE public.legacy;
DROP POLICY IF EXISTS "open" ON public.notes;
CREATE POLICY "own" ON public.notes FOR SELECT TO authenticated
  USING (user_id = (SELECT auth.uid()));
`,
    });
    expect(parseCreatedTables(files).some((t) => t.name === "legacy")).toBe(false);
    expect(parseCreatedTables(files).some((t) => t.name === "notes")).toBe(true);
    expect(rlsEnabledTables(files).has("public.notes")).toBe(true);
    const policies = parsePolicies(files);
    expect(policies.some((p) => p.name === "open" || p.usingTrue)).toBe(false);
    expect(policies.some((p) => p.hasAuthUid)).toBe(true);
  });

  it("treats USING (false) / WITH CHECK (false) as deny, not broad/anon-grant", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lea37-deny-"));
    mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
    writeFileSync(
      join(dir, "supabase/migrations/001.sql"),
      `CREATE TABLE public.organization_members (profile_id uuid);
ALTER TABLE public.organization_members ENABLE ROW LEVEL SECURITY;
CREATE POLICY "members_deny" ON public.organization_members
  FOR ALL TO authenticated USING (false) WITH CHECK (false);
CREATE POLICY "anon_deny" ON public.organization_members
  FOR ALL TO anon USING (false);
`,
    );
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["supabase-policy-too-broad"] }));
    expect(result.report.findings).toEqual([]);
  });

  it("treats ownership helpers and auth.uid() functions as ownership checks", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lea37-helper-"));
    mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
    writeFileSync(
      join(dir, "supabase/migrations/001.sql"),
      `CREATE FUNCTION public.is_org_member(org_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ''
AS $$ SELECT EXISTS (SELECT 1 FROM public.organization_members m WHERE m.user_id = auth.uid()); $$;
CREATE FUNCTION public.can_access_event(eid uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path TO ''
AS $$ SELECT auth.uid() IS NOT NULL; $$;
CREATE TABLE public.organization_members (organization_id uuid, user_id uuid);
CREATE TABLE public.events (id uuid);
CREATE TABLE public.profiles (id uuid);
ALTER TABLE public.organization_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
CREATE POLICY "members_select" ON public.organization_members
  FOR SELECT TO authenticated USING (public.is_org_member(organization_id));
CREATE POLICY "events_select" ON public.events
  FOR SELECT TO authenticated USING (can_access_event(id));
CREATE POLICY "auth_helper" ON public.profiles
  FOR SELECT TO authenticated USING (auth_is_owner(id));
`,
    );
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["supabase-policy-too-broad"] }));
    expect(result.report.findings.filter((f) => f.ruleId === "authenticated-no-uid")).toEqual([]);
  });
});

describe("LEA-37 skip non-production surfaces and placeholders", () => {
  it("does not flag TEMP tables or test/docs/seed files", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lea37-skip-"));
    mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
    mkdirSync(join(dir, "supabase/tests"), { recursive: true });
    mkdirSync(join(dir, "docs"), { recursive: true });
    mkdirSync(join(dir, "dev/seeds"), { recursive: true });
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(
      join(dir, "supabase/migrations/001.sql"),
      `CREATE TEMP TABLE scratch (id int);
CREATE TEMPORARY TABLE tmp_users (id int);
DROP TABLE scratch;
`,
    );
    writeFileSync(
      join(dir, "supabase/tests/rls.sql"),
      `CREATE TABLE public.test_only (id int);
CREATE POLICY "open" ON public.test_only FOR SELECT TO anon USING (true);
`,
    );
    writeFileSync(join(dir, "docs/cors.md"), "Set Access-Control-Allow-Origin: *\n");
    writeFileSync(join(dir, "dev/seeds/001.sql"), "DROP TABLE public.profiles;\n");
    writeFileSync(
      join(dir, "src/cors.test.ts"),
      `app.use(cors({ origin: '*' }));\nexpect(request.text.format).toEqual({ type: 'json_schema', strict: true });\n`,
    );
    const result = await runScan(
      baseOpts(dir, {
        noWrite: true,
        only: [
          "supabase-migration-rls",
          "supabase-policy-too-broad",
          "destructive-prod",
          "open-cors",
          "prompt-injection-concat",
        ],
      }),
    );
    expect(result.report.findings, JSON.stringify(result.report.findings, null, 2)).toEqual([]);
  });

  it("never flags .env.example or placeholder / localhost secrets", async () => {
    expect(isPlaceholderSecret("xxxx")).toBe(true);
    expect(isPlaceholderSecret("your_stripe_key")).toBe(true);
    expect(isPlaceholderSecret("postgres://postgres:postgres@127.0.0.1:5432/postgres")).toBe(true);
    expect(isPlaceholderSecret("postgres://user:secret@localhost:54322/app")).toBe(true);
    expect(isPlaceholderSecret("postgresql://user:password@host/database")).toBe(true);
    expect(matchSecrets('sk_test_examplechangeme\nSTRIPE=xxxx\n')).toEqual([]);
    expect(matchSecrets('sk_test_FAKEHISTORY000000000000000')).not.toEqual([]);

    const dir = mkdtempSync(join(tmpdir(), "lea37-envex-"));
    git(dir, ["init"]);
    git(dir, ["config", "user.email", "dev@example.com"]);
    git(dir, ["config", "user.name", "Dev"]);
    writeFileSync(join(dir, ".env.example"), "STRIPE_SECRET_KEY=sk_test_example\nDATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/postgres\n");
    git(dir, ["add", "-A"]);
    git(dir, ["commit", "-m", "examples"]);
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["agent-committed-secrets"] }));
    expect(result.report.findings.some((f) => f.ruleId === "tracked-secret-path")).toBe(false);
    expect(JSON.stringify(result.report.findings)).not.toMatch(/git rm --cached \.env\.example/);
  });

  it("dedupes secrets-git-history by fingerprint/path across commits", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lea37-hist-"));
    git(dir, ["init"]);
    git(dir, ["config", "user.email", "dev@example.com"]);
    git(dir, ["config", "user.name", "Dev"]);
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(join(dir, "src/app.ts"), 'const k = "sk_test_FAKEHISTORY000000000000000";\n');
    git(dir, ["add", "."]);
    git(dir, ["commit", "-m", "leak1"]);
    writeFileSync(join(dir, "src/app.ts"), 'const k = "sk_test_FAKEHISTORY000000000000000";\nconst n = 1;\n');
    git(dir, ["add", "."]);
    git(dir, ["commit", "-m", "leak2"]);
    writeFileSync(join(dir, "src/app.ts"), "const k = process.env.STRIPE_SECRET_KEY;\n");
    git(dir, ["add", "."]);
    git(dir, ["commit", "-m", "remove"]);
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["secrets-git-history"] }));
    const hist = result.report.findings.filter((f) => f.checkId === "secrets-git-history");
    expect(hist.length).toBe(1);
  });
});

describe("LEA-37 edge auth and narrow matchers", () => {
  it("skips _shared libraries, barrel re-exports, and tests; follows one import for auth", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lea37-edge-"));
    mkdirSync(join(dir, "supabase/functions/job/"), { recursive: true });
    mkdirSync(join(dir, "supabase/functions/_shared/"), { recursive: true });
    mkdirSync(join(dir, "supabase/functions/barrel/"), { recursive: true });
    writeFileSync(
      join(dir, "supabase/functions/_shared/auth.ts"),
      `export async function requireUser(req: Request) {
  const { data } = await client.auth.getUser();
  if (!data.user) throw new Error("no");
  return data.user;
}
export const SERVICE_ROLE = Deno.env.get("SERVICE_ROLE_KEY");
`,
    );
    writeFileSync(
      join(dir, "supabase/functions/_shared/index.ts"),
      `export * from "./auth.ts";\n`,
    );
    writeFileSync(
      join(dir, "supabase/functions/job/index.ts"),
      `import { requireUser } from "../_shared/auth.ts";
Deno.serve((req) => requireUser(req).then((u) => new Response(u.id)));
`,
    );
    writeFileSync(join(dir, "supabase/functions/barrel/index.ts"), `export * from "./other.ts";\n`);
    writeFileSync(
      join(dir, "supabase/functions/job/index.test.ts"),
      `Deno.serve(() => new Response("test")); const k = Deno.env.get("SERVICE_ROLE_KEY");\n`,
    );
    const result = await runScan(
      baseOpts(dir, { noWrite: true, only: ["unauthenticated-routes", "edge-verify-jwt"] }),
    );
    expect(result.report.findings, JSON.stringify(result.report.findings, null, 2)).toEqual([]);
  });

  it("recognizes cron-secret and webhook signature auth on Edge Functions", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lea37-cron-"));
    mkdirSync(join(dir, "supabase/functions/cron-job"), { recursive: true });
    writeFileSync(
      join(dir, "supabase/functions/cron-job/index.ts"),
      `Deno.serve(async (req) => {
  const a = req.headers.get("x-cron-secret") ?? "";
  const b = Deno.env.get("CRON_SECRET") ?? "";
  if (a.length !== b.length || !crypto.subtle.timingSafeEqual) return new Response("no", { status: 401 });
  const admin = Deno.env.get("SERVICE_ROLE_KEY");
  return new Response(String(admin));
});
`,
    );
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["unauthenticated-routes", "edge-verify-jwt"] }));
    expect(result.report.findings.filter((f) => f.checkId === "unauthenticated-routes")).toEqual([]);
  });

  it("accepts custom Stripe signature helpers and does not classify Resend/Svix as Stripe", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lea37-stripe-"));
    mkdirSync(join(dir, "supabase/functions/stripe-webhook"), { recursive: true });
    mkdirSync(join(dir, "supabase/functions/resend-webhook"), { recursive: true });
    writeFileSync(
      join(dir, "supabase/config.toml"),
      `[functions.stripe-webhook]\nverify_jwt = false\n# webhook comments about stripe\n`,
    );
    writeFileSync(
      join(dir, "supabase/functions/stripe-webhook/index.ts"),
      `Deno.serve(async (req) => {
  const signature = req.headers.get("stripe-signature");
  await verifyStripeSignature(await req.text(), signature);
  await claimStripeEvent(event.id);
  return new Response("ok");
});
`,
    );
    writeFileSync(
      join(dir, "supabase/functions/resend-webhook/index.ts"),
      `Deno.serve(async (req) => {
  const svix = req.headers.get("svix-signature");
  await resendWebhook(req, svix);
  return new Response("ok");
});
`,
    );
    const result = await runScan(
      baseOpts(dir, { noWrite: true, only: ["stripe-webhook-signature", "stripe-webhook-idempotency"] }),
    );
    expect(result.report.findings.filter((f) => f.checkId === "stripe-webhook-signature")).toEqual([]);
    expect(result.report.findings.filter((f) => f.checkId === "stripe-webhook-idempotency")).toEqual([]);
    expect(result.report.findings.some((f) => /config\.toml/.test(f.evidence))).toBe(false);
  });

  it("accepts SET search_path TO '' and does not flag CORS/prompt-injection comments or assertions", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lea37-narrow-"));
    mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(
      join(dir, "supabase/migrations/001.sql"),
      `CREATE FUNCTION public.ok() RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path TO ''
AS $$ SELECT true; $$;
CREATE FUNCTION public.ok2() RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = ''
AS $$ SELECT true; $$;
`,
    );
    writeFileSync(
      join(dir, "src/server.ts"),
      `// Never send Access-Control-Allow-Origin: *
headers.set("Access-Control-Allow-Origin", origin);
`,
    );
    writeFileSync(
      join(dir, "src/format.test.ts"),
      `expect(request.text.format).toEqual({ type: 'json_schema', strict: true });
`,
    );
    const result = await runScan(
      baseOpts(dir, { noWrite: true, only: ["supabase-security-definer", "open-cors", "prompt-injection-concat"] }),
    );
    expect(result.report.findings, JSON.stringify(result.report.findings, null, 2)).toEqual([]);
  });
});

describe("LEA-37 CLI grouping, --json write, --help", () => {
  it("groups terminal output and expands with --verbose", () => {
    const findings: Finding[] = Array.from({ length: 7 }, (_, i) => ({
      checkId: "open-cors",
      title: `Wildcard CORS ${i}`,
      severity: "high" as const,
      category: "cors" as const,
      evidence: `src/a${i}.ts:1`,
      message: "wildcard",
      fix: "lock origin",
    }));
    const report: ScanReport = {
      generatedAt: "2026-01-01T00:00:00.000Z",
      tool: { name: "ondelan-scan", version: "0.3.2" },
      target: { path: "/tmp/app", db: false, active: false },
      findings,
      suppressed: [],
      checked: ["open-cors"],
      notChecked: [],
      paidReview: [],
      summary: { critical: 0, high: 7, medium: 0, low: 0, info: 0, total: 7 },
      notes: [],
      skipped: [],
    };
    const grouped = renderTerminal(report, { color: false, verbose: false });
    expect(grouped).toMatch(/7 findings/);
    expect(grouped).toMatch(/\.\.\. and 2 more \(see \.ondelan\/ondelan-scan-report\.md or pass --verbose\)/);
    expect(grouped).not.toContain("src/a6.ts:1");
    const full = renderTerminal(report, { color: false, verbose: true });
    expect(full).toContain("src/a6.ts:1");
    expect(full).not.toMatch(/and 2 more/);
  });

  it("writes .ondelan/ondelan-scan-report.json when --json is passed (piped --format json)", async () => {
    const project = mkdtempSync(join(tmpdir(), "lea37-json-"));
    writeFileSync(join(project, "README.md"), "# app\n");
    const stderr = mem();
    const code = await runCli(["--path", project, "--json", "--format", "json", "--fail-on", "none"], {
      stdout: mem().stream,
      stderr: stderr.stream,
      env: {},
    });
    expect(code).toBe(0);
    const jsonPath = join(project, ".ondelan", "ondelan-scan-report.json");
    expect(existsSync(jsonPath)).toBe(true);
    expect(JSON.parse(readFileSync(jsonPath, "utf8")).tool.name).toBe("ondelan-scan");
    expect(stderr.text()).not.toMatch(/No report files written/);
  });

  it("documents .ondelan-scanignore and ondelan-ignore in --help", () => {
    const help = helpText();
    expect(help).toMatch(/\.ondelan-scanignore/);
    expect(help).toMatch(/ondelan-ignore/);
    expect(help).toMatch(/reason:/);
    expect(help).toMatch(/-- ondelan-ignore destructive-prod/);
    expect(help).not.toMatch(/# ondelan-ignore destructive-prod/);
    expect(parseArgs(["--json"], {}).jsonExplicit).toBe(true);
    expect(parseArgs(["--format", "json"], {}).jsonExplicit).toBe(false);
  });
});

describe("LEA-37 remaining FPs (libpg-query predicates + handlers)", () => {
  it("libpg-query extracts USING (false) and does not bleed WITH CHECK across policies", async () => {
    await initSqlParser();
    expect(sqlParserBackend()).toBe("libpg-query");
    const files = sqlFiles({
      "20240101000000_policies.sql": `
-- long header comment that would shift offsets if predicates were sliced on stripped SQL
CREATE TABLE public.profiles (id uuid PRIMARY KEY);
CREATE TABLE public.organization_members (profile_id uuid);
CREATE TABLE public.stripe_billing_attempts (id uuid);
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.organization_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.stripe_billing_attempts ENABLE ROW LEVEL SECURITY;
CREATE POLICY "profiles_select_own" ON public.profiles
  FOR SELECT TO authenticated USING (id = (SELECT auth.uid()));
CREATE POLICY "profiles_update_own" ON public.profiles
  FOR UPDATE TO authenticated USING (id = (SELECT auth.uid()));
CREATE POLICY "stripe_billing_attempts_deny_authenticated" ON public.stripe_billing_attempts
  FOR ALL TO authenticated USING (false) WITH CHECK (false);
CREATE POLICY "stripe_billing_attempts_deny_anon" ON public.stripe_billing_attempts
  FOR ALL TO anon USING (false) WITH CHECK (false);
CREATE POLICY "assistant_attempts_deny_authenticated" ON public.organization_members
  FOR ALL TO authenticated USING (false);
CREATE POLICY "open_insert" ON public.profiles
  FOR INSERT TO authenticated WITH CHECK (true);
`,
    });
    const policies = parsePolicies(files);
    const denyAuth = policies.find((p) => p.name === "stripe_billing_attempts_deny_authenticated");
    expect(denyAuth?.usingFalse, JSON.stringify(denyAuth)).toBe(true);
    expect(denyAuth?.checkFalse).toBe(true);
    expect(denyAuth?.usingTrue).toBe(false);
    const denyAnon = policies.find((p) => p.name === "stripe_billing_attempts_deny_anon");
    expect(denyAnon?.usingFalse).toBe(true);
    const helperDeny = policies.find((p) => p.name === "assistant_attempts_deny_authenticated");
    expect(helperDeny?.usingFalse).toBe(true);
    const selectOwn = policies.find((p) => p.name === "profiles_select_own");
    expect(selectOwn?.usingTrue, JSON.stringify(selectOwn)).toBe(false);
    expect(selectOwn?.checkTrue).toBe(false);
    expect(selectOwn?.hasAuthUid).toBe(true);
    const updateOwn = policies.find((p) => p.name === "profiles_update_own");
    expect(updateOwn?.usingTrue).toBe(false);
    expect(updateOwn?.checkTrue).toBe(false);
    const openIns = policies.find((p) => p.name === "open_insert");
    expect(openIns?.checkTrue).toBe(true);

    const dir = mkdtempSync(join(tmpdir(), "lea37-pgq-"));
    mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
    writeFileSync(join(dir, "supabase/migrations/20240101000000_policies.sql"), files[0]!.content);
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["supabase-policy-too-broad"] }));
    const ids = result.report.findings.map((f) => `${f.ruleId}:${f.title}`);
    expect(ids.filter((s) => /deny_authenticated|deny_anon|profiles_select_own|profiles_update_own/.test(s))).toEqual([]);
    expect(result.report.findings.some((f) => f.ruleId === "using-true" && /open_insert/.test(f.title))).toBe(true);
  });

  it("skips verify-jwt-false and open-service-role-fn when 1-level imports authenticate", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lea37-jwt-import-"));
    mkdirSync(join(dir, "supabase/functions/assistant-cron"), { recursive: true });
    mkdirSync(join(dir, "supabase/functions/stripe-webhook"), { recursive: true });
    mkdirSync(join(dir, "supabase/functions/_shared"), { recursive: true });
    writeFileSync(
      join(dir, "supabase/config.toml"),
      `[functions.assistant-cron]
verify_jwt = false
[functions.stripe-webhook]
verify_jwt = false
[functions.open-admin]
verify_jwt = false
`,
    );
    writeFileSync(
      join(dir, "supabase/functions/_shared/assistantJob.ts"),
      `export async function handleAssistantJobHttp(req: Request) {
  const a = req.headers.get("x-assistant-cron-secret") ?? "";
  const b = Deno.env.get("CRON_SECRET") ?? "";
  if (a.length !== b.length || !crypto.subtle.timingSafeEqual) return new Response("no", { status: 401 });
  const admin = Deno.env.get("SERVICE_ROLE_KEY");
  return new Response(String(admin));
}
`,
    );
    writeFileSync(
      join(dir, "supabase/functions/_shared/index.ts"),
      `export { handleAssistantJobHttp } from "./assistantJob.ts";\n`,
    );
    writeFileSync(
      join(dir, "supabase/functions/assistant-cron/index.ts"),
      `import { handleAssistantJobHttp } from "../_shared/assistantJob.ts";
Deno.serve((req) => handleAssistantJobHttp(req));
`,
    );
    writeFileSync(
      join(dir, "supabase/functions/stripe-webhook/index.ts"),
      `import { createClient } from "https://esm.sh/@supabase/supabase-js";
const admin = createClient(Deno.env.get("URL")!, Deno.env.get("SERVICE_ROLE_KEY")!);
Deno.serve(async (req) => {
  const signature = req.headers.get("stripe-signature");
  await verifyStripeSignature(await req.text(), signature);
  return new Response("ok");
});
`,
    );
    mkdirSync(join(dir, "supabase/functions/open-admin"), { recursive: true });
    writeFileSync(
      join(dir, "supabase/functions/open-admin/index.ts"),
      `const k = Deno.env.get("SERVICE_ROLE_KEY");
Deno.serve(() => new Response(String(k)));
`,
    );
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["edge-verify-jwt"] }));
    const jwt = result.report.findings.filter((f) => f.checkId === "edge-verify-jwt");
    expect(jwt.filter((f) => /assistant-cron|stripe-webhook/.test(f.title + f.message + f.evidence))).toEqual([]);
    expect(jwt.some((f) => f.ruleId === "verify-jwt-false" && /open-admin/.test(f.title))).toBe(true);
    expect(jwt.some((f) => f.ruleId === "open-service-role-fn" && /open-admin/.test(f.title))).toBe(true);
  });

  it("does not flag _shared Stripe helpers or test files as webhook handlers", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lea37-stripe-shared-"));
    mkdirSync(join(dir, "supabase/functions/_shared"), { recursive: true });
    mkdirSync(join(dir, "supabase/functions/stripe-webhook"), { recursive: true });
    writeFileSync(
      join(dir, "supabase/functions/_shared/stripeWebhookEvents.ts"),
      `export async function claimStripeEvent(id: string) { return id; }
export const TYPES = ["checkout.session.completed", "customer.subscription.updated"];
`,
    );
    writeFileSync(
      join(dir, "supabase/functions/_shared/stripeWebhookEvents.test.ts"),
      `import { claimStripeEvent } from "./stripeWebhookEvents.ts";
Deno.test("claim", () => claimStripeEvent("evt_1"));
`,
    );
    writeFileSync(
      join(dir, "supabase/functions/_shared/studioSeatCap.ts"),
      `export function onCheckout(event: { type: string }) {
  if (event.type === "checkout.session.completed") return 1;
  return 0;
}
`,
    );
    writeFileSync(
      join(dir, "supabase/functions/stripe-webhook/index.ts"),
      `Deno.serve(async (req) => {
  const signature = req.headers.get("stripe-signature");
  await verifyStripeSignature(await req.text(), signature);
  return new Response("ok");
});
`,
    );
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["stripe-webhook-signature"] }));
    const sig = result.report.findings.filter((f) => f.checkId === "stripe-webhook-signature");
    expect(sig, JSON.stringify(sig, null, 2)).toEqual([]);
  });

  it("does not flag browser invoke helpers or LLM provider adapters as billing/LLM endpoints", async () => {
    const dir = mkdtempSync(join(tmpdir(), "lea37-billing-client-"));
    mkdirSync(join(dir, "src/lib"), { recursive: true });
    mkdirSync(join(dir, "src/providers"), { recursive: true });
    mkdirSync(join(dir, "app/api/checkout"), { recursive: true });
    writeFileSync(
      join(dir, "src/lib/stripeCheckout.ts"),
      `export async function createCheckoutSession() {
  const { data } = await supabase.functions.invoke("create-checkout-session");
  return data;
}
`,
    );
    writeFileSync(
      join(dir, "src/providers/xaiProvider.ts"),
      `import OpenAI from "openai";
export async function complete(prompt: string) {
  const openai = new OpenAI({ baseURL: "https://api.x.ai/v1" });
  return openai.chat.completions.create({ model: "grok", messages: [{ role: "user", content: prompt }] });
}
`,
    );
    writeFileSync(
      join(dir, "app/api/checkout/route.ts"),
      `export async function POST() {
  const session = await stripe.checkout.sessions.create({ mode: "payment", line_items: [], success_url: "https://example.com" });
  return Response.json(session);
}
`,
    );
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["missing-auth-billing-llm"] }));
    const hits = result.report.findings.filter((f) => f.checkId === "missing-auth-billing-llm");
    expect(hits.some((f) => /stripeCheckout|xaiProvider/.test(f.evidence + f.message))).toBe(false);
    expect(hits.some((f) => /app\/api\/checkout/.test(f.evidence))).toBe(true);
  });

  it("does not flag localhost Postgres URLs in secrets-git-history", async () => {
    const local = "postgres://postgres:postgres@127.0.0.1:54322/postgres";
    expect(isLocalDevUrl(local)).toBe(true);
    expect(isLocalDevUrl(`//postgres:postgres@127.0.0.1:54322/postgres`)).toBe(true);
    expect(
      isLocalDevUrl(
        `abc1234:src/lib/anonRpcAllowlist.test.ts:46:expect(u).toBe("${local}")`,
      ),
    ).toBe(true);
    expect(isPlaceholderSecret(local)).toBe(true);
    expect(matchSecrets(`const u = "${local}";`)).toEqual([]);

    const dir = mkdtempSync(join(tmpdir(), "lea37-pg-hist-"));
    git(dir, ["init"]);
    git(dir, ["config", "user.email", "dev@example.com"]);
    git(dir, ["config", "user.name", "Dev"]);
    writeFileSync(join(dir, "README.md"), "app\n");
    git(dir, ["add", "."]);
    git(dir, ["commit", "-m", "seed"]);
    mkdirSync(join(dir, "src/lib"), { recursive: true });
    const pad = Array.from({ length: 45 }, (_, i) => `// pad ${i + 1}`).join("\n");
    writeFileSync(
      join(dir, "src/lib/anonRpcAllowlist.test.ts"),
      `${pad}\nexpect(process.env.DATABASE_URL).toBe("${local}");\n`,
    );
    git(dir, ["add", "."]);
    git(dir, ["commit", "-m", "local supabase url on line 46"]);
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["secrets-git-history"] }));
    expect(result.report.findings.filter((f) => f.checkId === "secrets-git-history"), JSON.stringify(result.report.findings, null, 2)).toEqual([]);
  });
});
