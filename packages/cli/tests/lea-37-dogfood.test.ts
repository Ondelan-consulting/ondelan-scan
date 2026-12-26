// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { mkdirSync, mkdtempSync, writeFileSync, existsSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { describe, expect, it } from "vitest";
import { initSqlParser, parseCreatedTables, parsePolicies, rlsEnabledTables } from "../src/checks/_shared/sql.js";
import { isPlaceholderSecret, matchSecrets } from "../src/secrets.js";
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
      tool: { name: "ondelan-scan", version: "0.2.2" },
      target: { path: "/tmp/app", db: false, active: false },
      findings,
      suppressed: [],
      checked: ["open-cors"],
      notChecked: [],
      paidReview: [],
      summary: { critical: 0, high: 7, medium: 0, low: 0, total: 7 },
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
    expect(parseArgs(["--json"], {}).jsonExplicit).toBe(true);
    expect(parseArgs(["--format", "json"], {}).jsonExplicit).toBe(false);
  });
});
