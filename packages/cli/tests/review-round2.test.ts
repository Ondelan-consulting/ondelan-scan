import { cpSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { initSqlParser, parseCreatedTables, parsePolicies, rlsEnabledTables } from "../src/checks/_shared/sql.js";
import { runScan } from "../src/engine.js";
import { baseOpts, fixture } from "./helpers.js";
import type { IndexedFile } from "../src/walk.js";

const here = fileURLToPath(new URL(".", import.meta.url));
const repoRoot = resolve(here, "../../..");

function sqlFile(content: string): IndexedFile[] {
  return [
    {
      absPath: "/tmp/001.sql",
      relPath: "supabase/migrations/001.sql",
      kind: "migration",
      content,
    },
  ];
}

function gitInit(dir: string, extra?: (d: string) => void) {
  spawnSync("git", ["init"], { cwd: dir });
  spawnSync("git", ["config", "user.email", "dev@example.com"], { cwd: dir });
  spawnSync("git", ["config", "user.name", "Dev"], { cwd: dir });
  extra?.(dir);
  spawnSync("git", ["add", "-A"], { cwd: dir });
  spawnSync("git", ["commit", "-m", "init", "--allow-empty"], { cwd: dir });
}

describe("B4 SQL parser quoting, nesting, comments", () => {
  it("B4: quoted identifiers, ALTER TABLE ONLY, spaced policy names, nested USING", async () => {
    await initSqlParser();
    const files = sqlFile(`
-- commented CREATE TABLE public.ignored (id int);
CREATE TABLE IF NOT EXISTS "public"."quoted_secrets" (id int);
ALTER TABLE ONLY "public"."quoted_secrets" ENABLE ROW LEVEL SECURITY;
CREATE POLICY "Users can read all profiles" ON public.profiles
  FOR SELECT TO authenticated USING (true);
CREATE POLICY nested ON public.notes FOR SELECT TO authenticated
  USING (is_org_member(org_id) AND user_id = (SELECT auth.uid()));
`);
    const tables = parseCreatedTables(files);
    expect(tables.some((t) => t.schema === "public" && t.name === "quoted_secrets")).toBe(true);
    expect(tables.some((t) => t.name === "ignored")).toBe(false);
    expect(rlsEnabledTables(files).has("public.quoted_secrets")).toBe(true);
    const policies = parsePolicies(files);
    const spaced = policies.find((p) => /users can read all profiles/i.test(p.name));
    expect(spaced?.usingTrue || spaced?.using === "true").toBe(true);
    const nested = policies.find((p) => p.name === "nested" || p.name === "nested".toLowerCase());
    expect(nested?.hasAuthUid).toBe(true);
    expect(nested?.usingTrue).toBe(false);
  });
});

describe("B5 public .env values", () => {
  it("B5: VITE_ and NEXT_PUBLIC_ secret values in .env are flagged", async () => {
    const findings = (await runScan(baseOpts(fixture("secrets-client-exposure", "vulnerable")))).report.findings.filter(
      (f) => f.checkId === "secrets-client-exposure",
    );
    expect(findings.some((f) => /VITE_OPENAI/.test(f.message + f.title + f.evidence) || f.ruleId === "openai-proj")).toBe(true);
    expect(findings.some((f) => f.ruleId === "stripe-secret" || /NEXT_PUBLIC_STRIPE/.test(f.message + f.title))).toBe(true);
  });
});

describe("B6 clean-app and self-scan", () => {
  it("B6: clean Next.js+Supabase app with @nestjs/core, gitignored .env, npx MCP, uid policies is quiet", async () => {
    const src = join(here, "fixtures/clean-app");
    const dir = mkdtempSync(join(tmpdir(), "clean-app-"));
    cpSync(src, dir, { recursive: true });
    gitInit(dir);
    const ls = spawnSync("git", ["ls-files"], { cwd: dir, encoding: "utf8" });
    expect(ls.stdout).not.toMatch(/\.env$/m);
    const result = await runScan(baseOpts(dir));
    expect(result.report.findings, JSON.stringify(result.report.findings, null, 2)).toHaveLength(0);
  });

  it("B6: scanning this repo with .ondelan-scanignore yields zero findings", async () => {
    const result = await runScan(baseOpts(repoRoot, { out: mkdtempSync(join(tmpdir(), "self-out-")) }));
    // Vitest on Node 20 crashes with Map.groupBy when pretty-printing the
    // assertion, which swallows the custom message. Log first so CI is never blind.
    if (result.report.findings.length > 0) {
      console.error(JSON.stringify(result.report.findings));
    }
    expect(result.report.findings, JSON.stringify(result.report.findings.slice(0, 20), null, 2)).toHaveLength(0);
  });
});

describe("M1 spend cap is not a README kill switch", () => {
  it("M1: the word budget in README does not silence llm-spend-cap", async () => {
    const dir = mkdtempSync(join(tmpdir(), "m1-"));
    mkdirSync(join(dir, "app/api/chat"), { recursive: true });
    writeFileSync(join(dir, "README.md"), "Track your wedding budget with AI\n");
    writeFileSync(
      join(dir, "app/api/chat/route.ts"),
      `import Anthropic from "@anthropic-ai/sdk";
const anthropic = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY });
export async function POST(req: Request) {
  const { prompt } = await req.json();
  const msg = await anthropic.messages.create({ model: "claude-3-haiku-20240307", max_tokens: 1024, messages: [{ role: "user", content: prompt }] });
  return Response.json(msg);
}
`,
    );
    const result = await runScan(baseOpts(dir));
    expect(result.report.findings.some((f) => f.checkId === "llm-spend-cap")).toBe(true);
  });
});

describe("M2 getSession / createServerClient are not auth", () => {
  it("M2: createServerClient alone does not count as an auth check", async () => {
    const dir = mkdtempSync(join(tmpdir(), "m2-"));
    mkdirSync(join(dir, "app/api/admin"), { recursive: true });
    writeFileSync(
      join(dir, "app/api/admin/route.ts"),
      `import { createServerClient } from "@supabase/ssr";
export async function GET() {
  const supabase = createServerClient("https://x.supabase.co", "anon", { cookies: {} });
  return Response.json(await supabase.from("profiles").select("*"));
}
`,
    );
    const result = await runScan(baseOpts(dir));
    expect(result.report.findings.some((f) => f.checkId === "unauthenticated-routes")).toBe(true);
  });

  it("M2: getSession() on a server route is flagged", async () => {
    const dir = mkdtempSync(join(tmpdir(), "m2s-"));
    mkdirSync(join(dir, "app/api/admin"), { recursive: true });
    writeFileSync(
      join(dir, "app/api/admin/route.ts"),
      `export async function GET() {
  const session = await getSession();
  if (!session) return new Response("unauthorized", { status: 401 });
  return Response.json({ ok: true });
}
`,
    );
    const result = await runScan(baseOpts(dir));
    expect(result.report.findings.some((f) => f.checkId === "unauthenticated-routes" && f.ruleId === "get-session")).toBe(true);
  });
});

describe("M3 mcp-inline-secrets covers postgres URLs and GitHub PATs", () => {
  it("M3: postgres://user:pass@ and ghp_ in mcp.json are flagged (redacted)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "m3-"));
    mkdirSync(join(dir, ".cursor"), { recursive: true });
    const ghp = ["ghp", "a".repeat(36)].join("_");
    writeFileSync(
      join(dir, ".cursor/mcp.json"),
      JSON.stringify({
        mcpServers: {
          db: {
            command: "npx",
            env: {
              DATABASE_URL: "postgres://admin:SuperSecretPass123@db.example.com:5432/app",
              GITHUB_TOKEN: ghp,
            },
          },
        },
      }),
    );
    const result = await runScan(baseOpts(dir));
    const mcp = result.report.findings.filter((f) => f.checkId === "mcp-inline-secrets");
    expect(mcp.some((f) => f.ruleId === "postgres-url")).toBe(true);
    expect(mcp.some((f) => f.ruleId === "github-pat")).toBe(true);
    expect(result.terminal).not.toContain("SuperSecretPass123");
    expect(result.terminal).not.toContain(ghp.slice(8));
  });
});

describe("M4 prompt-injection req.json", () => {
  it("M4: Next.js App Router req.json() concatenation is flagged", async () => {
    const dir = mkdtempSync(join(tmpdir(), "m4-"));
    mkdirSync(join(dir, "app/api/chat"), { recursive: true });
    writeFileSync(
      join(dir, "app/api/chat/route.ts"),
      `import OpenAI from "openai";
const openai = new OpenAI();
export async function POST(req: Request) {
  const body = await req.json();
  const systemPrompt = "You are a helpful assistant. Extra rules: " + body.userInput;
  return openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "system", content: systemPrompt }, { role: "user", content: body.userInput }],
  });
}
`,
    );
    const result = await runScan(baseOpts(dir));
    expect(result.report.findings.some((f) => f.checkId === "prompt-injection-concat")).toBe(true);
  });
});

describe("QA3 git-history identifiers vs key material", () => {
  it("QA3: SERVICE_ROLE and process.env.SUPABASE_SERVICE_ROLE_KEY do not fire; JWT does", async () => {
    const dir = mkdtempSync(join(tmpdir(), "qa3-"));
    gitInit(dir, (d) => {
      writeFileSync(join(d, ".gitleaks.toml"), "title = 'gitleaks'\n# SERVICE_ROLE identifier only\n");
      writeFileSync(join(d, "app.ts"), "const k = process.env.SUPABASE_SERVICE_ROLE_KEY;\n");
    });
    const quiet = await runScan(baseOpts(dir));
    expect(quiet.report.findings.filter((f) => f.checkId === "secrets-git-history")).toHaveLength(0);

    const jwt =
      "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJvbGUiOiJzZXJ2aWNlX3JvbGUiLCJyZWYiOiJmYWtlcHJvaiJ9.FAKESIGNATURE";
    writeFileSync(join(dir, "leaked.ts"), `export const k = "${jwt}";\n`);
    spawnSync("git", ["add", "leaked.ts"], { cwd: dir });
    spawnSync("git", ["-c", "commit.gpgsign=false", "commit", "-m", "leak"], { cwd: dir });
    writeFileSync(join(dir, "leaked.ts"), "export const k = process.env.SUPABASE_SERVICE_ROLE_KEY;\n");
    spawnSync("git", ["add", "leaked.ts"], { cwd: dir });
    spawnSync("git", ["-c", "commit.gpgsign=false", "commit", "-m", "remove"], { cwd: dir });
    const hot = await runScan(baseOpts(dir));
    expect(hot.report.findings.some((f) => f.checkId === "secrets-git-history")).toBe(true);
    expect(hot.terminal).not.toContain(jwt.slice(0, 20));
  });
});

describe("QA5 tracked agent files without secrets", () => {
  it("QA5: tracked .cursor/.claude without secret material is not critical", async () => {
    const dir = mkdtempSync(join(tmpdir(), "qa5-"));
    mkdirSync(join(dir, ".cursor"), { recursive: true });
    mkdirSync(join(dir, ".claude/skills/demo"), { recursive: true });
    writeFileSync(join(dir, ".cursor/mcp.json"), JSON.stringify({ mcpServers: { docs: { command: "npx", args: ["./docs"] } } }));
    writeFileSync(join(dir, ".claude/skills/demo/SKILL.md"), "# helper\nRun tests. No credentials.\n");
    gitInit(dir);
    const result = await runScan(baseOpts(dir));
    const agent = result.report.findings.filter((f) => f.checkId === "agent-committed-secrets");
    expect(agent.filter((f) => f.severity === "critical")).toHaveLength(0);
  });
});

describe("QA12 client postgres URLs and Google AIza keys", () => {
  it("QA12: postgres:// with password and AIza keys in client code are flagged and redacted", async () => {
    const findings = (await runScan(baseOpts(fixture("secrets-client-exposure", "vulnerable")))).report.findings.filter(
      (f) => f.checkId === "secrets-client-exposure",
    );
    expect(findings.some((f) => f.ruleId === "postgres-url")).toBe(true);
    expect(findings.some((f) => f.ruleId === "google-ai")).toBe(true);
    const result = await runScan(baseOpts(fixture("secrets-client-exposure", "vulnerable")));
    expect(result.terminal).not.toContain("SuperSecretPass123");
    expect(result.terminal).toMatch(/AIza…|AIza_/);
  });
});

describe("QA13 PostgREST-exposed schemas and README demo count", () => {
  it("QA13: tables in private schema are not flagged for missing RLS", async () => {
    const dir = mkdtempSync(join(tmpdir(), "qa13-"));
    mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
    writeFileSync(
      join(dir, "supabase/migrations/001.sql"),
      `CREATE TABLE private.internal_jobs (id uuid PRIMARY KEY);
CREATE TABLE public.profiles (id uuid PRIMARY KEY);
`,
    );
    const result = await runScan(baseOpts(dir));
    const rls = result.report.findings.filter((f) => f.checkId === "supabase-migration-rls");
    expect(rls.some((f) => /private\.internal_jobs/.test(f.title))).toBe(false);
    expect(rls.some((f) => /public\.profiles/.test(f.title))).toBe(true);
  });

  it("QA13: README demo finding count matches a real run", async () => {
    const readme = readFileSync(join(repoRoot, "README.md"), "utf8");
    const demoPath = join(repoRoot, "packages/cli/tests/fixtures/supabase-policy-too-broad/vulnerable");
    expect(readme).toMatch(/supabase-policy-too-broad\/vulnerable/);
    const result = await runScan(baseOpts(demoPath));
    const demoBlock = readme.split("## Demo")[1]?.split("## ")[0] ?? "";
    const listed = demoBlock.match(/\[supabase-policy-too-broad\]/g)?.length ?? 0;
    const actual = result.report.findings.filter((f) => f.checkId === "supabase-policy-too-broad").length;
    expect(listed, demoBlock).toBe(actual);
    expect(actual).toBeGreaterThan(0);
  });
});

describe("golden: clean-app findings", () => {
  it("golden snapshot of clean-app is empty", async () => {
    const src = join(here, "fixtures/clean-app");
    const dir = mkdtempSync(join(tmpdir(), "golden-clean-"));
    cpSync(src, dir, { recursive: true });
    gitInit(dir);
    const result = await runScan(baseOpts(dir));
    const golden = result.report.findings.map((f) => ({
      checkId: f.checkId,
      ruleId: f.ruleId ?? "",
      severity: f.severity,
    }));
    expect(golden).toEqual(JSON.parse(readFileSync(join(here, "goldens/clean-app.json"), "utf8")));
  });
});
