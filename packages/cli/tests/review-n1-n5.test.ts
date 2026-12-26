import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { describe, expect, it } from "vitest";
import Ajv from "ajv";
import { parseArgs } from "../src/parse-args.js";
import { markdownReporter } from "../src/reporters/markdown.js";
import { renderSarif } from "../src/reporters/sarif.js";
import { runScan } from "../src/engine.js";
import { runCli } from "../src/run-cli.js";
import { evidenceLocation } from "../src/ignore.js";
import { baseOpts, fixture } from "./helpers.js";

const here = fileURLToPath(new URL(".", import.meta.url));
const repoRoot = resolve(here, "../../..");
const schemaPath = join(here, "../src/schema/sarif-schema-2.1.0.json");
const pinPath = join(here, "../src/schema/sarif-schema-2.1.0.pin.json");

function b64url(obj: object): string {
  return Buffer.from(JSON.stringify(obj)).toString("base64url");
}

function jwtWithRole(role: string): string {
  return `${b64url({ alg: "HS256", typ: "JWT" })}.${b64url({ role, iss: "supabase" })}.sig`;
}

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

function compileSarifSchema() {
  const raw = readFileSync(schemaPath);
  const pin = JSON.parse(readFileSync(pinPath, "utf8")) as { sha256: string; source: string };
  expect(createHash("sha256").update(raw).digest("hex")).toBe(pin.sha256);
  expect(pin.source).toContain("docs.oasis-open.org/sarif/sarif/v2.1.0");
  const ajv = new Ajv({ strict: false, allErrors: true, validateFormats: false, unicodeRegExp: false });
  return ajv.compile(JSON.parse(raw.toString("utf8")) as object);
}

describe("N1 anon/publishable JWTs are not secrets", () => {
  it("N1: committed .env.local with only an anon JWT is quiet", async () => {
    const dir = mkdtempSync(join(tmpdir(), "n1-anon-"));
    const token = jwtWithRole("anon");
    writeFileSync(join(dir, ".env.local"), `NEXT_PUBLIC_SUPABASE_ANON_KEY=${token}\n`);
    writeFileSync(join(dir, "README.md"), "app\n");
    git(dir, ["init"]);
    git(dir, ["config", "user.email", "dev@example.com"]);
    git(dir, ["config", "user.name", "Dev"]);
    git(dir, ["add", "-A"]);
    git(dir, ["commit", "-m", "init"]);
    const result = await runScan(baseOpts(dir, { noWrite: true, failOn: "high" }));
    expect(result.report.findings.filter((f) => f.category === "exposed-keys")).toEqual([]);
    expect(result.report.summary.critical).toBe(0);
    expect(result.report.summary.high).toBe(0);
  });

  it("N1: service_role JWT and sb_secret_ still flag", async () => {
    const dir = mkdtempSync(join(tmpdir(), "n1-sr-"));
    mkdirSync(join(dir, "src"));
    writeFileSync(
      join(dir, "src", "client.ts"),
      `"use client";\nexport const k = "${jwtWithRole("service_role")}";\n`,
    );
    writeFileSync(join(dir, ".env"), `SUPABASE_SECRET=sb_secret_${"x".repeat(20)}\n`);
    const result = await runScan(baseOpts(dir, { noWrite: true }));
    expect(result.report.findings.some((f) => f.checkId === "secrets-client-exposure")).toBe(true);
    expect(result.report.findings.some((f) => /sb_secret_|JWT|service_role/i.test(`${f.title} ${f.message}`))).toBe(
      true,
    );
  });
});

describe("N2 use client trivia and non-server service_role JWT", () => {
  it("N2 Repro A: leading comment then use client is CRITICAL", async () => {
    const dir = mkdtempSync(join(tmpdir(), "n2a-"));
    mkdirSync(join(dir, "lib"), { recursive: true });
    writeFileSync(
      join(dir, "lib", "admin.ts"),
      `// admin helper\n\n"use client";\nimport { createClient } from "@supabase/supabase-js";\nexport const admin = createClient("https://x.supabase.co", "${jwtWithRole("service_role")}");\n`,
    );
    const result = await runScan(baseOpts(dir, { only: ["secrets-client-exposure"], noWrite: true }));
    const hits = result.report.findings.filter((f) => f.checkId === "secrets-client-exposure");
    expect(hits.length).toBeGreaterThan(0);
    expect(hits[0]?.severity).toBe("critical");
  });

  it("N2 Repro B: service_role JWT in a .ts file with no directive is HIGH", async () => {
    const dir = mkdtempSync(join(tmpdir(), "n2b-"));
    mkdirSync(join(dir, "lib"), { recursive: true });
    writeFileSync(
      join(dir, "lib", "admin.ts"),
      `import { createClient } from "@supabase/supabase-js";\nexport const admin = createClient("https://x.supabase.co", "${jwtWithRole("service_role")}");\n`,
    );
    const result = await runScan(baseOpts(dir, { only: ["secrets-client-exposure"], noWrite: true }));
    const hits = result.report.findings.filter((f) => f.checkId === "secrets-client-exposure");
    expect(hits.length).toBeGreaterThan(0);
    expect(hits[0]?.severity).toBe("high");
  });
});

describe("N3 run-from-source", () => {
  it("N3: README documents clone, npm ci, npm run build, and node CLI", () => {
    const pkg = JSON.parse(readFileSync(join(repoRoot, "package.json"), "utf8")) as {
      bin: Record<string, string>;
      scripts: Record<string, string>;
    };
    expect(pkg.bin["ondelan-scan"]).toBe("./bin/ondelan-scan.mjs");
    expect(pkg.scripts.prepare).toMatch(/build -w ondelan-scan/);
    const readme = readFileSync(join(repoRoot, "README.md"), "utf8");
    expect(readme).toMatch(/## From source/);
    expect(readme).toMatch(/npm ci/);
    expect(readme).toMatch(/npm run build/);
    expect(readme).toMatch(/node packages\/cli\/dist\/cli\.js/);
    expect(readme).not.toMatch(/npx --yes github:/);
    expect(readme).not.toMatch(/npx github:/);
    expect(readme).not.toMatch(/Until this package is on npm/);
    expect(existsSync(join(repoRoot, "bin/ondelan-scan.mjs"))).toBe(true);
  });
});

describe("N4 --fix patches every flagged table and uses the owner column", () => {
  it("N4: billing_events is patched; messages gets a TODO; profiles uses user_id", async () => {
    const result = await runScan(
      baseOpts(fixture("n4-rls-owner-columns", "vulnerable"), {
        fix: true,
        noWrite: true,
        only: ["supabase-migration-rls"],
      }),
    );
    const body = result.terminal;
    expect(body).toMatch(/public\.billing_events/);
    expect(body).toMatch(/public\.messages/);
    expect(body).toMatch(/public\.profiles/);
    expect(body).toMatch(/TODO: no owner column[\s\S]*public\.messages/);
    expect(body).toMatch(/TODO: no owner column[\s\S]*public\.billing_events/);
    expect(body).toMatch(/USING \(user_id = \(SELECT auth\.uid\(\)\)\)/);
    const messagesChunk = body.split("public.profiles")[0] ?? body;
    expect(messagesChunk).not.toMatch(/USING \(user_id = \(SELECT auth\.uid\(\)\)\)/);
  });
});

describe("N5 / R2-1 SARIF locations and official schema", () => {
  const validate = compileSarifSchema();

  it("N5: rule text is static per-check registry copy, not the first finding title", async () => {
    const result = await runScan(
      baseOpts(fixture("n4-rls-owner-columns", "vulnerable"), { format: "sarif", noWrite: true }),
    );
    const doc = JSON.parse(renderSarif(result.report)) as {
      runs: { tool: { driver: { rules: { id: string; shortDescription: { text: string } }[] } } }[];
    };
    const rule = doc.runs[0]?.tool.driver.rules.find((r) => r.id === "supabase-migration-rls");
    expect(rule?.shortDescription.text).toBe("CREATE TABLE without ENABLE ROW LEVEL SECURITY");
    expect(rule?.shortDescription.text).not.toMatch(/Table public\./);
  });

  it("R2-1: non-file evidence uses logicalLocations; file paths are relative + uriBaseId %SRCROOT%", async () => {
    expect(evidenceLocation("package.json dependency lodahs").kind).toBe("logical");
    expect(evidenceLocation(".gitignore (missing)").kind).toBe("logical");
    expect(evidenceLocation("public.messages (pg_class.relrowsecurity = false)").kind).toBe("logical");
    expect(evidenceLocation("GET https://x.example/rest/v1/x -> HTTP 200").kind).toBe("logical");
    const fileLoc = evidenceLocation("src/App.tsx:12");
    expect(fileLoc).toEqual({ kind: "file", uri: "src/App.tsx", startLine: 12 });

    const result = await runScan(
      baseOpts(fixture("slopsquat-packages", "vulnerable"), { format: "sarif", noWrite: true }),
    );
    const doc = JSON.parse(renderSarif(result.report)) as {
      runs: {
        results: {
          locations?: {
            physicalLocation?: {
              artifactLocation?: { uri?: string; uriBaseId?: string };
              region?: { startLine?: number };
            };
            logicalLocations?: unknown[];
          }[];
        }[];
      }[];
    };
    const slopPhysical = (doc.runs[0]?.results ?? []).flatMap((r) => r.locations ?? []).filter((loc) => loc.physicalLocation);
    expect(slopPhysical.length).toBeGreaterThan(0);
    for (const loc of slopPhysical) {
      const uri = loc.physicalLocation?.artifactLocation?.uri ?? "";
      expect(uri).toMatch(/package\.json$/);
      expect(uri).not.toMatch(/\s/);
      expect(uri).not.toMatch(/dependency/i);
      expect(loc.physicalLocation?.artifactLocation?.uriBaseId).toBe("%SRCROOT%");
      expect(loc.physicalLocation?.region?.startLine).toBeGreaterThan(0);
    }
    for (const r of doc.runs[0]?.results ?? []) {
      for (const loc of r.locations ?? []) {
        if (loc.physicalLocation) {
          const uri = loc.physicalLocation.artifactLocation?.uri ?? "";
          expect(uri).not.toMatch(/\s/);
          expect(uri).not.toMatch(/dependency/i);
          expect(uri).not.toMatch(/missing/i);
          expect(loc.physicalLocation.artifactLocation?.uriBaseId).toBe("%SRCROOT%");
        } else {
          expect(loc.logicalLocations?.length).toBeGreaterThan(0);
        }
      }
    }
  });

  it("R2-1: every fixture SARIF validates against the vendored official 2.1.0 schema", async () => {
    const fixturesDir = join(here, "fixtures");
    const names = readdirSync(fixturesDir, { withFileTypes: true })
      .filter((d) => d.isDirectory())
      .map((d) => d.name);
    expect(names.length).toBeGreaterThan(5);
    for (const name of names) {
      const vulnerable = join(fixturesDir, name, "vulnerable");
      if (!existsSync(vulnerable)) continue;
      const result = await runScan(baseOpts(vulnerable, { format: "sarif", noWrite: true, failOn: "none" }));
      const doc = JSON.parse(renderSarif(result.report)) as object;
      const ok = validate(doc);
      expect(ok, `${name}: ${JSON.stringify(validate.errors)}`).toBe(true);
    }
  });

  it("R2-1: action.yml default (format sarif, --no-write) emits schema-valid SARIF", async () => {
    const yml = readFileSync(join(repoRoot, "action.yml"), "utf8");
    expect(yml).toMatch(/default: sarif/);
    expect(yml).toMatch(/upload-sarif@[0-9a-f]{40}/);
    const stdout = mem();
    const stderr = mem();
    const code = await runCli(
      [
        "--path",
        fixture("secrets-client-exposure", "vulnerable"),
        "--format",
        "sarif",
        "--fail-on",
        "none",
        "--no-write",
      ],
      { stdout: stdout.stream, stderr: stderr.stream, env: {} },
    );
    expect(code).toBe(0);
    const doc = JSON.parse(stdout.text()) as object;
    expect(validate(doc)).toBe(true);
  });
});

describe("R2-2 inline ignore is recorded, not silent", () => {
  it("R2-2: suppressed[] + reporters + SARIF suppressions + suggestFix skips ignored findings", async () => {
    const dir = mkdtempSync(join(tmpdir(), "r22-"));
    mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
    writeFileSync(
      join(dir, "supabase/migrations/001_messages.sql"),
      `CREATE TABLE public.messages (id uuid PRIMARY KEY, body text); -- ondelan-ignore supabase-migration-rls -- reason: fixture table, not production\n`,
    );
    writeFileSync(
      join(dir, "supabase/migrations/002_profiles.sql"),
      `CREATE TABLE public.profiles (id uuid PRIMARY KEY, user_id uuid);\n`,
    );
    const result = await runScan(
      baseOpts(dir, { fix: true, noWrite: true, only: ["supabase-migration-rls"], format: "html" }),
    );
    expect(result.report.findings.some((f) => /messages/.test(f.title))).toBe(false);
    expect(result.report.findings.some((f) => /profiles/.test(f.title))).toBe(true);
    expect(result.report.suppressed).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          checkId: "supabase-migration-rls",
          reason: expect.stringMatching(/fixture table/),
          source: "inSource",
        }),
      ]),
    );
    expect(result.terminal).toMatch(/1 suppressed/);
    expect(result.terminal).toMatch(/Suppressed:/);
    expect(result.terminal).toMatch(/\[supabase-migration-rls\]/);
    expect(result.terminal).toMatch(/inSource/);
    expect(result.stdout).toMatch(/<h2>Suppressed<\/h2>/);
    expect(result.stdout).toMatch(/suppressed/i);
    expect(result.stdout).toMatch(/inSource/);
    expect(result.stdout).toMatch(/fixture table/);
    const md = markdownReporter.render(result.report);
    expect(md).toMatch(/## Suppressed/);
    expect(md).toMatch(/`supabase-migration-rls`/);
    expect(md).toMatch(/`inSource`/);
    expect(md).toMatch(/fixture table/);
    expect(result.terminal).toMatch(/public\.profiles/);
    expect(result.terminal).not.toMatch(/CREATE POLICY "messages_/);
    const sarif = JSON.parse(renderSarif(result.report)) as {
      runs: { results: { ruleId: string; suppressions?: { kind: string; justification: string }[] }[] }[];
    };
    const suppressed = sarif.runs[0]?.results.find((r) => r.suppressions?.length);
    expect(suppressed?.suppressions?.[0]?.kind).toBe("inSource");
    expect(suppressed?.suppressions?.[0]?.justification).toMatch(/fixture table/);
  });
});

describe("default report dir is <project>/.ondelan/", () => {
  it("writes into the scanned project .ondelan/, not cwd, and never edits .gitignore", async () => {
    const project = mkdtempSync(join(tmpdir(), "out-proj-"));
    const cwd = mkdtempSync(join(tmpdir(), "out-cwd-"));
    writeFileSync(join(project, "README.md"), "app\n");
    writeFileSync(join(project, ".gitignore"), "node_modules\n");
    const prev = process.cwd();
    process.chdir(cwd);
    try {
      const opts = parseArgs(["--path", project], {});
      expect(opts.out).toBe(join(project, ".ondelan"));
      expect(opts.outExplicit).toBe(false);
      const result = await runScan(opts);
      expect(result.filesWritten.some((f) => f.startsWith(join(project, ".ondelan")))).toBe(true);
      expect(readdirSync(cwd)).toEqual([]);
      expect(existsSync(join(cwd, "ondelan-scan-report.html"))).toBe(false);
      expect(readFileSync(join(project, ".gitignore"), "utf8")).toBe("node_modules\n");
    } finally {
      process.chdir(prev);
    }
  });

  it("--no-write disables files; --html/--md override", async () => {
    const project = mkdtempSync(join(tmpdir(), "out-ov-"));
    writeFileSync(join(project, "README.md"), "app\n");
    const html = join(mkdtempSync(join(tmpdir(), "html-")), "custom.html");
    const md = join(mkdtempSync(join(tmpdir(), "md-")), "custom.md");
    const none = await runScan(parseArgs(["--path", project, "--no-write"], {}));
    expect(none.filesWritten).toEqual([]);
    const result = await runScan(parseArgs(["--path", project, "--html", html, "--md", md], {}));
    expect(result.filesWritten).toEqual(expect.arrayContaining([html, md]));
    expect(existsSync(html)).toBe(true);
    expect(existsSync(md)).toBe(true);
  });
});

describe("skipped-path wording", () => {
  it("distinguishes ignored vs unreadable vs symlink outside root", async () => {
    const dir = mkdtempSync(join(tmpdir(), "skip-"));
    mkdirSync(join(dir, "src"));
    writeFileSync(join(dir, "src", "ok.ts"), "export const n = 1;\n");
    writeFileSync(join(dir, "src", "secret.ts"), "export const n = 2;\n");
    writeFileSync(
      join(dir, ".ondelan-scanignore"),
      "# reason: test ignore\nsrc/secret.ts\n",
    );
    const outside = mkdtempSync(join(tmpdir(), "skip-out-"));
    writeFileSync(join(outside, "leak.ts"), "export const x = 1;\n");
    symlinkSync(outside, join(dir, "link-out"));
    const locked = join(dir, "src", "locked.ts");
    writeFileSync(locked, "export const z = 1;\n");
    const uid = typeof process.getuid === "function" ? process.getuid() : 1;
    if (uid !== 0) {
      chmodSync(locked, 0);
    }
    const result = await runScan(baseOpts(dir, { noWrite: true, verbose: true }));
    const note = result.report.notes.find((n) => n.startsWith("Skipped"));
    expect(note).toMatch(/ignored by config\/\.gitignore/);
    expect(note).toMatch(/symlink outside root/);
    if (uid !== 0) {
      expect(note).toMatch(/unreadable/);
    }
  });
});

describe("legal dates", () => {
  it("terms.html and privacy.html Last updated is 23 December 2026", () => {
    const terms = readFileSync(join(repoRoot, "apps/web/terms.html"), "utf8");
    const privacy = readFileSync(join(repoRoot, "apps/web/privacy.html"), "utf8");
    expect(terms).toMatch(/Last updated 23 December 2026/);
    expect(privacy).toMatch(/Last updated 23 December 2026/);
    expect(terms).not.toMatch(/Last updated 24 December 2026/);
    expect(privacy).not.toMatch(/Last updated 24 December 2026/);
  });
});

