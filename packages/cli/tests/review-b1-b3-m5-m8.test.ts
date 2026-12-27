import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { queryWithSavepoint } from "../src/db.js";
import { parseHttpUrl, proveOwnership } from "../src/ownership.js";
import { parseArgs } from "../src/parse-args.js";
import { redactText } from "../src/redact.js";
import { runScan } from "../src/engine.js";
import { baseOpts } from "./helpers.js";
import type { Check } from "../src/checks/types.js";

const repoRoot = resolve(fileURLToPath(new URL(".", import.meta.url)), "../../..");

describe("B1 ownership-proof bypass via crafted --db string", () => {
  it("B1: local Postgres username attacker.com does not prove ownership of any .com site", async () => {
    const r = await proveOwnership({
      url: "https://any-victim-site.com",
      iOwnThis: true,
      db: "postgres://attacker.com:pass@127.0.0.1:5432/localdb",
      root: tmpdir(),
    });
    expect(r.ok).toBe(false);
  });

  it("B1: token.includes(hostname) substring is not enough (evil.example.com vs example.com)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "b1-tok-"));
    writeFileSync(join(dir, ".ondelan-scan-ownership"), "ondelan-scan:evil.example.com:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n");
    const r = await proveOwnership({
      url: "https://example.com",
      iOwnThis: true,
      root: dir,
    });
    expect(r.ok).toBe(false);
  });
});

describe("B2 DATABASE_URL must not silently open a DB session", () => {
  it("B2: parseArgs ignores DATABASE_URL unless --db-env is passed", () => {
    const silent = parseArgs(["--path", "/tmp/app"], {
      DATABASE_URL: "postgres://testuser:secretpass@127.0.0.1:1/db",
    });
    expect(silent.db).toBeUndefined();

    const explicit = parseArgs(["--db-env", "DATABASE_URL"], {
      DATABASE_URL: "postgres://testuser:secretpass@127.0.0.1:1/db",
    });
    expect(explicit.db).toBe("postgres://testuser:secretpass@127.0.0.1:1/db");
  });

  it("B2: SUPABASE_ANON_KEY is ignored unless --active", () => {
    const o = parseArgs([], { SUPABASE_ANON_KEY: "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig" });
    expect(o.anonKey).toBeUndefined();
  });
});

describe("B3 PostgreSQL 25P02 aborted-transaction isolation", () => {
  it("B3: a failed optional query does not abort later SELECTs (savepoint)", async () => {
    let aborted = false;
    const log: string[] = [];
    const query = async (sql: string) => {
      log.push(sql);
      if (aborted && !/ROLLBACK TO SAVEPOINT|BEGIN/i.test(sql)) {
        const err = new Error("current transaction is aborted");
        (err as { code?: string }).code = "25P02";
        throw err;
      }
      if (/storage\.buckets/i.test(sql)) {
        aborted = true;
        const err = new Error('relation "storage.buckets" does not exist');
        (err as { code?: string }).code = "42P01";
        throw err;
      }
      if (/ROLLBACK TO SAVEPOINT/i.test(sql)) {
        aborted = false;
        return { rows: [] };
      }
      return { rows: sql.includes("anon_grants") ? [{ table_name: "profiles" }] : [] };
    };

    await expect(queryWithSavepoint(query, `SELECT id FROM storage.buckets`)).rejects.toThrow(/storage\.buckets/);
    const later = await queryWithSavepoint(query, `SELECT table_name AS anon_grants FROM information_schema.role_table_grants`);
    expect(later).toEqual([{ table_name: "profiles" }]);
    expect(log.some((s) => /^SAVEPOINT /i.test(s))).toBe(true);
    expect(log.some((s) => /ROLLBACK TO SAVEPOINT/i.test(s))).toBe(true);
  });
});

describe("B7 npm audit clean", () => {
  it("B7: npm audit --audit-level=high exits 0", () => {
    const r = spawnSync("npm", ["audit", "--audit-level=moderate"], {
      cwd: repoRoot,
      encoding: "utf8",
    });
    expect(r.status, r.stdout + r.stderr).toBe(0);
  });
});

describe("M5 redaction covers extra secret families and titles/patches", () => {
  it("M5: ghp_, AKIA, slack, mongodb URIs are redacted", () => {
    const ghp = ["ghp", "aaaaaaaaaaaaaaaaaaaaaaaaaa"].join("_");
    const akia = "AKIA" + "ABCDEFGHIJKLMNOP";
    const slack = ["xoxb", "123", "abcdeffake"].join("-");
    const mongo = "mongodb+srv://admin:SuperSecretPass123@cluster.example.net/db";
    expect(redactText(ghp)).not.toContain("aaaaaaaaaa");
    expect(redactText(akia)).toMatch(/^AKIA…/);
    expect(redactText(slack)).toMatch(/^xoxb-…/);
    expect(redactText(mongo)).not.toContain("SuperSecretPass123");
  });
});

describe("M7 gitleaks checksum and release gates", () => {
  it("M7: gitleaks install script verifies sha256; release.yml lints and checks tag", () => {
    const script = readFileSync(join(repoRoot, ".github/scripts/install-gitleaks.sh"), "utf8");
    expect(script).toMatch(/sha256sum -c/);
    expect(script).toMatch(/9991e0b2903da4c8f6122b5c3186448b927a5da4deef1fe45271c3793f4ee29c/);
    const release = readFileSync(join(repoRoot, ".github/workflows/release.yml"), "utf8");
    expect(release).toMatch(/npm run lint/);
    expect(release).toMatch(/npm run typecheck/);
    expect(release).toMatch(/Tag matches package version/);
    expect(release).toMatch(/v\[0-9\]\+\.\[0-9\]\+\.\[0-9\]\+\*/);
    expect(release).not.toMatch(/^\s*-\s*"v\*"\s*$/m);
  });
});

describe("M8 per-check isolation and guarded --url", () => {
  it("M8: a throwing check is recorded in notChecked and the scan still finishes", async () => {
    const dir = mkdtempSync(join(tmpdir(), "m8-"));
    writeFileSync(join(dir, "README.md"), "# empty\n");
    const boom: Check = {
      meta: {
        id: "m8-throws",
        title: "throws",
        severity: "low",
        category: "checklist",
        description: "test",
        modes: ["static"],
        references: [{ title: "t", url: "https://example.com" }],
      },
      async detect() {
        throw new Error("intentional boom");
      },
    };
    const result = await runScan(baseOpts(dir), { extraChecks: [boom] });
    expect(result.report.notChecked.some((n) => n.checkId === "m8-throws" && /boom/.test(n.reason))).toBe(true);
    expect(result.report.summary.total).toBe(0);
  });

  it("M8: invalid --url is a clean error, not TypeError", () => {
    const r = parseHttpUrl("not a url");
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(/Invalid --url/);
  });
});
