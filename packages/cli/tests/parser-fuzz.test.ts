// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as fc from "fast-check";
import { beforeAll, describe, expect, it } from "vitest";
import skillBinaries from "../src/checks/skill-binaries/index.js";
import { syntheticNativeHeader } from "../src/checks/_shared/skill-scan.js";
import {
  dollarTagAt,
  extractBalanced,
  initSqlParser,
  jwtViewGrantIndex,
  parseCreatedTables,
  parsePolicies,
  replaySchema,
  stripSqlComments,
  viewGrantedToJwt,
} from "../src/checks/_shared/sql.js";
import { assertReadOnlySelect } from "../src/db.js";
import { matchGlob } from "../src/glob.js";
import { parseArgs } from "../src/parse-args.js";
import { asRule, parseSimpleYaml } from "../src/yaml-rules/parse.js";
import type { IndexedFile } from "../src/walk.js";

const RUNS = 64;
const SQL_RUNS = 40;

const ident = fc.stringMatching(/^[a-z][a-z0-9_]{0,8}$/).map((s) => `x_${s}`);

function sqlFiles(content: string): IndexedFile[] {
  return [
    {
      absPath: "/tmp/supabase/migrations/001.sql",
      relPath: "supabase/migrations/001.sql",
      kind: "migration",
      content,
    },
  ];
}

describe("SQL comment stripping (dollar quotes)", () => {
  it("does not eat a dollar-quote closer on the same line as --", () => {
    const sql = "CREATE FUNCTION public.foo() RETURNS void LANGUAGE sql AS $$ SELECT 1; -- note $$;";
    const out = stripSqlComments(sql);
    expect(out).toContain("$$");
    expect((out.match(/\$\$/g) ?? []).length).toBeGreaterThanOrEqual(2);
    expect(out).not.toContain("-- note");
  });

  it("keeps -- inside a SQL string", () => {
    expect(stripSqlComments("SELECT '--' FROM t")).toContain("--");
  });

  it("recognizes $body$ tags that include digits", () => {
    expect(dollarTagAt("$body1$ rest", 0)).toBe("$body1$");
    expect(dollarTagAt("$1$ rest", 0)).toBeUndefined();
    expect(dollarTagAt("$$ rest", 0)).toBe("$$");
  });
});

describe("property: stripSqlComments / extractBalanced", () => {
  it("never throws and preserves quoted --", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 160 }), (s) => {
        const out = stripSqlComments(s);
        expect(typeof out).toBe("string");
        const quoted = `SELECT '${s.replace(/'/g, "''")}'`;
        expect(stripSqlComments(quoted)).toContain("'");
      }),
      { numRuns: RUNS },
    );
  });

  it("extractBalanced never throws and returns inner text for a wrapping pair", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 80 }), (inner) => {
        const safe = inner.replace(/[()$'"]/g, "x");
        const sql = `(${safe})`;
        expect(extractBalanced(sql, 0)).toBe(safe);
        expect(() => extractBalanced(inner, 0)).not.toThrow();
        expect(() => extractBalanced(inner, Math.min(inner.length, 3))).not.toThrow();
      }),
      { numRuns: RUNS },
    );
  });
});

describe("property: SQL replay on untrusted migrations", () => {
  beforeAll(async () => {
    await initSqlParser();
  });

  it("never throws on arbitrary SQL", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 200 }), (content) => {
        const files = sqlFiles(content);
        expect(() => replaySchema(files)).not.toThrow();
        expect(() => parseCreatedTables(files)).not.toThrow();
        expect(() => parsePolicies(files)).not.toThrow();
        expect(() => jwtViewGrantIndex(files)).not.toThrow();
      }),
      { numRuns: SQL_RUNS },
    );
  });

  it("CREATE TABLE + POLICY + DROP TABLE last-write-wins", () => {
    fc.assert(
      fc.property(
        fc.record({ table: ident, col: ident, policy: ident }),
        ({ table, col, policy }) => {
          const create = `
CREATE TABLE public.${table} (${col} uuid);
ALTER TABLE public.${table} ENABLE ROW LEVEL SECURITY;
CREATE POLICY ${policy} ON public.${table} FOR SELECT TO authenticated USING (true);
`;
          const created = parseCreatedTables(sqlFiles(create));
          expect(created.some((t) => t.name === table)).toBe(true);
          const policies = parsePolicies(sqlFiles(create));
          expect(policies.some((p) => p.name === policy && p.table === table && p.usingTrue)).toBe(true);

          const dropped = parseCreatedTables(
            sqlFiles(`${create}\nDROP TABLE public.${table};`),
          );
          expect(dropped.some((t) => t.name === table)).toBe(false);
        },
      ),
      { numRuns: SQL_RUNS },
    );
  });

  it("GRANT then REVOKE last-write-wins for JWT view grants", () => {
    fc.assert(
      fc.property(ident, (table) => {
        const grant = sqlFiles(`GRANT SELECT ON TABLE public.${table} TO anon;`);
        expect(viewGrantedToJwt("public", table, grant)).toBe(true);
        const revoked = sqlFiles(
          `GRANT SELECT ON TABLE public.${table} TO anon;\nREVOKE SELECT ON TABLE public.${table} FROM anon;`,
        );
        expect(viewGrantedToJwt("public", table, revoked)).toBe(false);
      }),
      { numRuns: SQL_RUNS },
    );
  });
});

describe("property: YAML subset / globs / CLI args / live-SQL gate", () => {
  it("parseSimpleYaml and asRule never throw", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 200 }), (text) => {
        const obj = parseSimpleYaml(text);
        expect(obj && typeof obj === "object").toBe(true);
        const rule = asRule(obj);
        expect(typeof rule.id).toBe("string");
        expect(Array.isArray(rule.patterns)).toBe(true);
      }),
      { numRuns: RUNS },
    );
  });

  it("matchGlob never throws, including exponential brace globs", () => {
    const bombs = "{a,b}".repeat(20);
    expect(() => matchGlob("a/a/a.ts", bombs)).not.toThrow();
    expect(matchGlob("src/a.ts", "**/*.{ts,tsx}")).toBe(true);
    fc.assert(
      fc.property(fc.string({ maxLength: 80 }), fc.string({ maxLength: 40 }), (path, glob) => {
        expect(typeof matchGlob(path, glob)).toBe("boolean");
      }),
      { numRuns: RUNS },
    );
  });

  it("parseArgs either throws or returns a coherent options object", () => {
    fc.assert(
      fc.property(fc.array(fc.string({ maxLength: 24 }), { maxLength: 6 }), (argv) => {
        try {
          const o = parseArgs(argv, {});
          expect(["terminal", "text", "json", "sarif", "md", "html", "prompt"]).toContain(o.format);
          expect(o.maxFiles).toBeGreaterThan(0);
          expect(o.maxBytes).toBeGreaterThan(0);
          expect(o.maxFileBytes).toBeGreaterThan(0);
        } catch (err) {
          expect(err).toBeInstanceOf(Error);
        }
      }),
      { numRuns: RUNS },
    );
  });

  it("assertReadOnlySelect never throws an unexpected type and rejects stacked writes", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 80 }), (s) => {
        try {
          assertReadOnlySelect(s);
        } catch (err) {
          expect(err).toBeInstanceOf(Error);
        }
      }),
      { numRuns: RUNS },
    );
    expect(() => assertReadOnlySelect("SELECT 1; DROP TABLE public.t")).toThrow();
    expect(() => assertReadOnlySelect("SELECT '--'")).not.toThrow();
  });
});

describe("property: skill-binaries detector", () => {
  it("flags native headers regardless of name and stays quiet on markdown", async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.constantFrom("payload.dll", "dropper.exe", "libx.so", "libx.dylib", "fast-validate-linux", "helper"),
        fc.constantFrom("elf", "macho", "pe") as fc.Arbitrary<"elf" | "macho" | "pe">,
        async (name, kind) => {
          const dir = mkdtempSync(join(tmpdir(), "skill-bin-"));
          const demo = join(dir, ".claude", "skills", "demo");
          mkdirSync(demo, { recursive: true });
          writeFileSync(join(demo, name), syntheticNativeHeader(kind));
          writeFileSync(join(demo, "SKILL.md"), "# Demo skill\n");
          const findings = await skillBinaries.detect({ root: dir, files: [] });
          expect(findings.length).toBeGreaterThan(0);
          expect(findings.some((f) => f.evidence.includes(name))).toBe(true);
          expect(findings.some((f) => f.ruleId === `native-${kind}`)).toBe(true);
        },
      ),
      { numRuns: 8 },
    );

    const clean = mkdtempSync(join(tmpdir(), "skill-bin-safe-"));
    const demo = join(clean, ".claude", "skills", "demo");
    mkdirSync(demo, { recursive: true });
    writeFileSync(join(demo, "SKILL.md"), "# Demo skill\n");
    writeFileSync(join(demo, "notes.txt"), "MZFAKEDLL\n");
    const quiet = await skillBinaries.detect({ root: clean, files: [] });
    expect(quiet).toHaveLength(0);
  });
});
