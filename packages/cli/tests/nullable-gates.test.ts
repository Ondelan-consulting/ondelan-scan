// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { mkdirSync, mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { runScan } from "../src/engine.js";
import { replaySqlFunctions } from "../src/checks/_shared/sql-functions.js";
import { booleanHelperShownNullable, exprNullability } from "../src/checks/_shared/sql-nullability.js";
import { exposedSchemas, viewExposureSchemas, viewGrantedToJwt } from "../src/checks/_shared/sql.js";
import { baseOpts, fixture, scanCheck } from "./helpers.js";
import type { IndexedFile } from "../src/walk.js";

const here = fileURLToPath(new URL(".", import.meta.url));

describe("nullable-role-deny-list local variables", () => {
  it("flags SELECT-wrapped assignment, SELECT INTO, and DECLARE initializers", async () => {
    const findings = await scanCheck("nullable-role-deny-list", "vulnerable");
    const titles = findings.map((f) => f.title).join("\n");
    expect(titles).toMatch(/invite_member/);
    expect(titles).toMatch(/kick_member/);
    expect(titles).toMatch(/publish_item/);
    expect(titles).toMatch(/archive_item/);
    expect(titles).toMatch(/declare_member/);
  });

  it("is quiet when the variable, INTO list, or extra-paren COALESCE is coalesced", async () => {
    const findings = await scanCheck("nullable-role-deny-list", "safe");
    expect(findings).toHaveLength(0);
  });
});

describe("nullable-bool-auth-gate", () => {
  it("flags IF NOT of a helper whose body is FALSE OR (nullable = literal)", async () => {
    const findings = await scanCheck("nullable-bool-auth-gate", "vulnerable");
    expect(findings.length).toBeGreaterThanOrEqual(2);
    const titles = findings.map((f) => f.title).join("\n");
    expect(titles).toMatch(/publish_item/);
    expect(titles).toMatch(/require_item_write/);
    expect(titles).toMatch(/approve_item/);
    expect(titles).toMatch(/list_item/);
    expect(titles).toMatch(/wrap_item/);
    expect(titles).toMatch(/select_item/);
    expect(titles).toMatch(/declare_item/);
    expect(titles).toMatch(/case_item/);
    expect(titles).toMatch(/lock_item/);
    expect(titles).not.toMatch(/skip_next_if_deny/);
    const approve = findings.find((f) => /approve_item/.test(f.title));
    expect(approve?.message).toMatch(/auth_can_write_item/);
    expect(approve?.message).not.toMatch(/a local boolean variable/);
  });

  it("does not flag COALESCE / IS NOT TRUE / EXISTS helpers", async () => {
    const findings = await scanCheck("nullable-bool-auth-gate", "safe");
    expect(findings, JSON.stringify(findings, null, 2)).toHaveLength(0);
  });

  it("treats EXISTS helpers as never-null", () => {
    const dir = fixture("nullable-bool-auth-gate", "safe");
    const content = readFileSync(join(dir, "supabase/migrations/001.sql"), "utf8");
    const files = [
      {
        absPath: join(dir, "supabase/migrations/001.sql"),
        relPath: "supabase/migrations/001.sql",
        kind: "migration" as const,
        content,
      },
    ];
    const all = replaySqlFunctions(files);
    let member;
    for (const fn of all.values()) {
      if (fn.name === "auth_is_item_member") member = fn;
    }
    expect(member).toBeTruthy();
    expect(booleanHelperShownNullable(member!, all)).toBe(false);
    let writer;
    for (const fn of all.values()) {
      if (fn.name === "auth_can_write_item") writer = fn;
    }
    expect(writer).toBeTruthy();
    expect(booleanHelperShownNullable(writer!, all)).toBe(false);
  });

  it("treats IN-of-nullable as shown-nullable and does not treat every FROM subquery as null", () => {
    const dir = fixture("nullable-bool-auth-gate", "vulnerable");
    const content = readFileSync(join(dir, "supabase/migrations/001.sql"), "utf8");
    const files = [
      {
        absPath: join(dir, "supabase/migrations/001.sql"),
        relPath: "supabase/migrations/001.sql",
        kind: "migration" as const,
        content,
      },
    ];
    const all = replaySqlFunctions(files);
    const byName = (name: string) => {
      for (const fn of all.values()) {
        if (fn.name === name) return fn;
      }
      return undefined;
    };
    expect(booleanHelperShownNullable(byName("auth_can_write_item")!, all)).toBe(true);
    expect(booleanHelperShownNullable(byName("auth_can_read_item")!, all)).toBe(true);
  });

  it("splits top-level OR before a leading COALESCE", () => {
    const all = new Map();
    const n = exprNullability("COALESCE(a, false) OR public.item_user_role(x) = 'y'", all, new Set());
    expect(n).not.toBe("never");
  });

  it("does not treat IN inside the identifier admin as a comparison", () => {
    const all = new Map();
    expect(exprNullability("admin", all, new Set())).toBe("unknown");
  });

  it("reads the nullability cache during recursion through wrappers", () => {
    const files: IndexedFile[] = [
      {
        absPath: "/tmp/supabase/migrations/001.sql",
        relPath: "supabase/migrations/001.sql",
        kind: "migration",
        content: `
CREATE FUNCTION public.item_user_role(p_id uuid) RETURNS text LANGUAGE sql AS $$
  SELECT r.role FROM public.item_roles r WHERE r.item_id = p_id LIMIT 1
$$;
CREATE FUNCTION public.auth_leaf(p_id uuid) RETURNS boolean LANGUAGE sql AS $$
  SELECT false OR (SELECT public.item_user_role(p_id)) = 'editor'
$$;
CREATE FUNCTION public.auth_mid(p_id uuid) RETURNS boolean LANGUAGE sql AS $$
  SELECT public.auth_leaf(p_id)
$$;
CREATE FUNCTION public.auth_outer(p_id uuid) RETURNS boolean LANGUAGE sql AS $$
  SELECT public.auth_mid(p_id)
$$;
`,
      },
    ];
    const all = replaySqlFunctions(files);
    const byName = (name: string) => {
      for (const fn of all.values()) {
        if (fn.name === name) return fn;
      }
      return undefined;
    };
    expect(booleanHelperShownNullable(byName("auth_leaf")!, all)).toBe(true);
    expect(booleanHelperShownNullable(byName("auth_mid")!, all)).toBe(true);
    expect(booleanHelperShownNullable(byName("auth_outer")!, all)).toBe(true);
  });
});

describe("supabase-view-security-invoker non-exposed schemas", () => {
  it("keeps high when PostgREST exposure is not configured in-repo", async () => {
    const dir = mkdtempSync(join(tmpdir(), "view-priv-"));
    mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
    writeFileSync(
      join(dir, "supabase/migrations/001.sql"),
      `CREATE VIEW public.open_emails AS SELECT id, email FROM public.profiles;
CREATE VIEW private.internal_notes AS SELECT id, body FROM private.notes;
`,
    );
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["supabase-view-security-invoker"] }));
    const views = result.report.findings.filter((f) => f.checkId === "supabase-view-security-invoker");
    const pub = views.find((f) => /public\.open_emails/.test(f.title));
    const priv = views.find((f) => /private\.internal_notes/.test(f.title));
    expect(pub?.severity).toBe("high");
    expect(priv?.severity).toBe("high");
  });

  it("lowers severity when config.toml omits the schema and the view is not granted to JWT roles", async () => {
    const dir = mkdtempSync(join(tmpdir(), "view-cfg-"));
    mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
    writeFileSync(join(dir, "supabase/config.toml"), `[api]\nschemas = ["public"]\n`);
    writeFileSync(
      join(dir, "supabase/migrations/001.sql"),
      `CREATE VIEW public.open_emails AS SELECT id, email FROM public.profiles;
CREATE VIEW private.internal_notes AS SELECT id, body FROM private.notes;
REVOKE ALL ON TABLE private.internal_notes FROM PUBLIC, anon, authenticated;
`,
    );
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["supabase-view-security-invoker"] }));
    const views = result.report.findings.filter((f) => f.checkId === "supabase-view-security-invoker");
    const pub = views.find((f) => /public\.open_emails/.test(f.title));
    const priv = views.find((f) => /private\.internal_notes/.test(f.title));
    expect(pub?.severity).toBe("high");
    expect(priv?.severity).toBe("low");
  });

  it("keeps high when a non-exposed view is granted to authenticated", async () => {
    const dir = mkdtempSync(join(tmpdir(), "view-grant-"));
    mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
    writeFileSync(join(dir, "supabase/config.toml"), `[api]\nschemas = ["public"]\n`);
    writeFileSync(
      join(dir, "supabase/migrations/001.sql"),
      `CREATE VIEW private.internal_notes AS SELECT id, body FROM private.notes;
GRANT SELECT ON TABLE private.internal_notes TO authenticated;
`,
    );
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["supabase-view-security-invoker"] }));
    const priv = result.report.findings.find((f) => /private\.internal_notes/.test(f.title));
    expect(priv?.severity).toBe("high");
  });

  it("keeps high for GRANT ON schema.name, privilege lists, ALL TABLES, DEFAULT PRIVILEGES, and PUBLIC", async () => {
    const grants = [
      `GRANT SELECT ON private.internal_notes TO authenticated;`,
      `GRANT SELECT, INSERT ON private.internal_notes TO authenticated;`,
      `GRANT SELECT ON ALL TABLES IN SCHEMA private TO authenticated;`,
      `ALTER DEFAULT PRIVILEGES IN SCHEMA private GRANT SELECT ON TABLES TO authenticated;`,
      `GRANT SELECT ON private.internal_notes TO PUBLIC;`,
    ];
    for (const grant of grants) {
      const dir = mkdtempSync(join(tmpdir(), "view-grant-form-"));
      mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
      writeFileSync(join(dir, "supabase/config.toml"), `[api]\nschemas = ["public"]\n`);
      writeFileSync(
        join(dir, "supabase/migrations/001.sql"),
        `CREATE VIEW private.internal_notes AS SELECT id, body FROM private.notes;\n${grant}\n`,
      );
      const result = await runScan(baseOpts(dir, { noWrite: true, only: ["supabase-view-security-invoker"] }));
      const priv = result.report.findings.find((f) => /private\.internal_notes/.test(f.title));
      expect(priv?.severity, grant).toBe("high");
    }
  });

  it("unions pgrst.db_schemas with config.toml so a schema exposed in either stays high", async () => {
    const dir = mkdtempSync(join(tmpdir(), "view-pgrst-"));
    mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
    writeFileSync(join(dir, "supabase/config.toml"), `[api]\nschemas = ["public"]\n`);
    writeFileSync(
      join(dir, "supabase/migrations/001.sql"),
      `ALTER ROLE authenticator SET pgrst.db_schemas TO 'public,private';
CREATE VIEW private.internal_notes AS SELECT id, body FROM private.notes;
REVOKE ALL ON TABLE private.internal_notes FROM PUBLIC, anon, authenticated;
`,
    );
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["supabase-view-security-invoker"] }));
    const priv = result.report.findings.find((f) => /private\.internal_notes/.test(f.title));
    expect(priv?.severity).toBe("high");
  });

  it("does not let pgrst.db_schemas change exposedSchemas() for other checks", () => {
    const files: IndexedFile[] = [
      {
        absPath: "/tmp/supabase/config.toml",
        relPath: "supabase/config.toml",
        kind: "config",
        content: `[api]\nschemas = ["public"]\n`,
      },
      {
        absPath: "/tmp/supabase/migrations/001.sql",
        relPath: "supabase/migrations/001.sql",
        kind: "migration",
        content: `ALTER ROLE authenticator SET pgrst.db_schemas TO 'public,private';
CREATE VIEW private.internal_notes AS SELECT id, body FROM private.notes;
GRANT SELECT ON private.internal_notes TO authenticated;
`,
      },
    ];
    expect([...exposedSchemas(files)]).toEqual(["public"]);
    expect(viewExposureSchemas(files)?.has("private")).toBe(true);
    expect(viewExposureSchemas(files)?.has("public")).toBe(true);
    expect(viewGrantedToJwt("private", "internal_notes", files)).toBe(true);
  });

  it("keeps high when PUBLIC is revoked after a grant to authenticated, and when only INSERT is revoked", async () => {
    const dir = mkdtempSync(join(tmpdir(), "view-revoke-"));
    mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
    writeFileSync(join(dir, "supabase/config.toml"), `[api]\nschemas = ["public"]\n`);
    writeFileSync(
      join(dir, "supabase/migrations/001.sql"),
      `CREATE VIEW private.internal_notes AS SELECT id, body FROM private.notes;
GRANT SELECT ON private.internal_notes TO authenticated;
REVOKE ALL ON private.internal_notes FROM PUBLIC;
REVOKE INSERT ON private.internal_notes FROM authenticated;
`,
    );
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["supabase-view-security-invoker"] }));
    const priv = result.report.findings.find((f) => /private\.internal_notes/.test(f.title));
    expect(priv?.severity).toBe("high");
  });

  it("does not let REVOKE FROM PUBLIC clear a grant to authenticated", () => {
    const files: IndexedFile[] = [
      {
        absPath: "/tmp/supabase/migrations/001.sql",
        relPath: "supabase/migrations/001.sql",
        kind: "migration",
        content: `GRANT SELECT ON private.internal_notes TO authenticated;
REVOKE ALL ON private.internal_notes FROM PUBLIC;
`,
      },
    ];
    expect(viewGrantedToJwt("private", "internal_notes", files)).toBe(true);
  });

  it("does not let REVOKE INSERT clear SELECT access", () => {
    const files: IndexedFile[] = [
      {
        absPath: "/tmp/supabase/migrations/001.sql",
        relPath: "supabase/migrations/001.sql",
        kind: "migration",
        content: `GRANT SELECT ON private.internal_notes TO authenticated;
REVOKE INSERT ON private.internal_notes FROM authenticated;
`,
      },
    ];
    expect(viewGrantedToJwt("private", "internal_notes", files)).toBe(true);
  });

  it("strips CASCADE and RESTRICT from role lists", () => {
    const files: IndexedFile[] = [
      {
        absPath: "/tmp/supabase/migrations/001.sql",
        relPath: "supabase/migrations/001.sql",
        kind: "migration",
        content: `GRANT SELECT ON private.internal_notes TO authenticated CASCADE;
REVOKE ALL ON private.other_notes FROM PUBLIC RESTRICT;
GRANT SELECT ON private.other_notes TO anon;
`,
      },
    ];
    expect(viewGrantedToJwt("private", "internal_notes", files)).toBe(true);
    expect(viewGrantedToJwt("private", "other_notes", files)).toBe(true);
  });

  it("never lowers a public-schema view even when config.toml omits public", async () => {
    const dir = mkdtempSync(join(tmpdir(), "view-public-"));
    mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
    writeFileSync(join(dir, "supabase/config.toml"), `[api]\nschemas = ["graphql_public"]\n`);
    writeFileSync(
      join(dir, "supabase/migrations/001.sql"),
      `CREATE VIEW public.open_emails AS SELECT id, email FROM public.profiles;
REVOKE ALL ON TABLE public.open_emails FROM PUBLIC, anon, authenticated;
CREATE VIEW private.internal_notes AS SELECT id, body FROM private.notes;
REVOKE ALL ON TABLE private.internal_notes FROM PUBLIC, anon, authenticated;
`,
    );
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["supabase-view-security-invoker"] }));
    const pub = result.report.findings.find((f) => /public\.open_emails/.test(f.title));
    const priv = result.report.findings.find((f) => /private\.internal_notes/.test(f.title));
    expect(pub?.severity).toBe("high");
    expect(priv?.severity).toBe("low");
  });
});

describe("release workflows ignore floating major tags", () => {
  it("release.yml matches vX.Y.Z and not v0", () => {
    const yml = readFileSync(join(here, "../../../.github/workflows/release.yml"), "utf8");
    expect(yml).toMatch(/v\[0-9\]\+\.\[0-9\]\+\.\[0-9\]\+\*/);
    expect(yml).not.toMatch(/^\s*-\s*"v\*"\s*$/m);
  });
});
