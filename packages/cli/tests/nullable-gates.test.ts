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
import { baseOpts, fixture, scanCheck } from "./helpers.js";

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
    expect(titles).not.toMatch(/skip_next_if_deny/);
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
});

describe("release workflows ignore floating major tags", () => {
  it("release.yml matches vX.Y.Z and not v0", () => {
    const yml = readFileSync(join(here, "../../../.github/workflows/release.yml"), "utf8");
    expect(yml).toMatch(/v\[0-9\]\+\.\[0-9\]\+\.\[0-9\]\+\*/);
    expect(yml).not.toMatch(/^\s*-\s*"v\*"\s*$/m);
  });
});
