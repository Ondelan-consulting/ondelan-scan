// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import {
  PG_CATALOG_SQL_KEYWORDS,
  isJwtCallable,
  plpgsqlIfBranchEnd,
  plpgsqlThenAt,
  replaySqlFunctions,
  type SqlFunction,
} from "../src/checks/_shared/sql-functions.js";
import type { IndexedFile } from "../src/walk.js";

function sqlFiles(migrations: Record<string, string>): IndexedFile[] {
  return Object.entries(migrations).map(([name, content]) => ({
    absPath: `/tmp/supabase/migrations/${name}`,
    relPath: `supabase/migrations/${name}`,
    kind: "migration" as const,
    content,
  }));
}

function fn(map: Map<string, SqlFunction>, name: string): SqlFunction | undefined {
  for (const f of map.values()) {
    if (f.name === name) return f;
  }
  return undefined;
}

describe("replaySqlFunctions last-CREATE-wins", () => {
  it("keeps the latest body and accumulated grants", () => {
    const files = sqlFiles({
      "001.sql": `
CREATE OR REPLACE FUNCTION public.save_item(p_id uuid, p_payload jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $$
BEGIN
  INSERT INTO public.items (id, payload) VALUES (p_id, p_payload);
  RETURN jsonb_build_object('ok', true);
END;
$$;
REVOKE ALL ON FUNCTION public.save_item(uuid, jsonb) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.save_item(uuid, jsonb) TO authenticated;
`,
      "002.sql": `
CREATE OR REPLACE FUNCTION public.save_item(p_id uuid, p_payload jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''
AS $$
BEGIN
  IF octet_length(p_payload::text) > 10 THEN
    RETURN jsonb_build_object('ok', false);
  END IF;
  INSERT INTO public.items (id, payload) VALUES (p_id, p_payload);
  RETURN jsonb_build_object('ok', true);
END;
$$;
REVOKE ALL ON FUNCTION public.save_item(uuid, jsonb) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.save_item(uuid, jsonb) TO service_role;
`,
    });
    const map = replaySqlFunctions(files);
    const save = fn(map, "save_item");
    expect(save).toBeTruthy();
    expect(save!.body).toMatch(/octet_length/);
    expect(save!.securityDefiner).toBe(true);
    expect(isJwtCallable(save!)).toBe(false);
    expect(save!.grants.has("service_role")).toBe(true);
    expect(save!.grants.has("authenticated")).toBe(false);
    expect(save!.args.some((a) => a.name === "p_payload" && a.type === "jsonb")).toBe(true);
  });

  it("ignores comments, tests, and seed files", () => {
    const files: IndexedFile[] = [
      ...sqlFiles({
        "001.sql": `
-- pg_catalog.coalesce(a, b)
CREATE OR REPLACE FUNCTION public.ok_fn()
RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path = ''
AS $$ SELECT COALESCE('a', 'b'); $$;
`,
      }),
      {
        absPath: "/tmp/supabase/tests/bad.sql",
        relPath: "supabase/tests/bad.sql",
        kind: "other",
        content: `CREATE FUNCTION public.bad() RETURNS text LANGUAGE sql AS $$ SELECT pg_catalog.coalesce('a','b'); $$;`,
      },
      {
        absPath: "/tmp/supabase/seed.sql",
        relPath: "supabase/seed.sql",
        kind: "other",
        content: `CREATE FUNCTION public.seed_fn() RETURNS text LANGUAGE sql AS $$ SELECT pg_catalog.coalesce('a','b'); $$;`,
      },
    ];
    const map = replaySqlFunctions(files);
    expect(fn(map, "ok_fn")?.body).toMatch(/COALESCE/);
    expect(fn(map, "ok_fn")?.body).not.toMatch(/pg_catalog\.coalesce/);
    expect(fn(map, "bad")).toBeUndefined();
    expect(fn(map, "seed_fn")).toBeUndefined();
  });

  it("treats CREATE as GRANT EXECUTE TO PUBLIC, PostgREST-reachable on public", () => {
    const files = sqlFiles({
      "001.sql": `
CREATE FUNCTION public.open_fn() RETURNS void LANGUAGE sql AS $$ SELECT 1; $$;
CREATE FUNCTION private.helper() RETURNS void LANGUAGE sql AS $$ SELECT 1; $$;
`,
    });
    const map = replaySqlFunctions(files);
    expect(isJwtCallable(fn(map, "open_fn")!)).toBe(true);
    expect(isJwtCallable(fn(map, "helper")!)).toBe(false);
    expect(fn(map, "open_fn")!.grants.has("public")).toBe(true);
  });

  it("matches spaced and quoted pg_catalog SQL-keyword calls", () => {
    const samples = [
      `pg_catalog.coalesce(`,
      `pg_catalog . coalesce (`,
      `pg_catalog."nullif"(`,
      `"pg_catalog" . "greatest" (`,
    ];
    for (const s of samples) {
      PG_CATALOG_SQL_KEYWORDS.lastIndex = 0;
      expect(PG_CATALOG_SQL_KEYWORDS.test(s), s).toBe(true);
    }
    PG_CATALOG_SQL_KEYWORDS.lastIndex = 0;
    expect(PG_CATALOG_SQL_KEYWORDS.test("COALESCE(a, b)")).toBe(false);
  });

  it("applies in-place pg_get_functiondef replace patches to the replayed body", () => {
    const files = sqlFiles({
      "001.sql": `
CREATE OR REPLACE FUNCTION private.apply_body_replace(p_signature text, p_from text, p_to text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_def text;
  v_count integer;
BEGIN
  v_def := pg_get_functiondef(p_signature::regprocedure);
  v_count := (length(v_def) - length(replace(v_def, p_from, ''))) / NULLIF(length(p_from), 0);
  IF v_count IS DISTINCT FROM 1 THEN
    RAISE EXCEPTION 'patch_count_%', COALESCE(v_count, -1);
  END IF;
  EXECUTE replace(v_def, p_from, p_to);
END;
$$;

CREATE OR REPLACE FUNCTION public.publish_item(p_org uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF v_role NOT IN ('owner', 'admin') THEN
    RAISE EXCEPTION 'forbidden';
  END IF;
  RETURN jsonb_build_object('ok', true);
END;
$$;
`,
      "002.sql": `
SELECT private.apply_body_replace(
  'public.publish_item(uuid)',
  'IF v_role NOT IN (''owner'', ''admin'') THEN',
  'IF COALESCE(v_role, '''') NOT IN (''owner'', ''admin'') THEN'
);
`,
    });
    const map = replaySqlFunctions(files);
    const pub = fn(map, "publish_item");
    expect(pub?.body).toMatch(/COALESCE\(v_role, ''\) NOT IN/);
    expect(pub?.body).not.toMatch(/IF v_role NOT IN/);
  });

  it("leaves the body unchanged when the from needle is not unique", () => {
    const files = sqlFiles({
      "001.sql": `
CREATE OR REPLACE FUNCTION private.apply_body_replace(p_signature text, p_from text, p_to text)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
  PERFORM pg_get_functiondef(p_signature::regprocedure);
  EXECUTE replace(v_def, p_from, p_to);
END;
$$;

CREATE OR REPLACE FUNCTION public.publish_item()
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
  IF v_role NOT IN ('owner') THEN NULL; END IF;
  IF v_role NOT IN ('owner') THEN NULL; END IF;
END;
$$;
`,
      "002.sql": `
SELECT private.apply_body_replace(
  'public.publish_item()',
  'IF v_role NOT IN (''owner'') THEN',
  'IF COALESCE(v_role, '''') NOT IN (''owner'') THEN'
);
`,
    });
    const map = replaySqlFunctions(files);
    const pub = fn(map, "publish_item");
    expect(pub?.body.match(/IF v_role NOT IN/g)?.length).toBe(2);
    expect(pub?.body).not.toMatch(/COALESCE/);
  });

  it("applies patches in statement order so a later CREATE in the same file wins", () => {
    const files = sqlFiles({
      "001.sql": `
CREATE OR REPLACE FUNCTION private.apply_body_replace(p_target text, p_from text, p_to text)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
  PERFORM pg_get_functiondef(p_target::regprocedure);
  EXECUTE replace(v_def, p_from, p_to);
END;
$$;

CREATE OR REPLACE FUNCTION public.publish_item()
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
  IF v_role NOT IN ('owner') THEN NULL; END IF;
END;
$$;

SELECT private.apply_body_replace(
  'public.publish_item()',
  'IF v_role NOT IN (''owner'') THEN',
  'IF COALESCE(v_role, '''') NOT IN (''owner'') THEN'
);

CREATE OR REPLACE FUNCTION public.publish_item()
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
  IF v_role NOT IN ('staff') THEN NULL; END IF;
END;
$$;
`,
    });
    const map = replaySqlFunctions(files);
    const pub = fn(map, "publish_item");
    expect(pub?.body).toMatch(/NOT IN \('staff'\)/);
    expect(pub?.body).not.toMatch(/COALESCE/);
  });

  it("does not apply a patch whose from/to arguments are concatenated expressions", () => {
    const files = sqlFiles({
      "001.sql": `
CREATE OR REPLACE FUNCTION private.apply_body_replace(p_target text, p_from text, p_to text)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
  PERFORM pg_get_functiondef(p_target::regprocedure);
  EXECUTE replace(v_def, p_from, p_to);
END;
$$;

CREATE OR REPLACE FUNCTION public.publish_item()
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
  IF v_role NOT IN ('owner') THEN NULL; END IF;
END;
$$;

SELECT private.apply_body_replace(
  'public.publish_item()',
  'IF v_role NOT IN (' || '''owner'') THEN',
  'IF COALESCE(v_role, '''') NOT IN (''owner'') THEN'
);
`,
    });
    const map = replaySqlFunctions(files);
    const pub = fn(map, "publish_item");
    expect(pub?.body).toMatch(/IF v_role NOT IN \('owner'\)/);
    expect(pub?.body).not.toMatch(/COALESCE/);
  });

  it("does not treat a helper as a patcher unless params are target, from, to", () => {
    const files = sqlFiles({
      "001.sql": `
CREATE OR REPLACE FUNCTION private.apply_body_replace(p_target text, p_from text, p_to text)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
  PERFORM pg_get_functiondef('public.publish_item()'::regprocedure);
  EXECUTE replace(v_def, 'x', 'y');
END;
$$;

CREATE OR REPLACE FUNCTION public.publish_item()
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
  IF v_role NOT IN ('owner') THEN NULL; END IF;
END;
$$;

SELECT private.apply_body_replace(
  'public.publish_item()',
  'IF v_role NOT IN (''owner'') THEN',
  'IF COALESCE(v_role, '''') NOT IN (''owner'') THEN'
);
`,
    });
    const map = replaySqlFunctions(files);
    const pub = fn(map, "publish_item");
    expect(pub?.body).toMatch(/IF v_role NOT IN \('owner'\)/);
    expect(pub?.body).not.toMatch(/COALESCE/);
  });

  it("drops a function so a later CREATE is a new object", () => {
    const files = sqlFiles({
      "001.sql": `
CREATE FUNCTION public.tmp_fn() RETURNS void LANGUAGE sql AS $$ SELECT 1; $$;
GRANT EXECUTE ON FUNCTION public.tmp_fn() TO authenticated;
`,
      "002.sql": `DROP FUNCTION public.tmp_fn();`,
    });
    const map = replaySqlFunctions(files);
    expect(fn(map, "tmp_fn")).toBeUndefined();
  });

  it("still applies GRANT/REVOKE inside a dollar-quoted DO block", () => {
    const files = sqlFiles({
      "001.sql": `
CREATE FUNCTION public.open_fn() RETURNS void LANGUAGE sql AS $$ SELECT 1; $$;
DO $$
BEGIN
  REVOKE ALL ON FUNCTION public.open_fn() FROM PUBLIC, anon, authenticated;
  GRANT EXECUTE ON FUNCTION public.open_fn() TO service_role;
END;
$$;
`,
    });
    const map = replaySqlFunctions(files);
    const open = fn(map, "open_fn");
    expect(open).toBeTruthy();
    expect(isJwtCallable(open!)).toBe(false);
    expect(open!.grants.has("service_role")).toBe(true);
    expect(open!.grants.has("public")).toBe(false);
  });

  it("does not treat SELECT inside a dollar-quoted patch argument as a patch call", () => {
    const files = sqlFiles({
      "001.sql": `
CREATE OR REPLACE FUNCTION private.apply_body_replace(p_target text, p_from text, p_to text)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
  PERFORM pg_get_functiondef(p_target::regprocedure);
  EXECUTE replace(v_def, p_from, p_to);
END;
$$;

CREATE OR REPLACE FUNCTION public.publish_item()
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
  IF v_role NOT IN ('owner') THEN NULL; END IF;
END;
$$;

SELECT private.apply_body_replace(
  'public.publish_item()',
  'SELECT leftover(',
  'SELECT patched('
);
`,
    });
    const map = replaySqlFunctions(files);
    const pub = fn(map, "publish_item");
    expect(pub?.body).toMatch(/IF v_role NOT IN \('owner'\)/);
  });
});

function branchOf(src: string): string {
  const ifAt = src.search(/\bIF\b/i);
  const thenAt = plpgsqlThenAt(src, ifAt + 2);
  expect(thenAt).toBeGreaterThan(0);
  return src.slice(thenAt, plpgsqlIfBranchEnd(src, thenAt));
}

describe("plpgsqlIfBranchEnd", () => {
  it("keeps a SQL CASE expression END inside the branch", () => {
    const src = `
BEGIN
  IF NOT helper() THEN
    v := CASE WHEN x THEN 'a' ELSE 'b' END;
    RAISE EXCEPTION 'forbidden';
  END IF;
END;
`;
    const branch = branchOf(src);
    expect(branch).toMatch(/CASE WHEN/);
    expect(branch).toMatch(/RAISE EXCEPTION 'forbidden'/);
    expect(branch).not.toMatch(/END IF/);
  });

  it("does not treat FOR UPDATE as a loop", () => {
    const src = `
BEGIN
  IF NOT helper() THEN
    PERFORM 1 FROM t WHERE id = p FOR UPDATE;
    RAISE EXCEPTION 'forbidden';
  END IF;
END;
`;
    const branch = branchOf(src);
    expect(branch).toMatch(/FOR UPDATE/);
    expect(branch).toMatch(/RAISE EXCEPTION 'forbidden'/);
    expect(branch).not.toMatch(/END IF/);
  });

  it("does not treat IF NOT EXISTS in DDL as a nested IF", () => {
    const src = `
BEGIN
  IF NOT helper() THEN
    CREATE TABLE IF NOT EXISTS foo (id int);
    RAISE EXCEPTION 'forbidden';
  END IF;
END;
`;
    const branch = branchOf(src);
    expect(branch).toMatch(/CREATE TABLE IF NOT EXISTS/);
    expect(branch).toMatch(/RAISE EXCEPTION 'forbidden'/);
    expect(branch).not.toMatch(/END IF/);
  });

  it("counts FOR ... LOOP once so END LOOP does not leak past the branch", () => {
    const src = `
BEGIN
  IF NOT helper() THEN
    FOR i IN 1..2 LOOP
      NULL;
    END LOOP;
    RAISE EXCEPTION 'forbidden';
  END IF;
END;
`;
    const branch = branchOf(src);
    expect(branch).toMatch(/END LOOP/);
    expect(branch).toMatch(/RAISE EXCEPTION 'forbidden'/);
    expect(branch).not.toMatch(/END IF/);
  });
});
