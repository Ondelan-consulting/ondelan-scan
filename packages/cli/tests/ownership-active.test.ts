import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { net } from "../src/net.js";
import {
  generateOwnershipToken,
  proveOwnership,
  supabaseRefFromDb,
  supabaseRefFromUrl,
} from "../src/ownership.js";
import type { Check } from "../src/checks/types.js";
import { loadChecks } from "../src/checks/loader.js";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("ownership proof", () => {
  it("parses matching supabase refs from db and url", () => {
    expect(supabaseRefFromDb("postgresql://postgres.abcdxyz:x@aws-0-us-east-1.pooler.supabase.com:6543/postgres")).toBe(
      "abcdxyz",
    );
    expect(supabaseRefFromUrl(new URL("https://abcdxyz.supabase.co"))).toBe("abcdxyz");
  });

  it("refuses active mode without --i-own-this", async () => {
    const r = await proveOwnership({
      url: "https://abcdxyz.supabase.co",
      iOwnThis: false,
      db: "postgresql://postgres.abcdxyz:x@aws-0-us-east-1.pooler.supabase.com:6543/postgres",
      root: tmpdir(),
    });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(/i-own-this/);
  });

  it("accepts --db when the project ref matches the supabase URL", async () => {
    const r = await proveOwnership({
      url: "https://abcdxyz.supabase.co",
      iOwnThis: true,
      db: "postgresql://postgres.abcdxyz:x@aws-0-us-east-1.pooler.supabase.com:6543/postgres",
      root: tmpdir(),
    });
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.method).toBe("db");
  });

  it("refuses when db project ref does not match url and no well-known token", async () => {
    const dir = mkdtempSync(join(tmpdir(), "own-"));
    const r = await proveOwnership({
      url: "https://abcdxyz.supabase.co",
      iOwnThis: true,
      db: "postgresql://postgres.otherproj:x@aws-0-us-east-1.pooler.supabase.com:6543/postgres",
      root: dir,
    });
    expect(r.ok).toBe(false);
  });

  it("accepts a well-known token on the same origin", async () => {
    const dir = mkdtempSync(join(tmpdir(), "own-"));
    const url = new URL("https://app.example.com");
    const token = generateOwnershipToken(dir, url);
    vi.spyOn(net, "fetch").mockResolvedValue(
      new Response(token, { status: 200, headers: { "content-type": "text/plain" } }),
    );
    const r = await proveOwnership({
      url: url.origin,
      iOwnThis: true,
      root: dir,
    });
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.method).toBe("well-known");
  });

  it("refuses a cross-origin redirect on the well-known file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "own-"));
    const url = new URL("https://app.example.com");
    generateOwnershipToken(dir, url);
    vi.spyOn(net, "fetch").mockResolvedValue(
      new Response("", { status: 302, headers: { location: "https://evil.example/.well-known/ondelan-scan.txt" } }),
    );
    const r = await proveOwnership({ url: url.origin, iOwnThis: true, root: dir });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(/cross-origin/);
  });
});

describe("active-anon-read", () => {
  it("flags tables the anon key can read", async () => {
    const checks = await loadChecks();
    const check = checks.find((c) => c.meta.id === "active-anon-read") as Check;
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/rest/v1/")) {
        return new Response(JSON.stringify({ paths: { "/profiles": {}, "/invoices": {} } }), { status: 200 });
      }
      if (url.includes("/rest/v1/profiles")) {
        return new Response(JSON.stringify([{ id: "1" }]), {
          status: 200,
          headers: { "content-range": "0-0/12" },
        });
      }
      if (url.includes("/storage/v1/bucket")) {
        return new Response(JSON.stringify([{ name: "uploads", public: true }]), { status: 200 });
      }
      return new Response("[]", { status: 200 });
    });
    const findings = await check.detect({
      root: process.cwd(),
      files: [],
      active: {
        origin: "https://abcdxyz.supabase.co",
        url: new URL("https://abcdxyz.supabase.co"),
        anonKey: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYW5vbiJ9.FAKESIGNATURE",
        fetch: fetchMock,
      },
    });
    expect(findings.some((f) => /Anon can read profiles/.test(f.title))).toBe(true);
    expect(findings.some((f) => /uploads/.test(f.title))).toBe(true);
    expect(fetchMock.mock.calls.every((c) => String(c[0]).startsWith("https://abcdxyz.supabase.co"))).toBe(true);
    const inits = fetchMock.mock.calls.map((c) => c[1] as RequestInit | undefined);
    expect(inits.every((i) => !i?.method || i.method === "GET")).toBe(true);
  });
});

describe("engine refuses --active without proof", () => {
  it("throws before probing", async () => {
    const { runScan } = await import("../src/engine.js");
    const dir = mkdtempSync(join(tmpdir(), "act-"));
    writeFileSync(join(dir, "README.md"), "x\n");
    await expect(
      runScan({
        help: false,
        version: false,
        listChecks: false,
        path: dir,
        out: dir,
        json: false,
        jsonExplicit: false,
        fix: false,
        fixCommit: false,
        active: true,
        url: "https://abcdxyz.supabase.co",
        iOwnThis: false,
        proveOwnership: false,
        online: false,
        jwks: [],
        verbose: false,
        format: "terminal",
        failOn: "high",
        noWrite: false,
        only: [],
        skip: [],
        exclude: [],
      }),
    ).rejects.toThrow(/i-own-this/);
  });
});
