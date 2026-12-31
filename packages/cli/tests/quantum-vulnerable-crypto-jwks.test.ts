// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { net } from "../src/net.js";
import { parseArgs } from "../src/parse-args.js";
import { htmlReporter } from "../src/reporters/html.js";
import { jsonReporter } from "../src/reporters/json.js";
import { markdownReporter } from "../src/reporters/markdown.js";
import { renderSarif } from "../src/reporters/sarif.js";
import { renderTerminal } from "../src/reporters/terminal.js";
import { exitCodeFor } from "../src/exit-code.js";
import { runScan } from "../src/engine.js";
import { rsaModulusBits } from "../src/checks/quantum-vulnerable-crypto/jwks.js";
import { baseOpts } from "./helpers.js";

const origFetch = net.fetch;
afterEach(() => {
  net.fetch = origFetch;
});

function tmp(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function modulus(bits: number): string {
  const bytes = bits / 8;
  return Buffer.alloc(bytes, 0xff).toString("base64url");
}

function jwksResponse(doc: unknown, init: ResponseInit = {}): Response {
  const body = JSON.stringify(doc);
  return new Response(body, {
    status: 200,
    headers: { "content-type": "application/json", "content-length": String(Buffer.byteLength(body)), ...init.headers },
    ...init,
  });
}

function mockFetch(handler: (url: string, init?: RequestInit) => Promise<Response> | Response): string[] {
  const seen: string[] = [];
  net.fetch = (async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    seen.push(url);
    const headers = init?.headers;
    const blob = JSON.stringify(headers ?? {});
    expect(blob.toLowerCase()).not.toMatch(/authorization|cookie|api-key|anon/);
    expect(init?.method ?? "GET").toBe("GET");
    return handler(url, init);
  }) as typeof net.fetch;
  return seen;
}

async function scanJwks(dir: string, extra: Parameters<typeof baseOpts>[1] = {}) {
  return runScan(
    baseOpts(dir, {
      noWrite: true,
      only: ["quantum-vulnerable-crypto"],
      ...extra,
    }),
  );
}

function emptyApp(): string {
  const dir = tmp("qvc-jwks-app-");
  writeFileSync(join(dir, "app.ts"), "export const n = 1;\n");
  return dir;
}

describe("rsaModulusBits", () => {
  it("reads 1024, 2048, and 3072 from base64url n", () => {
    expect(rsaModulusBits(modulus(1024))).toBe(1024);
    expect(rsaModulusBits(modulus(2048))).toBe(2048);
    expect(rsaModulusBits(modulus(3072))).toBe(3072);
  });
});

describe("parseArgs --jwks / --supabase-url", () => {
  it("parses repeatable --jwks and --supabase-url", () => {
    const o = parseArgs(
      [
        "--jwks",
        "https://idp.example/.well-known/jwks.json",
        "--jwks=https://idp.example/keys",
        "--supabase-url",
        "https://exampleproj.supabase.co",
      ],
      {},
    );
    expect(o.jwks).toEqual(["https://idp.example/.well-known/jwks.json", "https://idp.example/keys"]);
    expect(o.supabaseUrl).toBe("https://exampleproj.supabase.co");
  });

  it("rejects non-https --jwks and malformed --supabase-url", () => {
    expect(() => parseArgs(["--jwks", "http://idp.example/jwks.json"], {})).toThrow(/https/);
    expect(() => parseArgs(["--jwks", "https://user:pass@idp.example/jwks.json"], {})).toThrow(/credentials/);
    expect(() => parseArgs(["--supabase-url", "https://db.exampleproj.supabase.co"], {})).toThrow(/supabase\.co/);
    expect(() => parseArgs(["--supabase-url", "http://exampleproj.supabase.co"], {})).toThrow(/https/);
  });
});

describe("quantum-vulnerable-crypto live JWKS", () => {
  it("does not fetch unless --jwks or --supabase-url is set", async () => {
    let called = 0;
    net.fetch = (async () => {
      called += 1;
      throw new Error("fetch must not run");
    }) as typeof net.fetch;
    const dir = emptyApp();
    writeFileSync(join(dir, "app.ts"), `export const url = "https://exampleproj.supabase.co";\n`);
    const result = await scanJwks(dir);
    expect(called).toBe(0);
    expect(result.report.findings.filter((f) => f.checkId === "quantum-vulnerable-crypto")).toHaveLength(0);
    expect(
      result.report.notChecked.some(
        (n) => n.checkId === "quantum-vulnerable-crypto:jwks" && /--jwks/.test(n.reason) && /--supabase-url/.test(n.reason),
      ),
    ).toBe(true);
  });

  it("classifies every key type from a mocked JWKS", async () => {
    const url = "https://idp.example/.well-known/jwks.json";
    mockFetch(() =>
      jwksResponse({
        keys: [
          { kty: "EC", crv: "P-256", kid: "p256", alg: "ES256", x: "AA", y: "AA" },
          { kty: "EC", crv: "secp256k1", kid: "k1", alg: "ES256K", x: "AA", y: "AA" },
          { kty: "OKP", crv: "Ed25519", kid: "ed", alg: "EdDSA", x: "AA" },
          { kty: "OKP", crv: "X25519", kid: "x", x: "AA" },
          { kty: "RSA", kid: "r1024", alg: "RS256", n: modulus(1024), e: "AQAB" },
          { kty: "RSA", kid: "r2048", alg: "RS256", n: modulus(2048), e: "AQAB" },
          { kty: "RSA", kid: "r3072", alg: "RS256", n: modulus(3072), e: "AQAB" },
          { kty: "EC", crv: "P-384", kid: "p384", alg: "ES384", x: "AA", y: "AA" },
          { kty: "EC", crv: "P-521", kid: "p521", alg: "ES512", x: "AA", y: "AA" },
        ],
      }),
    );
    const result = await scanJwks(emptyApp(), { jwks: [url] });
    const found = result.report.findings.filter((f) => f.checkId === "quantum-vulnerable-crypto");
    const byKid = (kid: string) => found.filter((f) => f.evidence.includes(`kid=${kid}`));
    expect(byKid("p256")[0]?.severity).toBe("medium");
    expect(byKid("p256")[0]?.ruleId).toBe("ecc-under-384");
    expect(byKid("k1")[0]?.severity).toBe("medium");
    expect(byKid("ed")[0]?.severity).toBe("medium");
    expect(byKid("x")[0]?.ruleId).toBe("x25519-alone");
    expect(byKid("r1024")[0]?.severity).toBe("high");
    expect(byKid("r1024")[0]?.ruleId).toBe("rsa-under-2048");
    expect(byKid("r2048")[0]?.severity).toBe("low");
    expect(byKid("r2048")[0]?.ruleId).toBe("rsa-under-3072");
    expect(byKid("r3072")).toHaveLength(0);
    expect(byKid("p384")[0]?.severity).toBe("low");
    expect(byKid("p521")[0]?.severity).toBe("low");
    expect(found.every((f) => f.evidence.includes(url) || f.message.includes(url))).toBe(true);
    expect(found.some((f) => /ES256/.test(f.evidence + f.message))).toBe(true);
  });

  it("raises CRITICAL on private JWK parameters and never prints them", async () => {
    const secret = "PRIVATE_D_FAKE_VALUE_DO_NOT_PRINT";
    const url = "https://idp.example/jwks.json";
    mockFetch(() =>
      jwksResponse({
        keys: [{ kty: "EC", crv: "P-256", kid: "leaked", alg: "ES256", x: "AA", y: "AA", d: secret, p: "PVAL", q: "QVAL" }],
      }),
    );
    const result = await scanJwks(emptyApp(), { jwks: [url] });
    const found = result.report.findings.filter((f) => f.ruleId === "jwks-private-params");
    expect(found).toHaveLength(1);
    expect(found[0]?.severity).toBe("critical");
    const blob = JSON.stringify(result.report);
    expect(blob).not.toContain(secret);
    expect(blob).not.toContain("PVAL");
    expect(blob).not.toContain("QVAL");
    expect(blob).toMatch(/private/i);
  });

  it("reports INFO for HS256-only and empty JWKS", async () => {
    const hmacUrl = "https://idp.example/hmac.json";
    const emptyUrl = "https://idp.example/empty.json";
    mockFetch((url) => {
      if (url.includes("hmac")) return jwksResponse({ keys: [{ kty: "oct", kid: "hs", alg: "HS256" }] });
      return jwksResponse({ keys: [] });
    });
    const hmac = await scanJwks(emptyApp(), { jwks: [hmacUrl] });
    const empty = await scanJwks(emptyApp(), { jwks: [emptyUrl] });
    expect(hmac.report.findings.some((f) => f.severity === "info" && f.ruleId === "jwks-hmac-or-empty")).toBe(true);
    expect(empty.report.findings.some((f) => f.severity === "info" && f.ruleId === "jwks-hmac-or-empty")).toBe(true);
    expect(hmac.report.summary.info).toBeGreaterThan(0);
    expect(exitCodeFor(hmac.report, "high")).toBe(0);
    expect(exitCodeFor(hmac.report, "low")).toBe(0);
  });

  it("records a timeout without treating it as a pass", async () => {
    net.fetch = (async () => {
      const err = new Error("aborted");
      err.name = "TimeoutError";
      throw err;
    }) as typeof net.fetch;
    const result = await scanJwks(emptyApp(), { jwks: ["https://idp.example/jwks.json"] });
    expect(result.report.findings.filter((f) => f.checkId === "quantum-vulnerable-crypto")).toHaveLength(0);
    expect(result.report.notChecked.some((n) => /timed out/i.test(n.reason))).toBe(true);
  });

  it("refuses an oversize JWKS body", async () => {
    mockFetch(
      () =>
        new Response("x".repeat(70_000), {
          status: 200,
          headers: { "content-type": "application/json", "content-length": "70000" },
        }),
    );
    const result = await scanJwks(emptyApp(), { jwks: ["https://idp.example/jwks.json"] });
    expect(result.report.findings.filter((f) => f.checkId === "quantum-vulnerable-crypto")).toHaveLength(0);
    expect(result.report.notChecked.some((n) => /exceeded|cap|oversize/i.test(n.reason))).toBe(true);
  });

  it("refuses non-https JWKS even if passed through options", async () => {
    let called = 0;
    net.fetch = (async () => {
      called += 1;
      throw new Error("must not fetch http");
    }) as typeof net.fetch;
    const result = await scanJwks(emptyApp(), { jwks: ["http://idp.example/jwks.json"] });
    expect(called).toBe(0);
    expect(result.report.notChecked.some((n) => /https/i.test(n.reason))).toBe(true);
  });

  it("refuses a cross-host redirect", async () => {
    const seen: string[] = [];
    mockFetch((url) => {
      seen.push(url);
      return new Response(null, {
        status: 302,
        headers: { location: "https://evil.example/jwks.json" },
      });
    });
    const result = await scanJwks(emptyApp(), { jwks: ["https://idp.example/jwks.json"] });
    expect(seen).toEqual(["https://idp.example/jwks.json"]);
    expect(result.report.notChecked.some((n) => /cross-host/i.test(n.reason))).toBe(true);
    expect(JSON.stringify(result.report.findings)).not.toMatch(/evil\.example/);
  });

  it("follows a same-host redirect once", async () => {
    const seen: string[] = [];
    net.fetch = (async (input: string | URL) => {
      const url = String(input);
      seen.push(url);
      if (url.endsWith("/start")) {
        return new Response(null, {
          status: 302,
          headers: { location: "https://idp.example/auth/v1/.well-known/jwks.json" },
        });
      }
      return jwksResponse({ keys: [{ kty: "EC", crv: "P-256", kid: "p256", alg: "ES256", x: "AA", y: "AA" }] });
    }) as typeof net.fetch;
    const result = await scanJwks(emptyApp(), { jwks: ["https://idp.example/start"] });
    expect(seen).toEqual(["https://idp.example/start", "https://idp.example/auth/v1/.well-known/jwks.json"]);
    expect(result.report.findings.some((f) => f.ruleId === "ecc-under-384")).toBe(true);
  });

  it("records invalid JSON as not checked", async () => {
    mockFetch(() => new Response("not-json {", { status: 200, headers: { "content-type": "application/json" } }));
    const result = await scanJwks(emptyApp(), { jwks: ["https://idp.example/jwks.json"] });
    expect(result.report.notChecked.some((n) => /valid JSON/i.test(n.reason))).toBe(true);
  });

  it("derives the Supabase JWKS path from --supabase-url", async () => {
    const seen: string[] = [];
    mockFetch((url) => {
      seen.push(url);
      return jwksResponse({ keys: [{ kty: "EC", crv: "P-256", kid: "sb", alg: "ES256", x: "AA", y: "AA" }] });
    });
    const result = await scanJwks(emptyApp(), { supabaseUrl: "https://exampleproj.supabase.co" });
    expect(seen).toEqual(["https://exampleproj.supabase.co/auth/v1/.well-known/jwks.json"]);
    expect(result.report.findings.some((f) => f.evidence.includes("kid=sb"))).toBe(true);
  });

  it("wires JWKS findings into terminal, json, sarif, md, and html", async () => {
    mockFetch(() =>
      jwksResponse({ keys: [{ kty: "EC", crv: "P-256", kid: "p256", alg: "ES256", x: "AA", y: "AA" }] }),
    );
    const result = await scanJwks(emptyApp(), { jwks: ["https://idp.example/jwks.json"], json: true });
    const report = result.report;
    expect(report.findings.some((f) => f.ruleId === "ecc-under-384" && f.severity === "medium")).toBe(true);
    const terminal = renderTerminal(report, { color: false, verbose: true });
    const json = jsonReporter.render(report);
    const sarif = renderSarif(report);
    const md = markdownReporter.render(report);
    const html = htmlReporter.render(report);
    for (const body of [terminal, json, sarif, md, html, result.stdout]) {
      expect(body).toMatch(/p256|ES256|ecc-under-384|P-256/);
      expect(body).toMatch(/https:\/\/idp\.example\/jwks\.json/);
      expect(body.toLowerCase()).not.toMatch(/your app is secure/);
    }
    expect(html).toMatch(/sev-medium/);
    expect(JSON.parse(sarif).runs[0].results.some((r: { ruleId: string }) => r.ruleId === "quantum-vulnerable-crypto")).toBe(
      true,
    );
  });
});
