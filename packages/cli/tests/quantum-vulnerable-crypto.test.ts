// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { renderSarif } from "../src/reporters/sarif.js";
import { indexProject } from "../src/walk.js";
import { runScan } from "../src/engine.js";
import { baseOpts, fixture, scanCheck } from "./helpers.js";

function tmp(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

describe("quantum-vulnerable-crypto rules", () => {
  it("flags DSA, DH, pairing, ECC-under-384, RSA-2048, and P-384 with the expected severities", async () => {
    const findings = await scanCheck("quantum-vulnerable-crypto", "vulnerable");
    const byRule = new Map<string, typeof findings>();
    for (const f of findings) {
      const id = f.ruleId ?? "";
      const list = byRule.get(id) ?? [];
      list.push(f);
      byRule.set(id, list);
    }
    expect(byRule.get("dsa")?.length).toBeGreaterThan(0);
    expect(byRule.get("dsa")?.every((f) => f.severity === "high")).toBe(true);
    expect(findings.some((f) => f.ruleId === "finite-field-dh" || f.ruleId === "dh-under-2048")).toBe(true);
    expect(byRule.get("pairing-ecc")?.length).toBeGreaterThan(0);
    expect(byRule.get("ecc-under-384")?.length).toBeGreaterThan(0);
    expect(byRule.get("ecc-under-384")?.every((f) => f.severity === "medium")).toBe(true);
    expect(byRule.get("x25519-alone")?.length).toBeGreaterThan(0);
    expect(byRule.get("rsa-under-3072")?.length).toBeGreaterThan(0);
    expect(byRule.get("rsa-under-3072")?.every((f) => f.severity === "low")).toBe(true);
    expect(byRule.get("p384-p521-signing")?.length).toBeGreaterThan(0);
    expect(byRule.get("p384-p521-signing")?.every((f) => f.severity === "low")).toBe(true);
    for (const f of findings) {
      expect(f.fix).toMatch(/ML-KEM|ML-DSA|SLH-DSA|RSA-3072|ES384|X25519MLKEM768/);
      expect(f.fix + f.message).toMatch(/2027|2028|2033|immediate|disallowed/i);
    }
  });

  it("flags JS/TS, Python, Go, YAML, JSON, and shell in the vulnerable fixture", async () => {
    const findings = await scanCheck("quantum-vulnerable-crypto", "vulnerable");
    const files = findings.map((f) => f.evidence.replace(/\\/g, "/"));
    expect(files.some((e) => e.includes("src/dsa.ts"))).toBe(true);
    expect(files.some((e) => e.includes("crypto/keys.py"))).toBe(true);
    expect(files.some((e) => e.includes("crypto/keys.go"))).toBe(true);
    expect(files.some((e) => e.includes("config/jwt.yml"))).toBe(true);
    expect(files.some((e) => e.includes("config/jwk.json"))).toBe(true);
    expect(files.some((e) => e.includes("scripts/gen-keys.sh"))).toBe(true);
  });

  it("is quiet on verification-only, hybrid KEM, comments, tests, vendor, and RSA-3072+", async () => {
    const findings = await scanCheck("quantum-vulnerable-crypto", "safe");
    expect(findings, JSON.stringify(findings, null, 2)).toHaveLength(0);
  });

  it("does not flag jwtVerify + remote JWKS with ES256", async () => {
    const dir = tmp("qvc-jwks-");
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(
      join(dir, "src/auth.ts"),
      `import { jwtVerify, createRemoteJWKSet } from "jose";
const JWKS = createRemoteJWKSet(new URL("https://idp.example/.well-known/jwks.json"));
export async function ok(token: string) {
  return jwtVerify(token, JWKS, { algorithms: ["ES256"] });
}
`,
    );
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["quantum-vulnerable-crypto"] }));
    expect(result.report.findings.filter((f) => f.checkId === "quantum-vulnerable-crypto")).toHaveLength(0);
  });

  it("does not flag hybrid X25519MLKEM768 / X25519Kyber768", async () => {
    const dir = tmp("qvc-hybrid-");
    writeFileSync(join(dir, "kem.ts"), `export const g = "X25519MLKEM768";\nexport const k = "X25519Kyber768";\n`);
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["quantum-vulnerable-crypto"] }));
    expect(result.report.findings).toHaveLength(0);
  });

  it("does not flag generateKeyPair('dsa') in a comment", async () => {
    const dir = tmp("qvc-comment-");
    writeFileSync(join(dir, "app.ts"), `// generateKeyPairSync("dsa")\nexport const n = 1;\n`);
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["quantum-vulnerable-crypto"] }));
    expect(result.report.findings).toHaveLength(0);
  });

  it("does not flag Python hash comments", async () => {
    const dir = tmp("qvc-py-comment-");
    writeFileSync(join(dir, "app.py"), `# dsa.generate_private_key(key_size=1024)\nprint("ok")\n`);
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["quantum-vulnerable-crypto"] }));
    expect(result.report.findings).toHaveLength(0);
  });

  it("skips lockfiles and vendor dirs", async () => {
    const dir = tmp("qvc-vendor-");
    mkdirSync(join(dir, "vendor"), { recursive: true });
    writeFileSync(join(dir, "package-lock.json"), `{"ed25519": "1.0.0", "prime256v1": true}\n`);
    writeFileSync(join(dir, "vendor/old.js"), `generateKeyPairSync("dsa");\n`);
    const indexed = await indexProject(dir);
    expect(indexed.files.every((f) => !f.relPath.includes("vendor"))).toBe(true);
    expect(indexed.files.every((f) => !f.relPath.endsWith("package-lock.json"))).toBe(true);
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["quantum-vulnerable-crypto"] }));
    expect(result.report.findings).toHaveLength(0);
  });

  it("indexes Python, Go, and shell files", async () => {
    const dir = tmp("qvc-index-");
    writeFileSync(join(dir, "a.py"), "print(1)\n");
    writeFileSync(join(dir, "a.go"), "package main\n");
    writeFileSync(join(dir, "a.sh"), "#!/bin/sh\n");
    const indexed = await indexProject(dir);
    const rels = indexed.files.map((f) => f.relPath.replace(/\\/g, "/"));
    expect(rels).toEqual(expect.arrayContaining(["a.py", "a.go", "a.sh"]));
  });

  it("emits SARIF with the check id and per-rule findings", async () => {
    const result = await runScan(
      baseOpts(fixture("quantum-vulnerable-crypto", "vulnerable"), {
        format: "sarif",
        noWrite: true,
        only: ["quantum-vulnerable-crypto"],
      }),
    );
    const doc = JSON.parse(renderSarif(result.report)) as {
      version: string;
      runs: { tool: { driver: { rules: { id: string }[] } }; results: { ruleId: string; level: string }[] }[];
    };
    expect(doc.version).toBe("2.1.0");
    expect(doc.runs[0]?.tool.driver.rules.some((r) => r.id === "quantum-vulnerable-crypto")).toBe(true);
    expect(doc.runs[0]?.results.length).toBeGreaterThan(0);
    expect(doc.runs[0]?.results.every((r) => r.ruleId === "quantum-vulnerable-crypto")).toBe(true);
  });
});
