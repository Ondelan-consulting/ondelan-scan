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

  async function scanQvc(dir: string) {
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["quantum-vulnerable-crypto"] }));
    return result.report.findings.filter((f) => f.checkId === "quantum-vulnerable-crypto");
  }

  it("1 YAML apostrophe does not keep a later hash-comment algorithm live", async () => {
    const dir = tmp("qvc-yaml-apos-");
    writeFileSync(
      join(dir, "jwt.yml"),
      `description: Jean's scanner
# algorithm: ES256
algorithm: ML-DSA-65
`,
    );
    expect(await scanQvc(dir)).toHaveLength(0);
  });

  it("2 shell hash in a filename is not treated as a comment", async () => {
    const dir = tmp("qvc-shell-hash-");
    writeFileSync(join(dir, "gen.sh"), `ssh-keygen -f ./id#prod -t ed25519 -N ""\n`);
    const findings = await scanQvc(dir);
    expect(findings.some((f) => f.ruleId === "ecc-under-384")).toBe(true);
  });

  it("3 RFC 3526 getDiffieHellman modp14/modp16 are not immediate DH findings", async () => {
    const dir = tmp("qvc-modp16-");
    writeFileSync(
      join(dir, "dh.ts"),
      `import { getDiffieHellman } from "node:crypto";
export const strong = getDiffieHellman("modp16");
export const ok = getDiffieHellman("modp14");
`,
    );
    expect(await scanQvc(dir)).toHaveLength(0);

    writeFileSync(
      join(dir, "weak.ts"),
      `import { getDiffieHellman } from "node:crypto";
export const weak = getDiffieHellman("modp2");
`,
    );
    const weak = await scanQvc(dir);
    expect(weak.some((f) => f.ruleId === "finite-field-dh")).toBe(true);
  });

  it("4 DH modulus 2000-2047 is flagged", async () => {
    const dir = tmp("qvc-dh-2047-");
    writeFileSync(
      join(dir, "dh.ts"),
      `import { createDiffieHellman } from "node:crypto";
export const dh = createDiffieHellman(2047);
`,
    );
    const findings = await scanQvc(dir);
    expect(findings.some((f) => f.ruleId === "dh-under-2048" && /2047/.test(f.message))).toBe(true);
    expect(findings.filter((f) => f.ruleId === "finite-field-dh")).toHaveLength(0);
  });

  it("5 X25519 is only x25519-alone, not also ecc-under-384", async () => {
    const dir = tmp("qvc-x25519-dedupe-");
    writeFileSync(
      join(dir, "kem.ts"),
      `import { generateKeyPairSync } from "node:crypto";
export const k = generateKeyPairSync("x25519");
`,
    );
    const findings = await scanQvc(dir);
    expect(findings.filter((f) => f.ruleId === "x25519-alone").length).toBeGreaterThan(0);
    expect(findings.filter((f) => f.ruleId === "ecc-under-384")).toHaveLength(0);
  });

  it("6 modulusLength on DSA is not RSA; WebCrypto RSA-OAEP is", async () => {
    const dir = tmp("qvc-rsa-id-");
    writeFileSync(
      join(dir, "dsa.ts"),
      `import { generateKeyPairSync } from "node:crypto";
export const dsa = generateKeyPairSync("dsa", { modulusLength: 2048, divisorLength: 256 });
`,
    );
    const dsa = await scanQvc(dir);
    expect(dsa.some((f) => f.ruleId === "dsa")).toBe(true);
    expect(dsa.filter((f) => f.ruleId === "rsa-under-3072" || f.ruleId === "rsa-under-2048")).toHaveLength(0);

    writeFileSync(
      join(dir, "webcrypto.ts"),
      `export async function rsa() {
  return crypto.subtle.generateKey(
    { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["encrypt", "decrypt"],
  );
}
`,
    );
    const rsa = await scanQvc(dir);
    const web = rsa.filter((f) => (f.ruleId === "rsa-under-3072" || f.ruleId === "rsa-under-2048") && f.evidence.includes("webcrypto.ts"));
    expect(web).toHaveLength(1);
  });

  it("7 mixed Sign+Verify flags only Sign; Sign is a create operation", async () => {
    const dir = tmp("qvc-mixed-");
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(
      join(dir, "src/mixed.ts"),
      `import { jwtVerify, createRemoteJWKSet, SignJWT } from "jose";
const JWKS = createRemoteJWKSet(new URL("https://idp.example/.well-known/jwks.json"));
export async function check(token: string) {
  return jwtVerify(token, JWKS, { algorithms: ["ES256"] });
}
export async function mint(payload: object, key: CryptoKey) {
  return new SignJWT(payload as Record<string, unknown>).setProtectedHeader({ alg: "ES256" }).sign(key);
}
`,
    );
    const findings = await scanQvc(dir);
    expect(findings.length).toBeGreaterThan(0);
    expect(findings.every((f) => f.ruleId === "ecc-under-384")).toBe(true);
    expect(findings.some((f) => f.evidence.endsWith("mixed.ts:7"))).toBe(true);
    expect(findings.some((f) => f.evidence.endsWith("mixed.ts:4"))).toBe(false);
    const verifyOnly = tmp("qvc-sign-only-");
    writeFileSync(
      join(verifyOnly, "sign.go"),
      `package k
import "crypto/ed25519"
func S(priv ed25519.PrivateKey, msg []byte) []byte { return ed25519.Sign(priv, msg) }
`,
    );
    const signed = await scanQvc(verifyOnly);
    expect(signed.some((f) => f.ruleId === "ecc-under-384")).toBe(true);

    const nearby = tmp("qvc-nearby-gen-");
    writeFileSync(
      join(nearby, "auth.ts"),
      `import { generateKeyPairSync } from "node:crypto";
import { jwtVerify, createRemoteJWKSet } from "jose";
generateKeyPairSync("rsa", { modulusLength: 2048 });
const JWKS = createRemoteJWKSet(new URL("https://idp.example/.well-known/jwks.json"));
export async function ok(token: string) {
  return jwtVerify(token, JWKS, { algorithms: ["ES256"] });
}
`,
    );
    const poisoned = await scanQvc(nearby);
    expect(poisoned.some((f) => f.ruleId === "rsa-under-3072")).toBe(true);
    expect(poisoned.filter((f) => f.ruleId === "ecc-under-384")).toHaveLength(0);
  });

  it("8 nearby hybrid KEM does not exempt a standalone X25519 string", async () => {
    const dir = tmp("qvc-hybrid-neighbor-");
    writeFileSync(
      join(dir, "kem.ts"),
      `export const groups = ["X25519", "X25519MLKEM768"];
export const reverse = ["X25519MLKEM768", "X25519"];
`,
    );
    const findings = await scanQvc(dir);
    expect(findings.filter((f) => f.ruleId === "x25519-alone").length).toBeGreaterThanOrEqual(2);
    expect(findings.filter((f) => f.ruleId === "ecc-under-384")).toHaveLength(0);
  });

  it("9 RSA-2048 after RSA-4096 is still flagged", async () => {
    const dir = tmp("qvc-rsa-order-");
    writeFileSync(
      join(dir, "keys.ts"),
      `import { generateKeyPairSync } from "node:crypto";
export const strong = generateKeyPairSync("rsa", { modulusLength: 4096 });
export const weak = generateKeyPairSync("rsa", { modulusLength: 2048 });
`,
    );
    const findings = await scanQvc(dir);
    const rsa = findings.filter((f) => f.ruleId === "rsa-under-3072" || f.ruleId === "rsa-under-2048");
    expect(rsa.length).toBeGreaterThan(0);
    expect(rsa.every((f) => /RSA-2048/.test(f.message))).toBe(true);
    expect(rsa.some((f) => /RSA-4096/.test(f.message))).toBe(false);
  });

  it("10 package.json noble/ed25519 and bls12-381 dependencies are not flagged", async () => {
    const dir = tmp("qvc-manifest-");
    writeFileSync(
      join(dir, "package.json"),
      JSON.stringify({
        name: "demo",
        dependencies: { "@noble/ed25519": "2.0.0", "@noble/bls12-381": "1.0.0" },
      }),
    );
    expect(await scanQvc(dir)).toHaveLength(0);
  });

  it("11 does not cap findings at 80 across files", async () => {
    const dir = tmp("qvc-cap-");
    mkdirSync(join(dir, "src"), { recursive: true });
    for (let i = 0; i < 90; i++) {
      writeFileSync(join(dir, "src", `k${i}.ts`), `import { generateKeyPairSync } from "node:crypto";\nexport const k = generateKeyPairSync("dsa");\n`);
    }
    const findings = await scanQvc(dir);
    expect(findings.filter((f) => f.ruleId === "dsa").length).toBeGreaterThanOrEqual(90);
  });

  it("12 unknown RSA size is not defaulted to 2048", async () => {
    const dir = tmp("qvc-rsa-unknown-");
    writeFileSync(
      join(dir, "unknown.ts"),
      `import { generateKeyPairSync } from "node:crypto";
export const k = generateKeyPairSync("rsa", { modulusLength: RSA_BITS });
`,
    );
    expect(await scanQvc(dir)).toHaveLength(0);

    writeFileSync(
      join(dir, "strong.ts"),
      `import { generateKeyPairSync } from "node:crypto";
const RSA_BITS = 4096;
export const k = generateKeyPairSync("rsa", { modulusLength: RSA_BITS });
`,
    );
    expect((await scanQvc(dir)).filter((f) => f.evidence.includes("strong.ts"))).toHaveLength(0);

    writeFileSync(
      join(dir, "known.ts"),
      `import { generateKeyPairSync } from "node:crypto";
const RSA_BITS = 2048;
export const k = generateKeyPairSync("rsa", { modulusLength: RSA_BITS });
`,
    );
    const known = await scanQvc(dir);
    expect(known.some((f) => f.ruleId === "rsa-under-3072" && /RSA-2048/.test(f.message) && f.evidence.includes("known.ts"))).toBe(
      true,
    );
  });

  it("13 RSA under 2048 is high / already disallowed; 2048-3071 stays low", async () => {
    const dir = tmp("qvc-rsa-sp800-");
    writeFileSync(
      join(dir, "rsa.ts"),
      `import { generateKeyPairSync } from "node:crypto";
export const tiny = generateKeyPairSync("rsa", { modulusLength: 1024 });
export const mid = generateKeyPairSync("rsa", { modulusLength: 2048 });
`,
    );
    const findings = await scanQvc(dir);
    const under = findings.filter((f) => f.ruleId === "rsa-under-2048");
    const trans = findings.filter((f) => f.ruleId === "rsa-under-3072");
    expect(under.length).toBeGreaterThan(0);
    expect(under.every((f) => f.severity === "high")).toBe(true);
    expect(under.every((f) => /SP 800-131A|already disallowed/i.test(f.message))).toBe(true);
    expect(trans.length).toBeGreaterThan(0);
    expect(trans.every((f) => f.severity === "low")).toBe(true);
    expect(trans.every((f) => /2028/.test(f.message))).toBe(true);
  });

  it("14 Python test rate_limit comment does not silence llm-rate-limit", async () => {
    const dir = tmp("qvc-llm-aux-");
    mkdirSync(join(dir, "app/api/chat"), { recursive: true });
    mkdirSync(join(dir, "tests"), { recursive: true });
    writeFileSync(
      join(dir, "app/api/chat/route.ts"),
      `import OpenAI from "openai";
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
export async function POST(req: Request) {
  const { prompt } = await req.json();
  return Response.json(await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: prompt }],
  }));
}
`,
    );
    writeFileSync(join(dir, "tests/test_rate_limit.py"), `# rate_limit not implemented\nprint("ok")\n`);
    writeFileSync(join(dir, "budget.py"), `maxDailyTokens = 1000\n`);
    const rate = await runScan(baseOpts(dir, { noWrite: true, only: ["llm-rate-limit"] }));
    expect(rate.report.findings.some((f) => f.checkId === "llm-rate-limit")).toBe(true);
    const spend = await runScan(baseOpts(dir, { noWrite: true, only: ["llm-spend-cap"] }));
    expect(spend.report.findings.some((f) => f.checkId === "llm-spend-cap")).toBe(true);
  });

  it("15 Python escaped apostrophe does not keep a later hash-comment algorithm live", async () => {
    const dir = tmp("qvc-py-escape-");
    writeFileSync(
      join(dir, "app.py"),
      `label = 'don\\'t'
# algorithm: ES256
print(label)
`,
    );
    expect(await scanQvc(dir)).toHaveLength(0);
  });

  it("16 multiline jwtVerify options stay verification-only next to SignJWT", async () => {
    const dir = tmp("qvc-ml-jwt-");
    writeFileSync(
      join(dir, "auth.ts"),
      `import { jwtVerify, createRemoteJWKSet, SignJWT } from "jose";
const JWKS = createRemoteJWKSet(new URL("https://idp.example/.well-known/jwks.json"));
export async function check(token: string) {
  return jwtVerify(token, JWKS, {
    algorithms: ["ES256"]
  });
}
export async function mint(payload: object, key: CryptoKey) {
  return new SignJWT(payload as Record<string, unknown>).setProtectedHeader({ alg: "ES256" }).sign(key);
}
`,
    );
    const findings = await scanQvc(dir);
    expect(findings.some((f) => f.ruleId === "ecc-under-384" && f.evidence.endsWith("auth.ts:9"))).toBe(true);
    expect(findings.some((f) => f.evidence.endsWith("auth.ts:5"))).toBe(false);
  });

  it("17 nested generateKeyPairSync calls keep their own RSA sizes", async () => {
    const dir = tmp("qvc-nested-rsa-");
    writeFileSync(
      join(dir, "keys.ts"),
      `import { generateKeyPairSync } from "node:crypto";
export const both = Promise.all([
  generateKeyPairSync("rsa", { modulusLength: 4096 }),
  generateKeyPairSync("rsa", { modulusLength: 2048 }),
]);
`,
    );
    const rsa = (await scanQvc(dir)).filter((f) => f.ruleId === "rsa-under-3072" || f.ruleId === "rsa-under-2048");
    expect(rsa.every((f) => /RSA-2048/.test(f.message))).toBe(true);
    expect(rsa.some((f) => /RSA-4096/.test(f.message))).toBe(false);
    expect(rsa.length).toBeGreaterThan(0);
  });

  it("18 RSA_BITS is resolved at the call, not the first file assignment", async () => {
    const dir = tmp("qvc-rsa-scope-");
    writeFileSync(
      join(dir, "keys.ts"),
      `import { generateKeyPairSync } from "node:crypto";
function strong() {
  const RSA_BITS = 4096;
  return generateKeyPairSync("rsa", { modulusLength: RSA_BITS });
}
function weak() {
  const RSA_BITS = 1024;
  return generateKeyPairSync("rsa", { modulusLength: RSA_BITS });
}
export { strong, weak };
`,
    );
    const findings = await scanQvc(dir);
    expect(findings.some((f) => f.ruleId === "rsa-under-2048" && /RSA-1024/.test(f.message))).toBe(true);
    expect(findings.some((f) => /RSA-4096/.test(f.message))).toBe(false);

    const re = tmp("qvc-rsa-reassign-");
    writeFileSync(
      join(re, "re.ts"),
      `import { generateKeyPairSync } from "node:crypto";
let RSA_BITS = 4096;
RSA_BITS = 1024;
export const k = generateKeyPairSync("rsa", { modulusLength: RSA_BITS });
`,
    );
    expect((await scanQvc(re)).filter((f) => f.ruleId === "rsa-under-2048" || f.ruleId === "rsa-under-3072")).toHaveLength(0);
  });

  it("19 incomplete numeric prefixes are not treated as key sizes", async () => {
    const dir = tmp("qvc-rsa-lit-");
    writeFileSync(
      join(dir, "keys.ts"),
      `import { generateKeyPairSync } from "node:crypto";
export const a = generateKeyPairSync("rsa", { modulusLength: 4_096 });
export const b = generateKeyPairSync("rsa", { modulusLength: 0x1000 });
export const c = generateKeyPairSync("rsa", { modulusLength: 1024 * 4 });
`,
    );
    expect(await scanQvc(dir)).toHaveLength(0);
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
