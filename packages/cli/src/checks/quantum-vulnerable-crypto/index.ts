// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { evidence } from "../../walk.js";
import { isNonProductionPath } from "../_shared/skip-paths.js";
import { blankCodeComments, blankHashComments, isTestPath } from "../_shared/text.js";
import { finding, type Check, type Finding, type Severity } from "../types.js";

const CHECK_ID = "quantum-vulnerable-crypto";

const CODE_EXT =
  /\.(ts|tsx|js|jsx|mjs|cjs|json|yml|yaml|toml|py|go|sh|bash|zsh)$/i;

const HASH_COMMENT_EXT = /\.(py|yml|yaml|toml|sh|bash|zsh)$/i;

const SKIP_PATH =
  /(^|\/)(vendor|third_party|third-party|fixtures?|examples?|testdata)\//i;

/** Hybrid PQC KEMs that embed X25519 as one half. Do not flag these. */
const HYBRID_KEM =
  /x25519[\s_-]*ml[\s_-]*kem|x25519[\s_-]*kyber|x25519mlkem|x25519kyber/i;

const VERIFY_CTX =
  /\b(?:jwtVerify|jwt\.verify(?:Async)?|createVerify|createRemoteJWKSet|jwksUri|jwks_uri|remoteJWKSet|crypto\.verify\b|subtle\.verify|ecdsa\.Verify|ed25519\.Verify|verifySignature|checkSignature|verifyASN1|jwks|PublicKey)\b|\.verify\s*\(/i;

const CREATE_CTX =
  /\b(?:jwt\.sign|SignJWT|setProtectedHeader|createSign|generateKeyPair(?:Sync)?|generate_private_key|GenerateKey|ssh-keygen|genpkey|genrsa|ecparam|createDiffieHellman|getDiffieHellman|generateKey\s*\(|Ed25519PrivateKey|X25519PrivateKey|SigningKey)\b/i;

const FIX_SIG =
  "Replace signatures with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). Suggested, unreviewed.";
const FIX_KEM =
  "Replace key establishment with ML-KEM (FIPS 203) or hybrid X25519MLKEM768. Suggested, unreviewed.";
const FIX_JWT =
  "For JWTs, migrate to ML-DSA/SLH-DSA when the stack allows it. Interim: RS256 or PS256 with RSA-3072+, or ES384. Suggested, unreviewed.";

export interface CryptoRule {
  id: string;
  severity: Severity;
  title: string;
  re: RegExp;
  message: string;
  fix: string;
}

const RULES: CryptoRule[] = [
  {
    id: "dsa",
    severity: "high",
    title: "DSA usage (mitigate immediately)",
    re: /generateKeyPair(?:Sync)?\s*\(\s*['"]dsa['"]|\bssh-dss\b|\bssh-keygen\b[^\n]{0,80}-t\s+dsa\b|\bDSA\.generate(?:_private_key)?\s*\(|\bcrypto\/dsa\b|-algorithm\s+DSA\b|\bdsa\.GenerateKey\b|\bDSAPrivateKey\b|\basymmetric\s+import\s+dsa\b|\bfrom\s+['"]crypto\/dsa['"]|\bnew\s+DSA\s*\(/gi,
    message:
      "DSA is in the NSA/CISA/NIST immediate-mitigation group. DSA signing is already disallowed under the 30 Dec 2026 transition schedule.",
    fix: `${FIX_SIG} NIST disallowed DSA for new signatures; finish the migration now.`,
  },
  {
    id: "finite-field-dh",
    severity: "high",
    title: "Deprecated finite-field DH or MQV (mitigate immediately)",
    re: /createDiffieHellman(?:Group)?\s*\(|getDiffieHellman\s*\(\s*['"]modp|['"]modp[125]['"]|\bmodp(?:1024s160|2048s224|2048s256)\b|\b(?:ike|isakmp)[-_\s]?groups?\s*[:#]?\s*2[234]\b|\b(?:dh|modp)[-_]?group[-_]?2[234]\b|\bECMQV\b|\bMQV\b(?:\s+with|\s*\()/gi,
    message:
      "Finite-field Diffie-Hellman and MQV with FIPS 186-type parameters are disallowed now. Weak groups (modp1/modp2/modp5, IKE 22/23/24) and DH keys under 2048 bits are in the immediate-mitigation group.",
    fix: `${FIX_KEM} Remove FIPS 186-type DH/MQV and deprecated IKE groups immediately.`,
  },
  {
    id: "dh-under-2048",
    severity: "high",
    title: "Diffie-Hellman key under 2048 bits (mitigate immediately)",
    re: /createDiffieHellman\s*\(\s*(?:[1-9]\d{0,2}|1\d{3})(?:\s*[,)])/gi,
    message:
      "A Diffie-Hellman modulus under 2048 bits is deprecated and in the NSA/CISA/NIST immediate-mitigation group.",
    fix: `${FIX_KEM} Do not generate DH keys under 2048 bits.`,
  },
  {
    id: "pairing-ecc",
    severity: "high",
    title: "Pairing-based ECC (mitigate immediately)",
    re: /\bBN254\b|\balt_bn128\b|\bbn254\b|\b(?:alt_)?bn128\b|\bBLS12[-_]?381\b|\bbls12_381\b|@noble\/(?:bls12-381|bls)\b|\bpy_ecc\.(?:bls|bn128|optimized_bn128)\b|\bfrom\s+['"](?:@noble\/bls12-381|bls12-381|mcl-wasm)['"]/gi,
    message:
      "Pairing-based elliptic-curve cryptography (BN254/alt_bn128, BLS12-381 used for signatures or key agreement) is in the NSA/CISA/NIST immediate-mitigation group.",
    fix: `${FIX_SIG} ${FIX_KEM} Move pairing-based signatures and KEMs off BN254/BLS12-381 now.`,
  },
  {
    id: "ecc-under-384",
    severity: "medium",
    title: "ECC under 384 bits for new signatures or key establishment",
    re: /\bprime256v1\b|\bsecp256r1\b|\bsecp256k1\b|\bNIST256p\b|\bP-256\b|\bprime256\b|\bES256K\b|\bES256\b|\bsecp224r1\b|\bP-224\b|\bNIST224p\b|\bEd25519\b|\bed25519\b|\bEdDSA\b|\bssh-keygen\b[^\n]{0,80}-t\s+(?:ed25519|ecdsa)\b|\belliptic\.P256\s*\(|namedCurve\s*:\s*['"](?:P-256|prime256v1|secp256r1|secp256k1)['"]|\bcrv['"]?\s*:\s*['"]?(?:P-256|Ed25519)['"]?|\balg(?:orithm)?['"]?\s*[:=]\s*['"]?(?:ES256|ES256K|EdDSA)['"]?|\bgenerateKeyPair(?:Sync)?\s*\(\s*['"](?:ed25519|x25519)['"]|\bEd25519PrivateKey\b|\bX25519PrivateKey\.generate\b|\bcurve25519\.(?:ScalarMult|X25519)\b|\btweetnacl\.sign\.keyPair\b|\bnacl\.sign\.keyPair\b|\bfrom\s+nacl\.signing\s+import|\bfrom\s+cryptography\.hazmat\.primitives\.asymmetric\s+import\s+ed25519|\bcrypto\/ed25519\b|\bed25519\.GenerateKey\b|\becdsa\.GenerateKey\s*\(\s*elliptic\.P256/gi,
    message:
      "NIST deprecated elliptic curves smaller than 384 bits (P-256, Ed25519, X25519, secp256k1, P-224) on 30 Dec 2026. They are disallowed for new signatures and new key establishment after 2027-12-31. Verifying existing signatures remains legacy use.",
    fix: `${FIX_KEM} ${FIX_SIG} ${FIX_JWT} Deadline for new use: 2027-12-31.`,
  },
  {
    id: "x25519-alone",
    severity: "medium",
    title: "Standalone X25519 key establishment",
    re: /\bX25519\b|\bx25519\b|\bgenerateKeyPair(?:Sync)?\s*\(\s*['"]x25519['"]|\bX25519PrivateKey\b|\bfrom\s+cryptography\.hazmat\.primitives\.asymmetric\.x25519\b/gi,
    message:
      "Standalone X25519 is a curve under 384 bits. NIST deprecated it on 30 Dec 2026 and disallows it for new key establishment after 2027-12-31. Hybrid X25519MLKEM768 / X25519Kyber768 is not flagged.",
    fix: `${FIX_KEM} Prefer hybrid X25519MLKEM768 rather than X25519 alone. Deadline for new use: 2027-12-31.`,
  },
  {
    id: "p384-p521-signing",
    severity: "low",
    title: "P-384 or P-521 used for new signing (deprecated after 2028)",
    re: /\bP-384\b|\bP-521\b|\bsecp384r1\b|\bsecp521r1\b|\bprime384v1\b|\bES384\b|\bES512\b|\belliptic\.P384\s*\(|\belliptic\.P521\s*\(|namedCurve\s*:\s*['"](?:P-384|P-521|secp384r1|secp521r1)['"]|\bcrv['"]?\s*:\s*['"]?(?:P-384|P-521)['"]?|\balg(?:orithm)?['"]?\s*[:=]\s*['"]?(?:ES384|ES512)['"]?|\becdsa\.GenerateKey\s*\(\s*elliptic\.P(?:384|521)|\bssh-keygen\b[^\n]{0,80}-t\s+ecdsa[^\n]{0,40}-b\s*(?:384|521)\b/gi,
    message:
      "P-384 and P-521 stay acceptable through 2028, become deprecated after 2028-12-31, and are disallowed for new signatures and key establishment from 2033. Prefer PQC for new signing.",
    fix: `${FIX_SIG} ES384 is an interim JWT algorithm until ML-DSA/SLH-DSA is available. Deprecated after 2028-12-31; disallowed 2033.`,
  },
];

const RSA_KEYGEN =
  /generateKeyPair(?:Sync)?\s*\(\s*['"]rsa['"]|\brsa\.GenerateKey\s*\(|\bgenrsa\b|\bssh-keygen\b[^\n]{0,80}-t\s+rsa\b|\bRSA\.generate(?:_private_key)?\s*\(|\basymmetric\s+import\s+rsa\b|\bmodulusLength\s*:/gi;

function windowAround(src: string, index: number, before = 160, after = 120): string {
  return src.slice(Math.max(0, index - before), Math.min(src.length, index + after));
}

function isVerifyOnly(src: string, index: number): boolean {
  const w = windowAround(src, index);
  if (CREATE_CTX.test(w)) return false;
  return VERIFY_CTX.test(w);
}

function fileIsVerifyOnly(src: string): boolean {
  return VERIFY_CTX.test(src) && !CREATE_CTX.test(src);
}

function isHybridKem(src: string, index: number, match: string): boolean {
  if (HYBRID_KEM.test(match)) return true;
  const w = windowAround(src, index, 40, 40);
  return HYBRID_KEM.test(w);
}

function rsaSizeNear(src: string, index: number): number | undefined {
  const w = src.slice(index, Math.min(src.length, index + 280));
  const back = src.slice(Math.max(0, index - 80), index + 280);
  const m =
    /modulusLength\s*:\s*(\d+)/i.exec(back) ||
    /key_size\s*=\s*(\d+)/i.exec(back) ||
    /GenerateKey\s*\([^,)]+,\s*(\d+)/i.exec(w) ||
    /genrsa(?:\s+\S+){0,4}\s+(\d{3,5})\b/i.exec(w) ||
    /-b\s+(\d+)/i.exec(w) ||
    /generate\s*\(\s*(\d+)/i.exec(w);
  if (!m) return undefined;
  const n = Number(m[1]);
  return Number.isFinite(n) ? n : undefined;
}

function blankedSource(rel: string, content: string): string {
  if (HASH_COMMENT_EXT.test(rel)) return blankHashComments(content);
  if (/\.(ts|tsx|js|jsx|mjs|cjs|go)$/i.test(rel)) return blankCodeComments(content);
  return content;
}

function shouldSkipPath(rel: string): boolean {
  if (isTestPath(rel) || isNonProductionPath(rel)) return true;
  if (SKIP_PATH.test(rel)) return true;
  if (/(^|\/)lockfiles?\//i.test(rel)) return true;
  return false;
}

function pushUnique(findings: Finding[], next: Finding): void {
  const key = `${next.ruleId}|${next.evidence}`;
  if (findings.some((f) => `${f.ruleId}|${f.evidence}` === key)) return;
  findings.push(next);
}

const check: Check = {
  meta: {
    id: CHECK_ID,
    skill: CHECK_ID,
    title: "Deprecated or quantum-vulnerable public-key cryptography",
    severity: "high",
    category: "crypto",
    description:
      "Flags DSA, weak/finite-field DH, pairing-based ECC (mitigate immediately), elliptic curves under 384 bits including P-256 and Ed25519 (disallowed for new signatures/key establishment after 2027-12-31), and RSA under 3072 / P-384 / P-521 for new signing (deprecated after 2028). Verification-only use is legacy and is not flagged. Aligned with the NIST 30 Dec 2026 transition schedule and the NSA/CISA/NIST/ODNI/ONCD joint statement.",
    modes: ["static"],
    references: [
      {
        title: "NIST Cryptographic Algorithm Transitions (30 Dec 2026)",
        url: "https://csrc.nist.gov/projects/crypto-transitions/timelines",
      },
      {
        title: "USG Follow-Up Joint Statement on Post Quantum Cryptography",
        url: "https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography",
      },
      {
        title: "CWE-327: Use of a Broken or Risky Cryptographic Algorithm",
        url: "https://cwe.mitre.org/data/definitions/327.html",
      },
    ],
  },
  async detect(ctx) {
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      if (file.kind === "bundle") continue;
      const rel = file.relPath.replace(/\\/g, "/");
      if (shouldSkipPath(rel)) continue;
      if (!CODE_EXT.test(rel)) continue;
      const src = blankedSource(rel, file.content);
      const verifyOnlyFile = fileIsVerifyOnly(src);

      for (const rule of RULES) {
        const re = new RegExp(rule.re.source, rule.re.flags.includes("g") ? rule.re.flags : `${rule.re.flags}g`);
        let m: RegExpExecArray | null;
        while ((m = re.exec(src)) !== null) {
          const match = m[0];
          if (rule.id === "x25519-alone" || rule.id === "ecc-under-384") {
            if (isHybridKem(src, m.index, match)) continue;
          }
          if (rule.id === "ecc-under-384" && /ssh-keygen/i.test(match) && /-b\s*(384|521)\b/.test(windowAround(src, m.index, 0, 80))) {
            continue;
          }
          if (verifyOnlyFile || isVerifyOnly(src, m.index)) continue;
          pushUnique(
            findings,
            finding(check.meta, {
              ruleId: rule.id,
              severity: rule.severity,
              title: rule.title,
              evidence: evidence(file, m.index),
              message: `${rel}: ${rule.message}`,
              fix: rule.fix,
            }),
          );
          if (m[0].length === 0) re.lastIndex += 1;
          if (findings.length > 80) break;
        }
      }

      RSA_KEYGEN.lastIndex = 0;
      let rsa: RegExpExecArray | null;
      while ((rsa = RSA_KEYGEN.exec(src)) !== null) {
        if (verifyOnlyFile || isVerifyOnly(src, rsa.index)) continue;
        const size = rsaSizeNear(src, rsa.index);
        if (size !== undefined && size >= 3072) continue;
        if (size === undefined && !/generateKeyPair|GenerateKey|genrsa|RSA\.generate|modulusLength/i.test(rsa[0])) {
          continue;
        }
        const bits = size ?? 2048;
        if (bits >= 3072) continue;
        pushUnique(
          findings,
          finding(check.meta, {
            ruleId: "rsa-under-3072",
            severity: "low",
            title: "RSA under 3072 bits for new signing or key establishment",
            evidence: evidence(file, rsa.index),
            message: `${rel}: RSA-${bits} is deprecated after 2028-12-31 and planned disallowed after 2032-12-31 under the NIST 30 Dec 2026 schedule.`,
            fix: `${FIX_SIG} ${FIX_KEM} Interim: RSA-3072+ or RS256/PS256 with a 3072-bit key. Deprecated after 2028-12-31; disallowed 2033.`,
          }),
        );
        if (rsa[0].length === 0) RSA_KEYGEN.lastIndex += 1;
      }
    }
    return findings;
  },
};

export default check;
