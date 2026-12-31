---
name: ondelan-quantum-vulnerable-crypto
description: Find DSA, weak finite-field DH, pairing-based ECC, and elliptic curves under 384 bits (P-256, Ed25519, X25519) used to create signatures or establish keys. Owner's repo only. NIST 30 Dec 2026 transition.
---

# Deprecated / quantum-vulnerable cryptography

Scan **only a project the user owns**. Do not probe third-party hosts.

Aligned with NIST's cryptographic algorithm transition (30 Dec 2026) and the NSA/CISA/NIST/ODNI/ONCD joint statement. Verification of existing signatures is legacy use and is not a finding.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `quantum-vulnerable-crypto`.
3. HIGH, mitigate immediately: DSA (`generateKeyPair('dsa')`, `ssh-dss`, `crypto/dsa`), finite-field DH/MQV (`createDiffieHellman`, `modp1`/`modp2`/`modp5`, IKE groups 22/23/24, DH under 2048 bits), pairing-based ECC (BN254/alt_bn128, BLS12-381 for signatures or key agreement).
4. MEDIUM, accelerated transition: curves under 384 bits used to **create** signatures or keys (P-256/secp256r1/prime256v1, ES256/ES256K, secp256k1, P-224, Ed25519, standalone X25519). JWT `algorithm: 'ES256'` / `alg: "EdDSA"`, JWK `crv: P-256`/`Ed25519`, `ssh-keygen -t ed25519|ecdsa`, openssl `prime256v1`. Hybrid `X25519MLKEM768` / `X25519Kyber768` is not flagged.
5. LOW: RSA under 3072 bits, and P-384/P-521 for new signing (deprecated after 2028-12-31, disallowed 2033).
6. Skip comments, tests, fixtures, lockfiles, and vendored dirs. `crypto.verify` / `jwtVerify` with a remote JWKS is legacy verification and is not flagged above informational.

## Remediation

- Key establishment: ML-KEM (FIPS 203) or hybrid X25519MLKEM768.
- Signatures: ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).
- JWTs, interim: RS256/PS256 with RSA-3072+, or ES384.
- New P-256/Ed25519/X25519 signatures and key establishment are disallowed after 2027-12-31.
- RSA under 3072 and P-384/P-521 new signing: deprecated after 2028-12-31, planned disallowance 2033.

## Examples

Vulnerable:

```ts
import { generateKeyPairSync } from "node:crypto";
generateKeyPairSync("dsa", { modulusLength: 2048, divisorLength: 256 });
generateKeyPairSync("ec", { namedCurve: "prime256v1" });
```

```ts
import { SignJWT } from "jose";
await new SignJWT({ sub: "1" }).setProtectedHeader({ alg: "ES256" }).sign(key);
```

Does not match:

```ts
import { jwtVerify, createRemoteJWKSet } from "jose";
const JWKS = createRemoteJWKSet(new URL("https://idp.example/.well-known/jwks.json"));
await jwtVerify(token, JWKS, { algorithms: ["ES256"] });
```

```ts
// hybrid KEM: X25519MLKEM768 is an approved transition path
const group = "X25519MLKEM768";
```

CTA: https://ondelan.com/security-review/
