# Changelog

Versions follow semver on the published packages (`ondelan-scan` and `ondelan-scan-mcp`). Tags are `vX.Y.Z`. Do not publish from an agent; Lead cuts the tag.

## 0.3.0

### Added

- `quantum-vulnerable-crypto` static check aligned with NIST's cryptographic algorithm transition (30 Dec 2026) and the NSA/CISA/NIST/ODNI/ONCD joint statement.
  - **High** (mitigate immediately): DSA; finite-field DH/MQV and weak groups (`createDiffieHellman`, `modp1`/`modp2`/`modp5`, IKE 22/23/24, DH under 2048 bits); pairing-based ECC (BN254/alt_bn128, BLS12-381 used for signatures or key agreement).
  - **Medium** (disallowed for new signatures/key establishment after 2027-12-31): curves under 384 bits, including P-256/secp256r1/prime256v1, ES256/ES256K, secp256k1, P-224, Ed25519, and standalone X25519. Hybrid `X25519MLKEM768` / `X25519Kyber768` is not flagged. JWT/JWK config, `ssh-keygen -t ed25519|ecdsa`, and openssl `prime256v1` are in scope.
  - **Low**: RSA under 3072 bits, and P-384/P-521 for new signing (deprecated after 2028-12-31, disallowed 2033).
- Remediations name ML-KEM (FIPS 203) or hybrid X25519MLKEM768 for key establishment, ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures, and RS256/PS256 with RSA-3072+ or ES384 as a JWT interim.
- Verification-only use (`crypto.verify`, `jwtVerify` with a remote JWKS) is treated as legacy and is not flagged. Comments, tests, fixtures, lockfiles, and vendored dirs are skipped.
- The walker now indexes `.py`, `.go`, `.sh`, `.bash`, and `.zsh` so those languages are in scope for this check.

### Maintenance

- Bump `minimatch` / `@isaacs/nonrecursive-glob-match` so `npm audit --audit-level=moderate` stays clean.

### Not published

This repo bump does not publish to npm. Lead publishes with a `v0.3.0` tag after trusted publishing is enabled.
