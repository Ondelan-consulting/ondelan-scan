# Changelog

Versions follow semver on the published packages (`ondelan-scan` and `ondelan-scan-mcp`). Tags are `vX.Y.Z`. Do not publish from an agent; Lead cuts the tag.

## 0.3.0

### Added

- `quantum-vulnerable-crypto` static check aligned with NIST's cryptographic algorithm transition (30 Dec 2026) and the NSA/CISA/NIST/ODNI/ONCD joint statement.
  - **High** (mitigate immediately): DSA (FIPS 186-5); finite-field DH/MQV with FIPS 186-type parameters and weak groups (`createDiffieHellman`, `modp1`/`modp2`/`modp5`, IKE 22/23/24, DH under 2048 bits; not RFC 3526 `modp14`+); pairing-based ECC (BN254/alt_bn128, BLS12-381 used for signatures or key agreement); RSA under 2048 bits (NIST SP 800-131A Rev. 2, already disallowed).
  - **Medium** (disallowed for new signatures/key establishment after 2027-12-31): curves under 384 bits, including P-256/secp256r1/prime256v1, ES256/ES256K, secp256k1, P-224, Ed25519, and standalone X25519. Hybrid `X25519MLKEM768` / `X25519Kyber768` is not flagged. JWT/JWK config, `ssh-keygen -t ed25519|ecdsa`, and openssl `prime256v1` are in scope.
  - **Low**: RSA 2048-3071 bits, and P-384/P-521 for new signing (deprecated after 2028-12-31, disallowed 2033).
- Remediations name ML-KEM (FIPS 203) or hybrid X25519MLKEM768 for key establishment, ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures, and RS256/PS256 with RSA-3072+ or ES384 as a JWT interim.
- Verification-only use (`crypto.verify`, `jwtVerify` with a remote JWKS) is treated as legacy and is not flagged, per matched operation (mixed Sign+Verify files still flag Sign), including when jwtVerify options wrap onto the next line. Comments, tests, fixtures, lockfiles, vendored dirs, and package manifests are skipped. RSA sizes are taken from the matched call, the last in-scope numeric binding, and complete literals only (not prefixes or expressions). Unknown RSA key sizes are not defaulted to 2048.
- The walker now indexes `.py`, `.go`, `.sh`, `.bash`, and `.zsh` so those languages are in scope for this check. LLM rate-limit and spend-cap checks ignore those languages and test paths.

### Maintenance

- Bump `minimatch` / `@isaacs/nonrecursive-glob-match` so `npm audit --audit-level=moderate` stays clean.

### Not published

This repo bump does not publish to npm. Lead publishes with a `v0.3.0` tag after trusted publishing is enabled.
