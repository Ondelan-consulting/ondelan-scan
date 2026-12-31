# Changelog

Versions follow semver on the published packages (`ondelan-scan` and `ondelan-scan-mcp`). Tags are `vX.Y.Z`. Do not publish from an agent; Lead cuts the tag.

## 0.3.2

### Added

- Defensive static inspection of agent skills (S17), informed by Snyk’s 9 Nov 2026 research [Re-Assessing the Security of the Agent Skill Ecosystem](https://research.snyk.io/blog/skill-analysis/). Any directory that contains `SKILL.md` is a skill package, including the scan root.
- `skill-binaries` detects ELF / Mach-O / PE by header (not extension or size) in skill folders and conventional skill trees.
- `skill-untrusted-code` inspects scripts inside those folders for obfuscated JavaScript, packed self-extracting installers, `eval`/`exec` of decoded payloads (including under `dist/`/`build/`/`out`), fetch-then-execute, writes to global agent instruction files (`~`, `$HOME`, `Path.home()`, `%USERPROFILE%`, append/write only), concealment of URLs or actions from the user (per sentence; “don’t show the API key” is skipped), lookalike credential hosts across the skill’s files, and hardcoded secrets (redacted; `FAKE`-marked `SKILL.md` examples skipped).
- YAML `s17-malicious-skill-text` adds process substitution (`bash <(curl ...)`) and per-pattern severity. `curl | bash` is **medium** (unverifiable dependency). Override text stays **critical**.
- Inline `ondelan-ignore` inside a skill cannot hide these three checks. Project-root `.ondelan-scanignore` still applies.
- Skill checks reuse walker-indexed `.py` / `.go` / `.sh` / `.bash` / `.zsh` instead of re-reading those files. Natives and types the walker does not index are still collected separately.

### Not published

This repo bump does not publish to npm. Lead publishes with a `v0.3.2` tag after trusted publishing is enabled.

## 0.3.1

### Added

- Opt-in live JWKS check under `quantum-vulnerable-crypto`. Off by default. `--jwks <url>` (repeatable) and `--supabase-url https://<ref>.supabase.co` (derives `/auth/v1/.well-known/jwks.json`) GET a public JWKS over HTTPS only: short timeout, size cap, no credentials, no cross-host redirects, no telemetry. The body is untrusted JSON.
- Keys are classified with the same NIST 30 Dec 2026 rules as the static check: EC P-256 / ES256 / ES256K / secp256k1 / Ed25519 / EdDSA are medium (disallowed for new signatures after 2027-12-31); RSA under 2048 is high; RSA 2048-3071 and P-384 / P-521 are low. Findings report kid, alg, and the source URL. Private JWK parameters (`d`, `p`, `q`) are critical and are never printed. HS256-only or empty JWKS is a new `info` severity (legacy shared-secret signing); `--fail-on` still defaults to high, so info does not fail CI.
- If a Supabase project URL is found in the repo, the scanner prints a hint naming `--jwks` / `--supabase-url` and does not fetch.
- MCP `scan_project` accepts optional `jwks` and `supabaseUrl` with the same opt-in. `--db` / `--active` / `--online` / `--fix` stay refused.

### Not published

This repo bump does not publish to npm. Lead publishes with a `v0.3.1` tag after trusted publishing is enabled.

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
