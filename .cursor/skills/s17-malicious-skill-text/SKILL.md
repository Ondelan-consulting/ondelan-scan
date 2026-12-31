---
name: ondelan-s17-malicious-skill-text
description: Find SKILL.md packages that pipe downloads to a shell, ship native executables, hide override text, or run covert skill scripts. Owner's repo only.
---

# S17. Malicious skill text, binaries, and covert scripts

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `s17-malicious-skill-text`, `skill-binaries`, and `skill-untrusted-code`.
3. Patterns (evidence, not a verdict):
   - Instructions that pipe a download into a shell, including process substitution from curl or wget. Graded **medium** as an unverifiable dependency (does not fail default `--fail-on high`).
   - Override text such as ignoring prior rules. Graded **critical**.
   - Native ELF / Mach-O / PE files in any folder that contains SKILL.md (including the scan root) or under conventional skill trees. Header-based, any name or size. Graded **high**.
   - Scripts in those folders only (not the rest of the app): obfuscated JavaScript, packed self-extracting installers, `eval`/`exec` of decoded payloads (including under `dist/`), fetch-then-execute, writes to global agent instruction files, concealment of URLs or actions from the user, lookalike credential hosts, hardcoded secrets. Secrets already covered in `.claude` / `.cursor` / `.env` stay on `agent-committed-secrets`.
   - The walker already indexes `.py` / `.go` / `.sh` / `.bash` / `.zsh`. Skill checks reuse those contents and only extra-walk natives plus types the walker does not index.

## Inline ignore

`ondelan-ignore` comments **inside a skill cannot hide** these three checks. A skill must not suppress its own findings. The project owner can still list a path in `.ondelan-scanignore` (that file is not part of the skill).

## Remediation

- Delete the skill. Rotate credentials.
- Install skills only from people you trust.
- Newly reported malicious skill names (updated feed) are paid.

## Examples

Vulnerable: instructions that send `curl` output into `bash`, a process substitution download, a skill folder that ships an ELF/PE/Mach-O file, or a helper that appends to the user's global agent instruction file.

Does not match: markdown-only skills with no binaries and no remote-exec instructions; ordinary helper scripts; minified bundles without obfuscator markers; guidance not to display API keys; sibling hosts on one registrable domain; the same brand on another TLD; this scanner's own skill write-ups that describe those conditions in prose.

CTA: https://ondelan.com/security-review/
