---
name: ondelan-s17-malicious-skill-text
description: Find SKILL.md / rules files that pipe downloads to a shell, point at exfil URLs, hide override text, or ship binaries. Owner's repo only.
---

# S17. Malicious skill text and binaries

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `s17-malicious-skill-text` and `skill-binaries`.
3. Pipe-to-shell, exfil-style URLs, override instructions, and bundled DLL/EXE/script droppers (TrojanPony class).

## Remediation

- Delete the skill. Rotate credentials.
- Install skills only from people you trust.
- Newly reported malicious skill names (updated feed) are paid.

## Examples

Vulnerable: a SKILL.md that pipes `curl` output into `bash`, or a `.cursor/skills` folder that ships a `.dll`.

Does not match: markdown-only skills with no binaries and no remote-exec instructions.

CTA: https://ondelan.com/security-review/
