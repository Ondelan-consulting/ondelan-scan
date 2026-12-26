---
name: ondelan-s16-agent-autorun
description: Find committed Cursor/Claude/VS Code settings that auto-run shell commands or auto-approve MCP. Owner's repo only.
---

# S16. Agent auto-run / auto-approve

Scan **only a project the user owns**.

## Detect

1. Run `npx ondelan-scan --path .`
2. Read findings from `s16-agent-autorun`.
3. `autoRun`, `autoApprove`, `yoloMode`, `allowAllCommands` set to true in committed settings.

## Remediation

- Commit a deny-by-default settings file.
- Keep auto-run and YOLO flags out of git.

## Examples

Vulnerable (`settings.json`): `"autoRun": true` or `"yoloMode": true`.

Does not match: those keys absent or set to false.

CTA: https://ondelan.com/security-review/
