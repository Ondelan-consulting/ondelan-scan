# Ondelan Scan skills

Canonical library for YAML detectors (`*.yaml`, including `skills/<id>/*.yaml`) and Agent Skills (`<id>/SKILL.md`).

One source of truth: **`skills/<slug>/SKILL.md`**. Cursor and Claude Code install the exact same files.

```
npx ondelan-scan init --agent cursor   # writes .cursor/skills/<slug>/SKILL.md
npx ondelan-scan init --agent claude   # writes .claude/skills/<slug>/SKILL.md
npx ondelan-scan init --agent all      # both, plus other agent pointers
```

`packages/cli/scripts/copy-skills.mjs` copies this tree into the published CLI tarball and mirrors SKILL.md into `.cursor/skills/`, `.claude/skills/`, and `distribution/claude-code/plugin/skills/` (zero drift). Do not edit those copies.

They describe **conditions** from public 2025–2026 incidents. They are not exploit kits. Scan only projects you own.

The CLI auto-loads every `*.yaml` here (and `packages/cli/skills` in the published tarball). Coding agents load the SKILL.md files.

Catalog: `docs/intrusion-skills.md` (copied from the internal 21-skill list). Paid items (cross-user IDOR, hosted feed, human-reviewed fixes) are **not** implemented here.
