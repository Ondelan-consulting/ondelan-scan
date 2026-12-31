// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { existsSync, mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { filesForAgent, initAgentFiles } from "../src/init-agent.js";
import { listCanonicalSkills } from "../src/skills-dir.js";

const here = fileURLToPath(new URL(".", import.meta.url));
const repoRoot = resolve(here, "../../..");

function skillSlugs(dir: string): string[] {
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { withFileTypes: true })
    .filter((e) => e.isDirectory() && existsSync(join(dir, e.name, "SKILL.md")))
    .map((e) => e.name)
    .sort();
}

function readSkill(dir: string, slug: string): string {
  return readFileSync(join(dir, slug, "SKILL.md"), "utf8");
}

describe("canonical Cursor / Claude Code skills", () => {
  const canonical = listCanonicalSkills();
  const slugs = canonical.map((s) => s.slug);

  it("ships at least the featured plus new high-value skills", () => {
    expect(slugs).toEqual(expect.arrayContaining([
      "s1-rls-anon",
      "s3-secrets",
      "s6-edge-jwt",
      "s7-client-supplied-id",
      "s8-user-metadata-roles",
      "s10-storage-public",
      "s11-firebase-open-rules",
      "s12-stripe-webhook",
      "s13-llm-spend",
      "s14-llm-output-sink",
      "s16-agent-autorun",
      "s17-malicious-skill-text",
      "nextjs-server-action-auth",
      "ssrf-user-fetch",
      "jwt-unverified",
      "sensitive-route-rate-limit",
      "pg-catalog-sql-keywords",
      "nullable-role-deny-list",
      "nullable-bool-auth-gate",
      "unbounded-definer-payload",
      "service-role-storage-authz",
      "silent-secret-read",
      "quantum-vulnerable-crypto",
    ]));
    for (const skill of canonical) {
      expect(skill.contents).toMatch(/^---\nname: /);
      expect(skill.contents).toMatch(/\ndescription: /);
      expect(skill.contents.toLowerCase()).not.toMatch(/your app is secure|is now secure/);
    }
  });

  it("keeps .cursor/skills, .claude/skills, and the Claude plugin in lockstep with skills/", () => {
    const cursorDir = join(repoRoot, ".cursor/skills");
    const claudeDir = join(repoRoot, ".claude/skills");
    const pluginDir = join(repoRoot, "distribution/claude-code/plugin/skills");
    expect(skillSlugs(cursorDir)).toEqual(slugs);
    expect(skillSlugs(claudeDir)).toEqual(slugs);
    expect(skillSlugs(pluginDir)).toEqual(slugs);
    for (const slug of slugs) {
      const body = canonical.find((s) => s.slug === slug)!.contents;
      expect(readSkill(cursorDir, slug), slug).toBe(body);
      expect(readSkill(claudeDir, slug), slug).toBe(body);
      expect(readSkill(pluginDir, slug), slug).toBe(body);
    }
  });

  it("init --agent cursor and claude write identical SKILL.md bodies for every slug", () => {
    const cursorFiles = filesForAgent("cursor").filter((f) => f.relativePath.startsWith(".cursor/skills/") && f.relativePath.endsWith("/SKILL.md"));
    const claudeFiles = filesForAgent("claude").filter((f) => f.relativePath.startsWith(".claude/skills/") && f.relativePath.endsWith("/SKILL.md"));
    const cursorBySlug = new Map(cursorFiles.map((f) => [f.relativePath.split("/")[2], f.contents]));
    const claudeBySlug = new Map(claudeFiles.map((f) => [f.relativePath.split("/")[2], f.contents]));
    expect([...cursorBySlug.keys()].sort()).toEqual(slugs);
    expect([...claudeBySlug.keys()].sort()).toEqual(slugs);
    for (const slug of slugs) {
      expect(cursorBySlug.get(slug), slug).toBe(claudeBySlug.get(slug));
      expect(cursorBySlug.get(slug), slug).toBe(canonical.find((s) => s.slug === slug)!.contents);
    }

    const cursorRoot = mkdtempSync(join(tmpdir(), "skill-cursor-"));
    const claudeRoot = mkdtempSync(join(tmpdir(), "skill-claude-"));
    initAgentFiles({ root: cursorRoot, agent: "cursor", dryRun: false });
    initAgentFiles({ root: claudeRoot, agent: "claude", dryRun: false });
    expect(skillSlugs(join(cursorRoot, ".cursor/skills"))).toEqual(slugs);
    expect(skillSlugs(join(claudeRoot, ".claude/skills"))).toEqual(slugs);
    for (const slug of slugs) {
      expect(readSkill(join(cursorRoot, ".cursor/skills"), slug)).toBe(
        readSkill(join(claudeRoot, ".claude/skills"), slug),
      );
    }
  });
});
