import { copyFileSync, cpSync, existsSync, mkdirSync, readdirSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const pkg = join(here, "..");
const root = join(pkg, "../..");
const repoSkills = join(root, "skills");
const dest = join(pkg, "skills");

if (existsSync(repoSkills)) {
  mkdirSync(dest, { recursive: true });
  cpSync(repoSkills, dest, { recursive: true });
  console.log("copied skills -> packages/cli/skills");
  syncSkillMarkdownCopies(repoSkills, root);
} else {
  console.warn("copy-skills: repo skills/ not found, skip yaml copy");
}

const schemaSrc = join(pkg, "src/schema/ondelan-scan-report.schema.json");
const schemaDestDir = join(pkg, "schema");
if (existsSync(schemaSrc)) {
  mkdirSync(schemaDestDir, { recursive: true });
  copyFileSync(schemaSrc, join(schemaDestDir, "ondelan-scan-report.schema.json"));
  console.log("copied schema -> packages/cli/schema");
}

for (const name of ["LICENSE", "NOTICE"]) {
  const src = join(root, name);
  if (existsSync(src)) {
    copyFileSync(src, join(pkg, name));
    console.log(`copied ${name} -> packages/cli/${name}`);
  }
}

/** Mirror canonical skills/<slug>/SKILL.md into Cursor, Claude Code, and the plugin catalog. */
function syncSkillMarkdownCopies(srcSkills, repoRoot) {
  const slugs = listSkillSlugs(srcSkills);
  const dests = [
    join(repoRoot, ".cursor/skills"),
    join(repoRoot, ".claude/skills"),
    join(repoRoot, "distribution/claude-code/plugin/skills"),
  ];
  for (const destRoot of dests) {
    mkdirSync(destRoot, { recursive: true });
    const existing = new Set(
      existsSync(destRoot)
        ? readdirSync(destRoot, { withFileTypes: true })
            .filter((e) => e.isDirectory())
            .map((e) => e.name)
        : [],
    );
    for (const slug of slugs) {
      const src = join(srcSkills, slug, "SKILL.md");
      const destDir = join(destRoot, slug);
      mkdirSync(destDir, { recursive: true });
      copyFileSync(src, join(destDir, "SKILL.md"));
      existing.delete(slug);
    }
    for (const leftover of existing) {
      rmSync(join(destRoot, leftover), { recursive: true, force: true });
    }
    console.log(`synced ${slugs.length} SKILL.md -> ${destRoot}`);
  }
}

function listSkillSlugs(srcSkills) {
  return readdirSync(srcSkills, { withFileTypes: true })
    .filter((e) => e.isDirectory() && !e.name.startsWith("."))
    .map((e) => e.name)
    .filter((slug) => existsSync(join(srcSkills, slug, "SKILL.md")))
    .sort();
}
