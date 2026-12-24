import { copyFileSync, cpSync, existsSync, mkdirSync } from "node:fs";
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
