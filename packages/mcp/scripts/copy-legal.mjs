import { chmodSync, copyFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const pkg = join(here, "..");
const root = join(pkg, "../..");

for (const name of ["LICENSE", "NOTICE"]) {
  const src = join(root, name);
  if (existsSync(src)) {
    copyFileSync(src, join(pkg, name));
  }
}

const bin = join(pkg, "dist/index.js");
if (existsSync(bin)) {
  chmodSync(bin, 0o755);
}
