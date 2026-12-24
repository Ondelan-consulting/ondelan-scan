import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const here = fileURLToPath(new URL(".", import.meta.url));
const repoRoot = resolve(here, "../../..");

describe("Round 5 docs", () => {
  it("README has a 60-second quickstart, Limitations, and prefix+last4 redaction", () => {
    const readme = readFileSync(join(repoRoot, "README.md"), "utf8");
    expect(readme).toMatch(/## 60-second quickstart/);
    expect(readme).toMatch(/npx ondelan-scan --path \.\/your-app --no-write/);
    expect(readme).toMatch(/## Limitations/);
    expect(readme).toMatch(/prefix plus the last 4 characters/);
    expect(readme).not.toMatch(/first 6 characters/);
    expect(readme).toMatch(/--format json/);
    expect(readme).toMatch(/--fail-on/);
    expect(readme).toMatch(/jrking365\/ondelan-scan/);
    expect(readme.toLowerCase()).not.toMatch(/your app is secure/);
    expect(readme.toLowerCase()).not.toMatch(/is now secure/);
  });

  it("ships a reproducible terminal SVG and HTML report SVG", () => {
    const demo = readFileSync(join(repoRoot, "docs/demo.svg"), "utf8");
    const html = readFileSync(join(repoRoot, "docs/report-sample.svg"), "utf8");
    expect(demo).toContain("<svg");
    expect(demo).toContain("supabase-policy-too-broad");
    expect(demo).toContain("does not mean the app is secure");
    expect(html).toContain("<svg");
    expect(html).toContain("Scan report");
    expect(html).toContain("open_read");
    expect(existsSync(join(repoRoot, "apps/web/public/demo.svg"))).toBe(true);
    expect(existsSync(join(repoRoot, "apps/web/public/report-sample.svg"))).toBe(true);
  });

  it("CONTRIBUTING documents print-only --fix and how to add a check", () => {
    const c = readFileSync(join(repoRoot, "CONTRIBUTING.md"), "utf8");
    expect(c).toMatch(/How to add a check from a public breach report/);
    expect(c).toMatch(/`--fix` \*\*prints\*\*/);
    expect(c).toMatch(/`--fix-commit`/);
    expect(c).not.toMatch(/`--fix` writes \*\*suggested/);
  });

  it("demo transcript can be regenerated from scripts/record-demo.sh", () => {
    const sh = readFileSync(join(repoRoot, "scripts/record-demo.sh"), "utf8");
    expect(sh).toContain("docs/demo-transcript.txt");
    expect(sh).toContain("--no-write");
    const transcript = readFileSync(join(repoRoot, "docs/demo-transcript.txt"), "utf8");
    expect(transcript).toContain("[supabase-policy-too-broad]");
    expect(transcript.toLowerCase()).not.toMatch(/your app is secure/);
  });
});
