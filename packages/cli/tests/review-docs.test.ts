import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const here = fileURLToPath(new URL(".", import.meta.url));
const repoRoot = resolve(here, "../../..");

/**
 * Digest-pinned official Node bookworm-slim majors accepted for the MCP image.
 * Node 20 reached EOL in April 2026. Even majors are the LTS line through 26.
 * From Node 27 onward every release line becomes LTS, so a future Dependabot
 * bump to 27+ stays valid without rewriting this check.
 */
function isSupportedNodeLtsMajor(major: number): boolean {
  if (!Number.isInteger(major) || major < 22) return false;
  if (major >= 27) return true;
  return major % 2 === 0;
}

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
    expect(readme).toMatch(/Ondelan-consulting\/ondelan-scan/);
    expect(readme).toMatch(/actions\/workflows\/ci\.yml\/badge\.svg/);
    expect(readme).toMatch(/OpenSSF Scorecard/);
    expect(readme).toContain("https://ondelan.com/scan/");
    expect(readme).toContain("## Built by Ondelan Conseil");
    expect(readme).toContain("https://ondelan.com");
    expect(readme).not.toContain("buy.stripe.com");
    expect(readme.toLowerCase()).not.toContain("lead magnet");
    expect(readme).not.toMatch(["jr", "king", "365"].join(""));
    expect(readme.toLowerCase()).not.toMatch(/your app is secure/);
    expect(readme.toLowerCase()).not.toMatch(/is now secure/);
    expect(readme).toMatch(/## Security & Network Model/);
    expect(readme).toMatch(/100% offline/);
    expect(readme).toMatch(/shell: false/);
    expect(readme).toMatch(/core\.fsmonitor=false/);
    expect(readme).toMatch(/core\.hooksPath=\/dev\/null/);
    expect(readme).toMatch(/optional `pg` package/);
  });

  it("SECURITY.md documents the offline-by-default network model and git lockdown", () => {
    const security = readFileSync(join(repoRoot, "SECURITY.md"), "utf8");
    expect(security).toMatch(/## Security & Network Model/);
    expect(security).toMatch(/100% offline/);
    expect(security).toMatch(/shell: false/);
    expect(security).toMatch(/core\.fsmonitor=false/);
    expect(security).toMatch(/optional `pg` package/);
    expect(security).not.toMatch(/telemetry\.ondelan/);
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
    expect(c).toMatch(/Ondelan-consulting\/ondelan-scan/);
    expect(c).not.toMatch(["jr", "king", "365"].join(""));
    expect(c).not.toMatch(/`--fix` writes \*\*suggested/);
  });

  it("GitHub Pages deploys a stub to ondelan.com/scan, not apps/web", () => {
    const pages = readFileSync(join(repoRoot, ".github/workflows/pages.yml"), "utf8");
    expect(pages).toMatch(/path:\s*\.github\/pages-stub/);
    expect(pages).not.toMatch(/path:\s*apps\/web\/dist/);
    const stub = readFileSync(join(repoRoot, ".github/pages-stub/index.html"), "utf8");
    const notFound = readFileSync(join(repoRoot, ".github/pages-stub/404.html"), "utf8");
    expect(stub).toMatch(/http-equiv="refresh"/);
    expect(stub).toMatch(/content="0; url=https:\/\/ondelan\.com\/scan\/"/);
    expect(notFound).toMatch(/http-equiv="refresh"/);
    expect(notFound).toMatch(/content="0; url=https:\/\/ondelan\.com\/scan\/"/);
    const pkg = JSON.parse(readFileSync(join(repoRoot, "package.json"), "utf8")) as {
      repository: { url: string };
      homepage: string;
    };
    expect(pkg.repository.url).toBe("https://github.com/Ondelan-consulting/ondelan-scan.git");
    expect(pkg.homepage).toBe("https://ondelan.com/scan/");
  });

  it("Action uses @v0, builds from GITHUB_ACTION_PATH, and pins SHAs", () => {
    const action = readFileSync(join(repoRoot, "action.yml"), "utf8");
    expect(action).toContain("name: Ondelan Scan");
    expect(action).toContain("GITHUB_ACTION_PATH");
    expect(action).toContain("npm ci --ignore-scripts");
    expect(action).toContain("npm run build -w ondelan-scan");
    expect(action).toMatch(/sarif-file:/);
    expect(action).toContain("packages/cli/dist/cli.js");
    expect(action).toContain("GITHUB_WORKSPACE");
    expect(action).not.toContain("npx --yes");
    expect(action).not.toContain("node_modules/.bin/ondelan-scan");
    expect(action).toContain(
      "github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c",
    );
    expect(action).toMatch(/node-version:\s*"24"/);

    const ciYml = readFileSync(join(repoRoot, ".github/workflows/ci.yml"), "utf8");
    expect(ciYml).toMatch(/node:\s*\[20,\s*24,\s*26\]/);
    expect(ciYml).toContain("GitHub Action path");
    expect(ciYml).toContain("npm ci --ignore-scripts");
    expect(ciYml).toContain("packages/cli/dist/cli.js");
    expect(ciYml).toContain("Docker MCP image");
    expect(ciYml).toContain("distribution/docker/Dockerfile");
    expect(ciYml).toContain("ondelan-scan:ci");

    const readme = readFileSync(join(repoRoot, "README.md"), "utf8");
    expect(readme).toContain("uses: Ondelan-consulting/ondelan-scan@v0");
    expect(readme).not.toMatch(/ondelan-scan@main/);
    expect(readme).toMatch(/## From source/);
    expect(readme).toMatch(/node packages\/cli\/dist\/cli\.js/);
    expect(readme).not.toMatch(/npx --yes github:/);
    expect(readme).not.toMatch(/npx github:/);

    const landing = readFileSync(join(repoRoot, "apps/web/index.html"), "utf8");
    expect(landing).toContain("Ondelan-consulting/ondelan-scan@v0");
    expect(landing).not.toContain("Before the npm release");

    const launch = readFileSync(join(repoRoot, "docs/LAUNCH.md"), "utf8");
    expect(launch).toContain("git tag v0.1.0");
    expect(launch).toContain("git tag v0 v0.1.0");
    expect(launch).not.toMatch(/git tag -s v0/);
    expect(launch).toMatch(/Lead/);
    expect(launch).toMatch(/Jean/);
    expect(existsSync(join(repoRoot, "docs/releases/v0.1.0.md"))).toBe(true);
    const notes = readFileSync(join(repoRoot, "docs/releases/v0.1.0.md"), "utf8");
    expect(notes).toContain("git tag v0.1.0");
    expect(notes).toContain("git tag v0 v0.1.0");
    expect(notes).toMatch(/trusted publisher/i);
    expect(notes).toMatch(/Marketplace/);

    const dependabot = readFileSync(join(repoRoot, ".github/dependabot.yml"), "utf8");
    expect(dependabot).toContain("npm-minor-patch");
    expect(dependabot).toContain("github-actions:");
    expect(dependabot).toContain("package-ecosystem: docker");
    expect(dependabot).toContain("/distribution/docker");

    expect(readFileSync(join(repoRoot, ".github/workflows/release.yml"), "utf8")).toContain(
      "registry-url: https://registry.npmjs.org",
    );
    expect(readFileSync(join(repoRoot, ".github/workflows/release-mcp.yml"), "utf8")).toContain(
      "registry-url: https://registry.npmjs.org",
    );
    expect(
      existsSync(
        join(
          repoRoot,
          "packages/cli/tests/fixtures/skill-binaries/vulnerable/.claude/skills/demo/payload.dll",
        ),
      ),
    ).toBe(false);
    const dockerfile = readFileSync(join(repoRoot, "distribution/docker/Dockerfile"), "utf8");
    const from = dockerfile.match(/^FROM node:(\d+)-bookworm-slim@sha256:([0-9a-f]{64})\s*$/m);
    expect(from).not.toBeNull();
    const dockerMajor = Number(from?.[1]);
    expect(isSupportedNodeLtsMajor(dockerMajor)).toBe(true);
    expect(existsSync(join(repoRoot, ".github/CODEOWNERS"))).toBe(true);
    expect(readFileSync(join(repoRoot, ".github/ISSUE_TEMPLATE/config.yml"), "utf8")).not.toContain(
      "$149",
    );

    const checkoutPin = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1";
    const codeqlPin = "github/codeql-action/analyze@536ab0cf61cdc964bbc218ac93b5274e7c297b2c";
    for (const rel of [
      ".github/workflows/ci.yml",
      ".github/workflows/pages.yml",
      ".github/workflows/release.yml",
      ".github/workflows/scorecard.yml",
      ".github/workflows/codeql.yml",
    ]) {
      expect(readFileSync(join(repoRoot, rel), "utf8")).toContain(checkoutPin);
    }
    expect(readFileSync(join(repoRoot, ".github/workflows/codeql.yml"), "utf8")).toContain(codeqlPin);
    const scorecard = readFileSync(join(repoRoot, ".github/workflows/scorecard.yml"), "utf8");
    expect(scorecard).toContain(
      "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
    );
    expect(scorecard).toContain(
      "github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c",
    );
  });

  it("accepts digest-pinned supported LTS majors and rejects EOL or odd Current lines before 27", () => {
    expect(isSupportedNodeLtsMajor(20)).toBe(false);
    expect(isSupportedNodeLtsMajor(21)).toBe(false);
    expect(isSupportedNodeLtsMajor(22)).toBe(true);
    expect(isSupportedNodeLtsMajor(24)).toBe(true);
    expect(isSupportedNodeLtsMajor(25)).toBe(false);
    expect(isSupportedNodeLtsMajor(26)).toBe(true);
    expect(isSupportedNodeLtsMajor(27)).toBe(true);
    expect(isSupportedNodeLtsMajor(28)).toBe(true);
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
