// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const here = fileURLToPath(new URL(".", import.meta.url));
const pkgDir = resolve(here, "..");
const pkg = JSON.parse(readFileSync(resolve(pkgDir, "package.json"), "utf8")) as {
  name: string;
  version: string;
  license: string;
  author: string;
  homepage: string;
  engines: { node: string };
  bin: Record<string, string>;
  files: string[];
  repository: { type: string; url: string; directory: string };
  bugs: { url: string };
  keywords: string[];
  dependencies: Record<string, string>;
};

describe("ondelan-scan-mcp package metadata", () => {
  it("is ready for npm 11 trusted publishing", () => {
    expect(pkg.name).toBe("ondelan-scan-mcp");
    expect(pkg.version).toBe("0.2.5");
    expect(pkg.license).toBe("Apache-2.0");
    expect(pkg.author).toBe("Ondelan Conseil <hello@ondelan.com> (https://ondelan.com)");
    expect(pkg.homepage).toBe("https://ondelan.com/scan/");
    expect(pkg.engines.node).toBe(">=20");
    expect(pkg.bin["ondelan-scan-mcp"]).toBe("dist/index.js");
    expect(pkg.bin["ondelan-scan-mcp"].startsWith("./")).toBe(false);
    expect(pkg.files).toEqual(["dist", "README.md", "LICENSE", "NOTICE"]);
    expect(pkg.repository.directory).toBe("packages/mcp");
    expect(pkg.repository.url).toBe("git+https://github.com/Ondelan-consulting/ondelan-scan.git");
    expect(pkg.bugs.url).toBe("https://github.com/Ondelan-consulting/ondelan-scan/issues");
    expect(pkg.keywords).toEqual(expect.arrayContaining(["ondelan", "mcp", "model-context-protocol", "security"]));
    expect(pkg.dependencies["ondelan-scan"]).toBe("0.2.5");
    expect(pkg.dependencies["@modelcontextprotocol/sdk"]).toBe("1.32.3");
    expect(pkg.dependencies.zod).toBe("4.6.7");
    expect(Object.keys(pkg.dependencies).sort()).toEqual(["@modelcontextprotocol/sdk", "ondelan-scan", "zod"]);
  });

  it("README renders a clean npm listing (no lead magnet, no Stripe checkout, no personal name)", () => {
    const readme = readFileSync(resolve(pkgDir, "README.md"), "utf8");
    expect(readme).toMatch(/npx -y ondelan-scan-mcp/);
    expect(readme).toMatch(/\.cursor\/mcp\.json/);
    expect(readme).toMatch(/claude mcp add --transport stdio ondelan-scan -- npx -y ondelan-scan-mcp/);
    expect(readme).toMatch(/Built by Ondelan Conseil/);
    expect(readme).toContain("https://ondelan.com");
    expect(readme).toContain("hello@ondelan.com");
    expect(readme.toLowerCase()).not.toContain("lead magnet");
    expect(readme).not.toContain("buy.stripe.com");
    expect(readme).not.toContain("\u2014");
    expect(readme.toLowerCase()).not.toMatch(/\bjean\b/);
  });
});

describe("release-mcp.yml", () => {
  it("is a Node 24 trusted-publishing workflow for mcp-vX.Y.Z tags", () => {
    const yml = readFileSync(resolve(pkgDir, "../../.github/workflows/release-mcp.yml"), "utf8");
    expect(yml).toMatch(/tags:\s*\n\s*-\s*"mcp-v\[0-9\]\+\.\[0-9\]\+\.\[0-9\]\+\*"/);
    expect(yml).not.toMatch(/-\s*"mcp-v\*"/);
    expect(yml).toMatch(/node-version:\s*24/);
    expect(yml).toMatch(/registry-url:\s*https:\/\/registry\.npmjs\.org/);
    expect(yml).not.toMatch(/secrets\.(NPM_TOKEN|NODE_AUTH_TOKEN)/);
    expect(yml).toMatch(/id-token:\s*write/);
    expect(yml).toMatch(/contents:\s*read/);
    expect(yml).toMatch(/npm audit --audit-level=moderate/);
    expect(yml).toMatch(/npm run lint/);
    expect(yml).toMatch(/npm run typecheck/);
    expect(yml).toMatch(/npm test/);
    expect(yml).toMatch(/npm run build/);
    expect(yml).toMatch(/install-gitleaks\.sh/);
    expect(yml).toMatch(/npm publish --workspace=ondelan-scan-mcp --access public --provenance/);
    expect(yml).toMatch(/GITHUB_REF_NAME#mcp-v/);
    expect(yml).toContain("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1");
    expect(yml).toContain("actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce");
  });
});

describe("npm pack --dry-run", () => {
  it("ships a minimal tarball with license files and no tests or secrets", () => {
    expect(existsSync(resolve(pkgDir, "LICENSE"))).toBe(true);
    expect(existsSync(resolve(pkgDir, "NOTICE"))).toBe(true);
    const packed = spawnSync("npm", ["pack", "--dry-run", "--json"], {
      cwd: pkgDir,
      encoding: "utf8",
      env: { ...process.env, NO_COLOR: "1" },
    });
    expect(packed.status).toBe(0);
    const combined = `${packed.stdout}\n${packed.stderr}`;
    const jsonStart = packed.stdout.indexOf("[");
    expect(jsonStart).toBeGreaterThanOrEqual(0);
    const listing = (JSON.parse(packed.stdout.slice(jsonStart)) as { filename?: string; files?: { path: string }[] }[])[0];
    expect(listing?.filename).toBe("ondelan-scan-mcp-0.2.5.tgz");
    const paths = (listing?.files ?? []).map((f) => f.path);
    expect(paths).toEqual(expect.arrayContaining(["package.json", "README.md", "LICENSE", "NOTICE", "dist/index.js"]));
    expect(paths.some((p) => p.startsWith("tests/") || p.startsWith("src/") || p.startsWith("scripts/"))).toBe(false);
    expect(paths.some((p) => /vitest\.config|tsconfig|eslint\.config|\.env|node_modules/.test(p))).toBe(false);
    expect(combined).not.toMatch(/sk_test_FAKE/);
  });
});
