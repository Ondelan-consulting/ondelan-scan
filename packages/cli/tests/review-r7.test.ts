// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const here = fileURLToPath(new URL(".", import.meta.url));
const repoRoot = resolve(here, "../../..");
const forbidden = ["jr", "king", "365"].join("");

describe("Round 7 integrations", () => {
  it("docs/integrations.md cites official client docs and marks unverified Windsurf workspace config", () => {
    const doc = readFileSync(join(repoRoot, "docs/integrations.md"), "utf8");
    expect(doc).toContain("https://cursor.com/docs/context/mcp");
    expect(doc).toContain("https://cursor.com/docs/mcp/install-links");
    expect(doc).toContain("https://code.claude.com/docs/en/mcp");
    expect(doc).toContain("https://modelcontextprotocol.io/docs/develop/connect-local-servers");
    expect(doc).toContain("https://code.visualstudio.com/docs/agents/reference/mcp-configuration");
    expect(doc).toContain("https://code.visualstudio.com/api/extension-guides/ai/mcp");
    expect(doc).toContain("https://docs.github.com/en/copilot/how-tos/copilot-in-your-ide/customize-copilot/extend-copilot-with-tools-and-context/extend-copilot-chat-with-mcp");
    expect(doc).toContain("https://learn.chatgpt.com/docs/extend/mcp");
    expect(doc).toContain("https://google-gemini.github.io/gemini-cli/docs/get-started/configuration.html");
    expect(doc).toContain("https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/mcp-server.md");
    expect(doc).toContain("https://zed.dev/docs/ai/mcp");
    expect(doc).toContain("https://docs.cline.bot/mcp/mcp-overview");
    expect(doc).toContain("https://docs.continue.dev/customize/deep-dives/mcp");
    expect(doc).toContain("https://docs.devin.ai/windsurf/plugins/cascade/mcp");
    expect(doc).toContain("~/.config/devin/mcp_config.json");
    expect(doc).toContain("~/.codeium/windsurf/mcp_config.json");
    expect(doc).toMatch(/Unverified/i);
    expect(doc).toMatch(/workspace-level `mcp_config\.json`/i);
    expect(doc).toContain("February 2027");
    expect(doc).toContain(".mcp.json");
    expect(doc).toContain(".vscode/mcp.json");
    expect(doc).toContain("ondelan-scan-mcp");
    expect(doc).toMatch(/git clone https:\/\/github.com\/Ondelan-consulting\/ondelan-scan/);
    expect(doc).toMatch(/npm ci/);
    expect(doc).toMatch(/node packages\/mcp\/dist\/index\.js/);
    expect(doc).not.toMatch(/npx --yes github:/);
    expect(doc).not.toMatch(/npx github:/);
    expect(doc).not.toMatch(forbidden);
    expect(doc.toLowerCase()).not.toMatch(/your app is secure/);
  });

  it("landing page links to integrations doc", () => {
    const html = readFileSync(join(repoRoot, "apps/web/index.html"), "utf8");
    expect(html).toMatch(/Use it in your AI editor/);
    expect(html).toContain("docs/integrations.md");
    expect(html).toContain("Built by Ondelan Conseil");
    expect(html).not.toContain("buy.stripe.com");
    expect(html.toLowerCase()).not.toContain("lead magnet");
    expect(html).not.toMatch(forbidden);
  });

  it("distribution files are prepared and not a live submit", () => {
    const readme = readFileSync(join(repoRoot, "distribution/README.md"), "utf8");
    expect(readme).toMatch(/not submitted/i);
    expect(readme).toContain("Ondelan-consulting/ondelan-scan");
    expect(readme).toContain("https://ondelan.com/scan/");
    expect(readme).toContain("https://ondelan.com/security-review/");
    expect(readme).not.toMatch(forbidden);
    const server = JSON.parse(readFileSync(join(repoRoot, "distribution/mcp-registry/server.json"), "utf8")) as {
      name: string;
      $schema: string;
      packages: { identifier: string; registryType: string }[];
    };
    expect(server.$schema).toContain("2025-12-11");
    expect(server.name).toBe("io.github.Ondelan-consulting/ondelan-scan");
    expect(server.packages[0]?.identifier).toBe("ondelan-scan-mcp");
    expect(server.packages[0]?.registryType).toBe("npm");
    expect(existsSync(join(repoRoot, "distribution/smithery.yaml"))).toBe(true);
    expect(existsSync(join(repoRoot, "distribution/docker/Dockerfile"))).toBe(true);
    expect(existsSync(join(repoRoot, "distribution/claude-code/.claude-plugin/marketplace.json"))).toBe(true);
    const marketplace = JSON.parse(
      readFileSync(join(repoRoot, "distribution/claude-code/.claude-plugin/marketplace.json"), "utf8"),
    ) as { plugins: { source: string }[] };
    expect(marketplace.plugins[0]?.source).toBe("./distribution/claude-code/plugin");
    expect(existsSync(join(repoRoot, "docs/design/hosted-tier.md"))).toBe(true);
    const hosted = readFileSync(join(repoRoot, "docs/design/hosted-tier.md"), "utf8");
    expect(hosted).toMatch(/Streamable HTTP/);
    expect(hosted).toMatch(/GPT Action/);
    expect(hosted).toMatch(/no-network by default/);
    expect(hosted).not.toMatch(forbidden);
  });

  it("pins MCP SDK 1.32.3 and zod 4.6.7 override", () => {
    const mcp = JSON.parse(readFileSync(join(repoRoot, "packages/mcp/package.json"), "utf8")) as {
      version: string;
      dependencies: Record<string, string>;
      mcpName: string;
    };
    expect(mcp.dependencies["@modelcontextprotocol/sdk"]).toBe("1.32.3");
    expect(mcp.dependencies.zod).toBe("4.6.7");
    expect(mcp.mcpName).toBe("io.github.Ondelan-consulting/ondelan-scan");
    const cli = JSON.parse(readFileSync(join(repoRoot, "packages/cli/package.json"), "utf8")) as {
      version: string;
    };
    expect(mcp.dependencies["ondelan-scan"]).toBe(cli.version);
    expect(mcp.version).toBe(cli.version);
    const root = JSON.parse(readFileSync(join(repoRoot, "package.json"), "utf8")) as {
      overrides: { zod: string };
      workspaces: string[];
    };
    expect(root.overrides.zod).toBe("4.6.7");
    expect(root.workspaces).toContain("packages/mcp");
  });
});
