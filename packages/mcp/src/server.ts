// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

/**
 * Vendor-neutral stdio MCP server. Local, read-only, redacted.
 * Does not enable --db, --active, --online, --fix, or --fix-commit.
 * Optional scan_project jwks / supabaseUrl: public JWKS HTTPS GET only.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod/v3";
import { assertScanToolArgs } from "./guard.js";
import { explainFinding, getFixPrompt, scanProject } from "./tools.js";

const READ_ONLY = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
} as const;

const scanInput = z
  .object({
    path: z.string().describe("Project directory YOU OWN. Local scan only."),
    only: z.string().optional().describe("Comma-separated check ids to run."),
    skip: z.string().optional().describe("Comma-separated check ids to skip."),
    failOn: z.string().optional().describe("critical|high|medium|low|none (informational; this tool does not exit)."),
    exclude: z.string().optional().describe("Comma-separated extra ignore globs."),
    jwks: z
      .string()
      .optional()
      .describe(
        "Optional comma-separated public JWKS HTTPS URLs. GET only, no credentials. Same as CLI --jwks. Off by default.",
      ),
    supabaseUrl: z
      .string()
      .optional()
      .describe(
        "Optional https://<ref>.supabase.co. Derives /auth/v1/.well-known/jwks.json. Same as CLI --supabase-url. Off by default.",
      ),
  })
  .strict();

export const scanOutputSchema = z.object({
  path: z.string(),
  summary: z.object({
    critical: z.number(),
    high: z.number(),
    medium: z.number(),
    low: z.number(),
    info: z.number(),
    total: z.number(),
  }),
  findings: z.array(
    z.object({
      id: z.string(),
      checkId: z.string(),
      title: z.string(),
      severity: z.string(),
      category: z.string(),
      evidence: z.string(),
      message: z.string(),
      fix: z.string(),
    }),
  ),
  suppressed: z.array(
    z.object({
      checkId: z.string(),
      location: z.string(),
      evidence: z.string(),
      reason: z.string(),
      source: z.string(),
    }),
  ),
  checked: z.array(z.string()),
  notChecked: z.array(z.object({ checkId: z.string(), reason: z.string() })),
  notes: z.array(z.string()),
  disclaimer: z.string(),
});

const scanOutput = scanOutputSchema.shape;

const explainInput = z
  .object({
    checkId: z.string().optional().describe("Check id (for example supabase-policy-too-broad)."),
    findingId: z.string().optional().describe("Finding id from the last scan_project (f1:check-id)."),
  })
  .strict();

const explainOutput = {
  checkId: z.string(),
  findingId: z.string().optional(),
  title: z.string().optional(),
  severity: z.string().optional(),
  category: z.string().optional(),
  description: z.string().optional(),
  evidence: z.string().optional(),
  message: z.string().optional(),
  suggestedUnreviewedFix: z.string().optional(),
  references: z.array(z.object({ title: z.string(), url: z.string() })),
  modes: z.array(z.string()).optional(),
  disclaimer: z.string(),
};

const promptInput = z
  .object({
    findingId: z.string().describe("Finding id from the last scan_project (f1:check-id) or a check id from that scan."),
  })
  .strict();

const promptOutput = {
  findingId: z.string(),
  checkId: z.string(),
  prompt: z.string(),
  disclaimer: z.string(),
};

function toolResult(structured: Record<string, unknown>) {
  return {
    content: [{ type: "text" as const, text: JSON.stringify(structured, null, 2) }],
    structuredContent: structured,
    isError: false as const,
  };
}

const ERROR_DISCLAIMER = "Only scan projects you own. Secrets are redacted.";

/** Error results omit structuredContent so Inspector does not validate `{ error }` against scanOutput. */
export function failTool(err: unknown) {
  const text = err instanceof Error ? err.message : String(err);
  const payload = { error: text, disclaimer: ERROR_DISCLAIMER };
  return {
    content: [{ type: "text" as const, text: JSON.stringify(payload, null, 2) }],
    isError: true as const,
  };
}

/**
 * SDK 1.32.3 names this registerTool. Callers in this package use addTool
 * (never-casts: zod 4.6.7 v3 schemas vs SDK AnySchema).
 */
function addTool(
  server: McpServer,
  name: string,
  config: {
    title?: string;
    description: string;
    inputSchema: unknown;
    outputSchema: unknown;
    annotations: typeof READ_ONLY;
  },
  handler: (args: Record<string, unknown>) => Promise<ReturnType<typeof toolResult> | ReturnType<typeof failTool>>,
): void {
  server.registerTool(
    name,
    {
      title: config.title,
      description: config.description,
      inputSchema: config.inputSchema as never,
      outputSchema: config.outputSchema as never,
      annotations: config.annotations,
    },
    handler as never,
  );
}

export function createServer(): McpServer {
  const server = new McpServer(
    { name: "ondelan-scan", version: "0.3.2" },
    {
      capabilities: { tools: { listChanged: false } },
      instructions:
        "Ondelan Scan MCP. Local, read-only. Only scan projects the user owns. Do not claim the app is secure. Do not auto-apply patches.",
    },
  );

  addTool(
    server,
    "scan_project",
    {
      title: "Scan a local project you own",
      description:
        "Scan a project YOU OWN for common vibe-coded-app failures (secrets in the client, Stripe webhooks, LLM spend, Supabase RLS). Local files only by default. Optional jwks / supabaseUrl: HTTPS GET of a public JWKS (no credentials). No --db / --active / --online / auto-fix. A quiet report is not a security guarantee.",
      inputSchema: scanInput,
      outputSchema: scanOutput,
      annotations: READ_ONLY,
    },
    async (args) => {
      try {
        assertScanToolArgs(args);
        return toolResult(
          await scanProject({
            path: String(args.path ?? ""),
            only: args.only != null ? String(args.only) : undefined,
            skip: args.skip != null ? String(args.skip) : undefined,
            failOn: args.failOn != null ? String(args.failOn) : undefined,
            exclude: args.exclude != null ? String(args.exclude) : undefined,
            jwks: args.jwks != null ? String(args.jwks) : undefined,
            supabaseUrl: args.supabaseUrl != null ? String(args.supabaseUrl) : undefined,
          }),
        );
      } catch (err) {
        return failTool(err);
      }
    },
  );

  addTool(
    server,
    "explain_finding",
    {
      title: "Explain a check or finding",
      description:
        "Explain a checkId or a findingId from the last scan_project in this session. Read-only. Secrets stay redacted.",
      inputSchema: explainInput,
      outputSchema: explainOutput,
      annotations: READ_ONLY,
    },
    async (args) => {
      try {
        return toolResult(
          await explainFinding({
            checkId: args.checkId != null ? String(args.checkId) : undefined,
            findingId: args.findingId != null ? String(args.findingId) : undefined,
          }),
        );
      } catch (err) {
        return failTool(err);
      }
    },
  );

  addTool(
    server,
    "get_fix_prompt",
    {
      title: "Paste-ready fix prompt",
      description:
        "Return one model-agnostic, paste-ready prompt for a finding from the last scan_project. Suggested, unreviewed. Does not apply patches.",
      inputSchema: promptInput,
      outputSchema: promptOutput,
      annotations: READ_ONLY,
    },
    async (args) => {
      try {
        return toolResult(await getFixPrompt({ findingId: String(args.findingId ?? "") }));
      } catch (err) {
        return failTool(err);
      }
    },
  );

  return server;
}

export async function startServer(): Promise<void> {
  const server = createServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
