// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  assertMcpArgv,
  assertScanPath,
  assertScanToolArgs,
  refusedArgvFlags,
} from "../src/guard.js";
import { resetSession } from "../src/session.js";
import { scanProject } from "../src/tools.js";

const here = fileURLToPath(new URL(".", import.meta.url));
const fixture = resolve(here, "../../cli/tests/fixtures/supabase-policy-too-broad/vulnerable");

describe("MCP read-only guards", () => {
  it("refuses --online, --active, and --db on argv", () => {
    expect(refusedArgvFlags(["node", "dist/index.js", "--online"])).toEqual(["--online"]);
    expect(refusedArgvFlags(["node", "dist/index.js", "--active", "--i-own-this"])).toEqual([
      "--active",
      "--i-own-this",
    ]);
    expect(refusedArgvFlags(["node", "dist/index.js", "--db=postgres://x"])).toEqual(["--db"]);
    expect(() => assertMcpArgv(["node", "dist/index.js", "--fix"])).toThrow(/read-only/i);
    expect(() => assertMcpArgv(["node", "dist/index.js"])).not.toThrow();
  });

  it("refuses equivalent tool inputs and empty paths", () => {
    expect(() => assertScanToolArgs({ path: "/tmp", online: true })).toThrow(/Refused input: online/i);
    expect(() => assertScanToolArgs({ path: "/tmp", db: "postgres://x" })).toThrow(/Refused input: db/i);
    expect(() => assertScanToolArgs({ path: "/tmp", active: true })).toThrow(/Refused input: active/i);
    expect(() => assertScanPath("")).toThrow(/path is required/i);
    expect(() => assertScanPath("\0etc/passwd")).toThrow(/invalid/i);
  });

  it("scanProject rejects network-mode keys even if they are smuggled in", async () => {
    resetSession();
    await expect(scanProject({ path: fixture, online: true } as never)).rejects.toThrow(/read-only/i);
    await expect(scanProject({ path: "" })).rejects.toThrow(/path is required/i);
  });

  it("scanProject refuses non-https jwks and does not enable --online/--db/--active", async () => {
    resetSession();
    await expect(scanProject({ path: fixture, jwks: "http://idp.example/jwks.json" })).rejects.toThrow(/https/i);
    expect(() => assertScanToolArgs({ path: "/tmp", jwks: "https://idp.example/jwks.json" })).not.toThrow();
    expect(() => assertScanToolArgs({ path: "/tmp", supabaseUrl: "https://exampleproj.supabase.co" })).not.toThrow();
  });
});
