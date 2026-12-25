import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  isMissingModuleError,
  missingOptionalPgError,
  PG_REQUIRED_MESSAGE,
  pgIo,
  withReadOnlyDb,
} from "../src/db.js";
import { runScan } from "../src/engine.js";
import { baseOpts, fixture } from "./helpers.js";

describe("optional pg peer", () => {
  it("maps ERR_MODULE_NOT_FOUND / MODULE_NOT_FOUND to a helpful --db error", () => {
    const esm = Object.assign(new Error("Cannot find package 'pg'"), { code: "ERR_MODULE_NOT_FOUND" });
    const cjs = Object.assign(new Error("Cannot find module 'pg'"), { code: "MODULE_NOT_FOUND" });
    expect(isMissingModuleError(esm)).toBe(true);
    expect(isMissingModuleError(cjs)).toBe(true);
    expect(isMissingModuleError(new Error("ECONNREFUSED"))).toBe(false);
    expect(missingOptionalPgError(esm)?.message).toBe(PG_REQUIRED_MESSAGE);
    expect(missingOptionalPgError(cjs)?.message).toBe(
      "Live database mode (--db) requires the optional 'pg' package. Install it with: npm install pg",
    );
  });

  it("withReadOnlyDb throws the clean message when pg is unavailable", async () => {
    const orig = pgIo.importPg;
    pgIo.importPg = async () => {
      throw Object.assign(new Error("Cannot find package 'pg'"), { code: "ERR_MODULE_NOT_FOUND" });
    };
    try {
      await expect(
        withReadOnlyDb("postgres://testuser:secretpass@127.0.0.1:1/db", async () => 1),
      ).rejects.toThrow(PG_REQUIRED_MESSAGE);
    } finally {
      pgIo.importPg = orig;
    }
  });

  it("default offline scans never import pg", async () => {
    const orig = pgIo.importPg;
    let called = 0;
    pgIo.importPg = async () => {
      called += 1;
      return orig();
    };
    try {
      const result = await runScan(baseOpts(fixture("supabase-policy-too-broad", "safe")));
      expect(called).toBe(0);
      expect(result.report.target.db).toBe(false);
      expect(result.report.notChecked.some((n) => n.checkId === "live-db-rls")).toBe(true);
    } finally {
      pgIo.importPg = orig;
    }
  });

  it("package.json keeps pg optional and the npm 11 bin path has no leading ./", () => {
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as {
      bin: Record<string, string>;
      dependencies: Record<string, string>;
      peerDependencies: Record<string, string>;
      peerDependenciesMeta: Record<string, { optional?: boolean }>;
      devDependencies: Record<string, string>;
    };
    expect(pkg.dependencies.pg).toBeUndefined();
    expect(pkg.peerDependencies.pg).toBe("^8.11.0");
    expect(pkg.peerDependenciesMeta.pg?.optional).toBe(true);
    expect(pkg.devDependencies.pg).toBeTruthy();
    expect(pkg.bin["ondelan-scan"]).toBe("dist/cli.js");
  });
});
