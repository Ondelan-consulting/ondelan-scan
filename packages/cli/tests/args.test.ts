import { describe, expect, it } from "vitest";
import { helpText, parseArgs } from "../src/parse-args.js";

describe("parseArgs", () => {
  it("reads --path, --json, --fix, --list-checks, --online", () => {
    const o = parseArgs(["--path", "/tmp/app", "--json", "--fix", "--list-checks", "--online"], {});
    expect(o.path).toBe("/tmp/app");
    expect(o.json).toBe(true);
    expect(o.fix).toBe(true);
    expect(o.listChecks).toBe(true);
    expect(o.online).toBe(true);
    expect(o.fixCommit).toBe(false);
  });

  it("QA8: --fix is print-only; --fix-commit is the git-changing flag", () => {
    expect(parseArgs(["--fix"], {}).fix).toBe(true);
    expect(parseArgs(["--fix"], {}).fixCommit).toBe(false);
    const commit = parseArgs(["--fix-commit"], {});
    expect(commit.fix).toBe(true);
    expect(commit.fixCommit).toBe(true);
  });

  it("does not pick DATABASE_URL unless --db-env is passed", () => {
    const o = parseArgs([], { DATABASE_URL: "postgresql://u:p@localhost/db" });
    expect(o.db).toBeUndefined();
    const explicit = parseArgs(["--db-env", "DATABASE_URL"], { DATABASE_URL: "postgresql://u:p@localhost/db" });
    expect(explicit.db).toBe("postgresql://u:p@localhost/db");
  });

  it("rejects unknown flags", () => {
    expect(() => parseArgs(["--telemetry"], {})).toThrow(/Unknown flag/);
  });

  it("parses -q / --quiet", () => {
    expect(parseArgs(["--quiet"], {}).quiet).toBe(true);
    expect(parseArgs(["-q"], {}).quiet).toBe(true);
    expect(parseArgs([], {}).quiet).toBe(false);
  });

  it("treats --no-report as --no-write", () => {
    expect(parseArgs(["--no-report"], {}).noWrite).toBe(true);
    expect(parseArgs(["--no-write"], {}).noWrite).toBe(true);
  });

  it("parses init --agent and --format prompt", () => {
    const o = parseArgs(["init", "--agent", "all", "--format", "prompt"], {});
    expect(o.init).toBe(true);
    expect(o.agent).toBe("all");
    expect(o.format).toBe("prompt");
  });

  it("parses walk caps", () => {
    const o = parseArgs(["--max-files", "10", "--max-bytes", "1000", "--max-file-bytes", "200"], {});
    expect(o.maxFiles).toBe(10);
    expect(o.maxBytes).toBe(1000);
    expect(o.maxFileBytes).toBe(200);
  });

  it("parses opt-in --jwks and --supabase-url", () => {
    const o = parseArgs(
      ["--jwks", "https://idp.example/jwks.json", "--supabase-url", "https://exampleproj.supabase.co"],
      {},
    );
    expect(o.jwks).toEqual(["https://idp.example/jwks.json"]);
    expect(o.supabaseUrl).toBe("https://exampleproj.supabase.co");
    expect(parseArgs([], {}).jwks).toEqual([]);
    expect(helpText()).toMatch(/--jwks/);
    expect(helpText()).toMatch(/--supabase-url/);
  });
});
