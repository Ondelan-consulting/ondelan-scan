import { describe, expect, it } from "vitest";
import { parseArgs } from "../src/parse-args.js";

describe("parseArgs", () => {
  it("reads --path, --json, --fix, --list-checks, --online", () => {
    const o = parseArgs(["--path", "/tmp/app", "--json", "--fix", "--list-checks", "--online"], {});
    expect(o.path).toBe("/tmp/app");
    expect(o.json).toBe(true);
    expect(o.fix).toBe(true);
    expect(o.listChecks).toBe(true);
    expect(o.online).toBe(true);
  });

  it("picks DATABASE_URL when --db is omitted", () => {
    const o = parseArgs([], { DATABASE_URL: "postgresql://u:p@localhost/db" });
    expect(o.db).toBe("postgresql://u:p@localhost/db");
  });

  it("rejects unknown flags", () => {
    expect(() => parseArgs(["--telemetry"], {})).toThrow(/Unknown flag/);
  });
});
