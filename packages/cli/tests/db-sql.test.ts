import { describe, expect, it } from "vitest";
import { assertReadOnlySelect } from "../src/db.js";

describe("assertReadOnlySelect", () => {
  it("allows a simple SELECT", () => {
    expect(() => assertReadOnlySelect("SELECT 1")).not.toThrow();
    expect(() => assertReadOnlySelect("  select n.nspname from pg_namespace n;  ")).not.toThrow();
  });

  it("rejects GRANT hidden in a comment-stripped mutating verb", () => {
    expect(() => assertReadOnlySelect("GRANT ALL ON public.t TO anon")).toThrow();
  });
});
