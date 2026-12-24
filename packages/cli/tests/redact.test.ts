import { describe, expect, it } from "vitest";
import { redactConnectionString, redactSecret, redactText } from "../src/redact.js";

describe("redaction", () => {
  it("keeps only the first 6 characters of a secret", () => {
    expect(redactSecret("sk_test_FAKE0000000000000000000000000000")).toBe("sk_tes…");
    expect(redactSecret("abcdef")).toBe("****");
  });

  it("redacts connection strings including user and host", () => {
    const out = redactConnectionString("postgresql://postgres.abcdef:secret@db.abcdef.supabase.co:5432/postgres");
    expect(out).not.toContain("secret");
    expect(out).not.toContain("postgres.abcdef");
    expect(out.startsWith("postgresql://")).toBe(true);
  });

  it("scrubs secret-like tokens in free text", () => {
    const text = "key sk_test_FAKE0000000000000000000000000000 used";
    const out = redactText(text);
    expect(out).not.toContain("FAKE0000");
    expect(out).toContain("sk_tes…");
  });
});
