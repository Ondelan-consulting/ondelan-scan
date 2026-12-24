import { describe, expect, it } from "vitest";
import { redactConnectionString, redactDeep, redactSecret, redactText } from "../src/redact.js";

/** Assembled at runtime so the source file does not contain a GitHub-shaped Stripe token. */
const fakeTestKey = ["sk", "test", "FAKE" + "0".repeat(32)].join("_");
const fakeLiveKey = ["sk", "live", "abcdefghijklmnopqrstuvwx"].join("_");

describe("redaction", () => {
  it("keeps vendor prefix plus last 4 characters", () => {
    expect(redactSecret(fakeTestKey)).toBe("sk_test_…0000");
    expect(redactSecret("abcdef")).toBe("****");
    expect(redactSecret("abcdefghij")).toBe("abcd…ghij");
  });

  it("redacts connection strings including user and host", () => {
    const out = redactConnectionString("postgresql://postgres.abcdef:secret@db.abcdef.supabase.co:5432/postgres");
    expect(out).not.toContain("secret");
    expect(out).not.toContain("postgres.abcdef");
    expect(out.startsWith("postgresql://")).toBe(true);
  });

  it("scrubs secret-like tokens in free text", () => {
    const text = `key ${fakeTestKey} used`;
    const out = redactText(text);
    expect(out).not.toContain("FAKE0000");
    expect(out).toContain("sk_test_…0000");
  });

  it("does not eat trailing punctuation on a second pass", () => {
    const once = redactText(`secret ${fakeTestKey}.`);
    expect(once).toBe("secret sk_test_…0000.");
    expect(redactText(once)).toBe(once);
  });

  it("redactDeep walks nested objects", () => {
    const out = redactDeep({ nested: { k: fakeLiveKey } });
    expect(out.nested.k).toBe("sk_live_…uvwx");
  });
});
