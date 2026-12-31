import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { assertReadOnlySelect } from "../src/db.js";
import { LIVE_DB_QUERIES } from "../src/checks/live-db-rls/queries.js";
import { redactSecret, redactText } from "../src/redact.js";
import { htmlReporter } from "../src/reporters/html.js";
import { jsonReporter } from "../src/reporters/json.js";
import { markdownReporter } from "../src/reporters/markdown.js";
import { terminalReporter } from "../src/reporters/terminal.js";
import { runScan } from "../src/engine.js";
import { baseOpts, fixture } from "./helpers.js";
import type { ScanReport } from "../src/reporters/types.js";

const SRC = fileURLToPath(new URL("../src", import.meta.url));

const NETWORK_SPECIFIERS = new Set([
  "http",
  "https",
  "http2",
  "net",
  "dgram",
  "dns",
  "dns/promises",
  "tls",
  "node:http",
  "node:https",
  "node:http2",
  "node:net",
  "node:dgram",
  "node:dns",
  "node:dns/promises",
  "node:tls",
  "undici",
  "node:undici",
  "axios",
  "node-fetch",
  "got",
  "gaxios",
  "ws",
  "websocket",
  "socket.io-client",
  "node-telegram-bot-api",
]);

const OPT_IN_REL = new Set(["net.ts", "db.ts"]);

const TELEMETRY = [
  "mixpanel",
  "amplitude",
  "posthog",
  "segment.io",
  "google-analytics",
  "googletagmanager",
  "fullstory",
  "hotjar",
  "heapanalytics",
  "sentry.io",
  "datadoghq",
  "logrocket",
  "telemetry.ondelan",
];

const IMPORT_RE =
  /(?:(?:import|export)(?:\s+type)?(?:[\s\S]*?)\s+from\s+|import\s*\(|require\s*\()\s*['"]([^'"]+)['"]/g;

function walkTs(dir: string, acc: string[] = []): string[] {
  for (const name of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, name.name);
    if (name.isDirectory()) walkTs(p, acc);
    else if (name.name.endsWith(".ts")) acc.push(p);
  }
  return acc;
}

function stripComments(src: string): string {
  return src.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/(^|[^:])\/\/.*$/gm, "$1");
}

/** Assembled at runtime so the source file does not contain a GitHub-shaped Stripe token. */
const FAKE_KEY = ["sk", "test", "FAKE" + "0".repeat(32)].join("_");
const FAKE_WHSEC = ["whsec", "abcdefghijklmnopqrstuv"].join("_");
const FAKE_ANT = ["sk-ant-api03", "abcdefghijklmnop"].join("-");

describe("zero network by default", () => {
  it("imports http/https/net/fetch only from the opt-in modules net.ts and db.ts", () => {
    const offenders: string[] = [];
    for (const file of walkTs(SRC)) {
      const rel = relative(SRC, file).split("\\").join("/");
      const text = stripComments(readFileSync(file, "utf8"));
      const re = new RegExp(IMPORT_RE.source, "g");
      let m: RegExpExecArray | null;
      while ((m = re.exec(text)) !== null) {
        const spec = m[1] ?? "";
        if (NETWORK_SPECIFIERS.has(spec) && !OPT_IN_REL.has(rel)) {
          offenders.push(`${rel} imports ${spec}`);
        }
        if (spec === "pg" && rel !== "db.ts") {
          offenders.push(`${rel} imports pg (live-db opt-in lives in db.ts)`);
        }
        if (
          (spec === "child_process" || spec === "node:child_process") &&
          rel !== "git.ts"
        ) {
          offenders.push(`${rel} imports ${spec}; git subprocesses belong in git.ts`);
        }
      }
      if (/(^|[^\w.])fetch\s*\(/.test(text) && rel !== "net.ts") {
        offenders.push(`${rel} calls fetch( directly; use net.fetch`);
      }
    }
    expect(offenders, offenders.join("\n")).toEqual([]);
  });

  it("default static scan never calls fetch", async () => {
    const orig = globalThis.fetch;
    let called = 0;
    globalThis.fetch = (async () => {
      called += 1;
      throw new Error("unexpected network");
    }) as typeof fetch;
    try {
      await runScan(baseOpts(fixture("supabase-policy-too-broad", "safe")));
      expect(called).toBe(0);
    } finally {
      globalThis.fetch = orig;
    }
  });

  it("src has no telemetry beacons", () => {
    const hits: string[] = [];
    for (const file of walkTs(SRC)) {
      const rel = relative(SRC, file).split("\\").join("/");
      const text = readFileSync(file, "utf8").toLowerCase();
      for (const needle of TELEMETRY) {
        if (text.includes(needle)) hits.push(`${rel} contains ${needle}`);
      }
    }
    expect(hits).toEqual([]);
  });
});

describe("never print secrets", () => {
  it("redacts matched keys to prefix plus last 4", () => {
    expect(redactSecret(FAKE_KEY)).toBe("sk_test_…0000");
    expect(redactSecret(FAKE_KEY)).not.toContain("FAKE");
    expect(redactText(`leak ${FAKE_KEY} here`)).toBe("leak sk_test_…0000 here");
    expect(redactSecret(FAKE_WHSEC)).toBe("whsec_…stuv");
    expect(redactSecret(FAKE_ANT)).toBe("sk-ant-…mnop");
  });

  it("reporters, JSON, HTML, markdown, and terminal never emit the raw key", async () => {
    const result = await runScan(baseOpts(fixture("secrets-client-exposure", "vulnerable"), { json: true }));
    const bodies = [
      result.terminal,
      jsonReporter.render(result.report),
      markdownReporter.render(result.report),
      htmlReporter.render(result.report),
      JSON.stringify(result.report),
    ];
    for (const body of bodies) {
      expect(body).not.toContain(FAKE_KEY);
      expect(body).not.toContain("FAKE000000");
      expect(body).not.toMatch(/sk_test_[A-Za-z0-9]{8,}/);
    }
    expect(result.report.findings.some((f) => f.checkId === "secrets-client-exposure")).toBe(true);
  });

  it("redacts secrets that land in finding titles and error-shaped notes", () => {
    const report: ScanReport = {
      generatedAt: "2026-01-01T00:00:00.000Z",
      tool: { name: "ondelan-scan", version: "0.1.0" },
      target: { path: "/tmp", db: false, active: false },
      findings: [
        {
          checkId: "secrets-client-exposure",
          title: `leaked ${FAKE_KEY}`,
          severity: "critical",
          category: "exposed-keys",
          evidence: FAKE_KEY,
          message: `saw ${FAKE_KEY}`,
          fix: `rotate ${FAKE_KEY}`,
        },
      ],
      checked: [],
      notChecked: [],
      paidReview: [],
      summary: { critical: 1, high: 0, medium: 0, low: 0, info: 0, total: 1 },
      notes: [`db=${FAKE_KEY}`],
      skipped: [],
      suppressed: [],
    };
    for (const r of [terminalReporter, markdownReporter, htmlReporter, jsonReporter]) {
      const out = redactText(r.render(report));
      expect(out).not.toContain(FAKE_KEY);
      expect(out).not.toContain("FAKE000000");
    }
  });
});

describe("live-db SQL is read-only and not interpolated", () => {
  it("accepts the shipped SELECT queries and rejects writes / stacking / interpolation", () => {
    for (const q of LIVE_DB_QUERIES) {
      expect(() => assertReadOnlySelect(q)).not.toThrow();
    }
    expect(() => assertReadOnlySelect("DELETE FROM public.profiles")).toThrow(/mutating|SELECT/i);
    expect(() => assertReadOnlySelect("SELECT 1; DROP TABLE x")).toThrow(/multi-statement/i);
    expect(() => assertReadOnlySelect("SELECT * FROM ${table}")).toThrow(/interpolat/i);
    expect(() => assertReadOnlySelect("SELECT 1 FOR UPDATE")).toThrow(/FOR UPDATE/i);
    expect(() => assertReadOnlySelect("INSERT INTO t VALUES (1)")).toThrow();
  });

  it("live-db-rls source does not concatenate user strings into SQL", () => {
    const src = readFileSync(new URL("../src/checks/live-db-rls/index.ts", import.meta.url), "utf8");
    const queries = readFileSync(new URL("../src/checks/live-db-rls/queries.ts", import.meta.url), "utf8");
    expect(src).not.toMatch(/db\.rows<[^>]+>\([^)]*\$\{/);
    expect(queries).not.toMatch(/\$\{/);
  });
});
