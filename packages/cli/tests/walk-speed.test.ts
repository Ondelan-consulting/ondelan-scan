import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { classify, indexProject } from "../src/walk.js";
import { runScan } from "../src/engine.js";
import { baseOpts } from "./helpers.js";

const FAKE_KEY = ["sk", "test", "FAKE" + "0".repeat(24)].join("_");

function tree(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

describe("walker prunes heavy / irrelevant paths", () => {
  it("does not descend node_modules, .git, __pycache__, Pods, or extra lockfiles and maps", async () => {
    const dir = tree("walk-prune-");
    mkdirSync(join(dir, "src"));
    writeFileSync(join(dir, "src/app.ts"), "export const n = 1;\n");
    mkdirSync(join(dir, "node_modules", "left-pad"), { recursive: true });
    for (let i = 0; i < 80; i++) {
      writeFileSync(join(dir, "node_modules", "left-pad", `f${i}.js`), `module.exports = ${i};\n`);
    }
    mkdirSync(join(dir, "__pycache__"));
    writeFileSync(join(dir, "__pycache__", "x.pyc.js"), "export const x = 1;\n");
    mkdirSync(join(dir, "Pods"));
    writeFileSync(join(dir, "Pods", "lib.js"), "export const p = 1;\n");
    mkdirSync(join(dir, ".git"));
    writeFileSync(join(dir, ".git", "config"), "[core]\n");
    writeFileSync(join(dir, "package-lock.json"), "{}\n");
    writeFileSync(join(dir, "Cargo.lock"), "# lock\n");
    writeFileSync(join(dir, "poetry.lock"), "# lock\n");
    writeFileSync(join(dir, "src/app.js.map"), `{"version":3,"file":"${FAKE_KEY}"}\n`);
    writeFileSync(join(dir, "src/vendor.min.css"), "body{color:red}\n");

    const indexed = await indexProject(dir);
    const rels = indexed.files.map((f) => f.relPath.replace(/\\/g, "/"));
    expect(rels.some((r) => r.includes("src/app.ts"))).toBe(true);
    expect(rels.every((r) => !r.includes("node_modules"))).toBe(true);
    expect(rels.every((r) => !r.includes("__pycache__"))).toBe(true);
    expect(rels.every((r) => !r.includes("Pods"))).toBe(true);
    expect(rels.every((r) => !r.includes(".git"))).toBe(true);
    expect(rels.every((r) => !r.endsWith(".map"))).toBe(true);
    expect(rels.every((r) => !r.endsWith("Cargo.lock"))).toBe(true);
    expect(rels.every((r) => !r.endsWith("poetry.lock"))).toBe(true);
    expect(rels.every((r) => !r.endsWith(".min.css"))).toBe(true);
  });

  it("indexes .next/static (client leak surface) but not .next/server or .next/cache", async () => {
    const dir = tree("walk-next-");
    mkdirSync(join(dir, ".next/static/chunks"), { recursive: true });
    mkdirSync(join(dir, ".next/server/app"), { recursive: true });
    mkdirSync(join(dir, ".next/cache"), { recursive: true });
    writeFileSync(join(dir, ".next/static/chunks/main.js"), `window.k = "${FAKE_KEY}";\n`);
    writeFileSync(join(dir, ".next/static/chunks/main.js.map"), `{"version":3}\n`);
    writeFileSync(join(dir, ".next/server/app/route.js"), `export const k = "${FAKE_KEY}";\n`);
    writeFileSync(join(dir, ".next/cache/webpack.js"), "module.exports = 1;\n");

    const indexed = await indexProject(dir);
    const rels = indexed.files.map((f) => f.relPath.replace(/\\/g, "/"));
    expect(rels.some((r) => r.includes(".next/static/chunks/main.js"))).toBe(true);
    expect(rels.every((r) => !r.includes(".next/server"))).toBe(true);
    expect(rels.every((r) => !r.includes(".next/cache"))).toBe(true);
    expect(rels.every((r) => !r.endsWith(".map"))).toBe(true);
  });

  it("classifies minified and bundle JS as bundle so source-only rules skip them", () => {
    expect(classify("dist/app.min.js", "function x(){}")).toBe("bundle");
    expect(classify("public/app.bundle.js", "function x(){}")).toBe("bundle");
    expect(classify("src/app.ts", "export const n = 1;\n")).not.toBe("bundle");
  });

  it("still flags a secret in a minified client bundle", async () => {
    const dir = tree("walk-minjs-");
    mkdirSync(join(dir, "dist"), { recursive: true });
    writeFileSync(join(dir, "dist/app.min.js"), `window.k="${FAKE_KEY}";\n`);
    const result = await runScan(baseOpts(dir, { noWrite: true, only: ["secrets-client-exposure"] }));
    expect(result.report.findings.some((f) => f.checkId === "secrets-client-exposure")).toBe(true);
  });

  it("scans a noisy synthetic tree (node_modules + maps + lockfiles) quickly", async () => {
    const dir = tree("walk-bench-");
    mkdirSync(join(dir, "src"));
    writeFileSync(join(dir, "src/app.ts"), "export const n = 1;\n");
    mkdirSync(join(dir, "node_modules", "pkg"), { recursive: true });
    mkdirSync(join(dir, ".next/static/chunks"), { recursive: true });
    mkdirSync(join(dir, "__pycache__"));
    for (let i = 0; i < 400; i++) {
      writeFileSync(join(dir, "node_modules", "pkg", `mod${i}.js`), `module.exports = ${i};\n`);
    }
    for (let i = 0; i < 80; i++) {
      writeFileSync(join(dir, ".next/static/chunks", `c${i}.js.map`), `{"n":${i}}\n`);
      writeFileSync(join(dir, "__pycache__", `c${i}.js`), `export const n = ${i};\n`);
    }
    writeFileSync(join(dir, "package-lock.json"), '{"lockfileVersion":3}\n');
    writeFileSync(join(dir, "Cargo.lock"), "# cargo\n");

    const t0 = performance.now();
    const result = await runScan(baseOpts(dir, { noWrite: true, failOn: "none" }));
    const ms = performance.now() - t0;
    expect(result.report.skipped.every((s) => !s.relPath.includes("node_modules") || /ignored/.test(s.reason))).toBe(
      true,
    );
    expect(result.report.findings.every((f) => !/node_modules/.test(f.evidence))).toBe(true);
    expect(ms).toBeLessThan(8000);
  });
});
