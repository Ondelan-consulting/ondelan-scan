import { EventEmitter } from "node:events";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  PROGRESS_CLEAR,
  colorEnabled,
  createProgress,
  shouldRenderProgress,
  trackFileIteration,
} from "../src/progress.js";
import { runCli } from "../src/run-cli.js";
import { runScan } from "../src/engine.js";
import { baseOpts, fixture } from "./helpers.js";

const COLOR_SGR = new RegExp(`\\u001b\\[[0-9;]*m`);
const FIX = fixture("secrets-client-exposure", "safe");

function mockTty(columns = 80) {
  let buf = "";
  const stream = {
    isTTY: true as const,
    columns,
    write(chunk: string | Uint8Array) {
      buf += String(chunk);
      return true;
    },
  };
  return {
    stream: stream as typeof stream & NodeJS.WritableStream,
    text: () => buf,
  };
}

function mem() {
  let buf = "";
  const stream = {
    write(chunk: string | Uint8Array) {
      buf += String(chunk);
      return true;
    },
  } as NodeJS.WritableStream;
  return { stream, text: () => buf };
}

describe("shouldRenderProgress", () => {
  it("is opt-in and TTY-only", () => {
    expect(shouldRenderProgress({ enabled: true, isTTY: true, format: "terminal" })).toBe(true);
    expect(shouldRenderProgress({ enabled: false, isTTY: true, format: "terminal" })).toBe(false);
    expect(shouldRenderProgress({ enabled: true, isTTY: false, format: "terminal" })).toBe(false);
    expect(shouldRenderProgress({ enabled: true, format: "terminal" })).toBe(false);
  });

  it("disables for CI, quiet, and machine formats", () => {
    expect(shouldRenderProgress({ enabled: true, isTTY: true, ci: "true", format: "terminal" })).toBe(false);
    expect(shouldRenderProgress({ enabled: true, isTTY: true, ci: "1", format: "terminal" })).toBe(false);
    expect(shouldRenderProgress({ enabled: true, isTTY: true, quiet: true, format: "terminal" })).toBe(false);
    expect(shouldRenderProgress({ enabled: true, isTTY: true, format: "json" })).toBe(false);
    expect(shouldRenderProgress({ enabled: true, isTTY: true, format: "sarif" })).toBe(false);
    expect(shouldRenderProgress({ enabled: true, isTTY: true, format: "prompt" })).toBe(false);
    expect(shouldRenderProgress({ enabled: true, isTTY: true, format: "md" })).toBe(false);
    expect(shouldRenderProgress({ enabled: true, isTTY: true, format: "html" })).toBe(false);
  });
});

describe("createProgress TTY", () => {
  it("renders discovery then a bar, and clears the line", () => {
    const tty = mockTty();
    const p = createProgress({
      enabled: true,
      stream: tty.stream,
      env: { FORCE_COLOR: "0" },
      format: "terminal",
      minIntervalMs: 0,
    });
    p.update({ phase: "walking", current: 0 });
    p.update({ phase: "walking", current: 12 });
    p.update({
      phase: "checking",
      current: 4,
      total: 10,
      filesCurrent: 40,
      filesTotal: 100,
    });
    p.finish();
    const out = tty.text();
    expect(out).toContain("Discovering files... (0 found)");
    expect(out).toContain("Discovering files... (12 found)");
    expect(out).toMatch(/40\/100 files/);
    expect(out).toMatch(/\d+%/);
    expect(out).toMatch(/\[[#=-]+-*\]/);
    expect(out.endsWith(PROGRESS_CLEAR)).toBe(true);
    expect(out).not.toMatch(COLOR_SGR);
  });

  it("shows 100% when every file is scanned even if check work is at 70%", () => {
    const tty = mockTty();
    const p = createProgress({
      enabled: true,
      stream: tty.stream,
      env: { FORCE_COLOR: "0" },
      format: "terminal",
      minIntervalMs: 0,
    });
    p.update({
      phase: "checking",
      current: 7,
      total: 10,
      filesCurrent: 9,
      filesTotal: 9,
    });
    const out = tty.text();
    expect(out).toMatch(/9\/9 files/);
    expect(out).toMatch(/100%/);
    expect(out).not.toMatch(/70%/);
    p.finish();
  });

  it("paints N/M files on phase change even when the clock never advances past the throttle", () => {
    let now = 1_000;
    const tty = mockTty();
    const p = createProgress({
      enabled: true,
      stream: tty.stream,
      env: { FORCE_COLOR: "0" },
      format: "terminal",
      minIntervalMs: 80,
      now: () => now,
    });
    p.update({ phase: "walking", current: 1 });
    now += 1;
    p.update({
      phase: "checking",
      current: 0,
      total: 4,
      filesCurrent: 0,
      filesTotal: 4,
    });
    now += 1;
    p.update({ phase: "finishing" });
    p.finish();
    const out = tty.text();
    expect(out).toContain("Discovering files... (1 found)");
    expect(out).toMatch(/0\/4 files/);
    expect(out).not.toContain("Finishing");
    expect(out.endsWith(PROGRESS_CLEAR)).toBe(true);
  });

  it("uses subtle color when FORCE_COLOR is on", () => {
    const tty = mockTty();
    const p = createProgress({
      enabled: true,
      stream: tty.stream,
      env: { FORCE_COLOR: "1" },
      format: "terminal",
      minIntervalMs: 0,
    });
    p.update({ phase: "checking", current: 1, total: 2, filesCurrent: 1, filesTotal: 2 });
    p.finish();
    expect(tty.text()).toContain("\u001b[36m");
  });

  it("respects NO_COLOR and FORCE_COLOR=0", () => {
    expect(colorEnabled({ NO_COLOR: "1" }, true)).toBe(false);
    expect(colorEnabled({ FORCE_COLOR: "0" }, true)).toBe(false);
    expect(colorEnabled({ FORCE_COLOR: "1" }, false)).toBe(true);
    expect(colorEnabled({}, true)).toBe(true);
    expect(colorEnabled({ TERM: "dumb" }, true)).toBe(false);
    expect(colorEnabled({ TERM: "dumb", FORCE_COLOR: "1" }, false)).toBe(true);
  });

  it("emits zero bytes when non-TTY, CI, quiet, or disabled", () => {
    const cases = [
      { enabled: true, stream: mem().stream, env: {}, format: "terminal" as const },
      {
        enabled: true,
        stream: mockTty().stream,
        env: { CI: "true" },
        format: "terminal" as const,
      },
      {
        enabled: true,
        stream: mockTty().stream,
        env: {},
        quiet: true,
        format: "terminal" as const,
      },
      { enabled: false, stream: mockTty().stream, env: {}, format: "terminal" as const },
    ];
    for (const opts of cases) {
      let buf = "";
      const stream = {
        ...opts.stream,
        isTTY: "isTTY" in opts.stream ? (opts.stream as { isTTY?: boolean }).isTTY : false,
        write(chunk: string | Uint8Array) {
          buf += String(chunk);
          return true;
        },
      };
      const p = createProgress({ ...opts, stream, minIntervalMs: 0 });
      p.update({ phase: "walking", current: 3 });
      p.update({ phase: "checking", current: 1, total: 2 });
      p.finish();
      expect(buf, JSON.stringify(opts.env)).toBe("");
    }
  });

  it("clears the line in finally after an error", () => {
    const tty = mockTty();
    const p = createProgress({
      enabled: true,
      stream: tty.stream,
      env: { FORCE_COLOR: "0" },
      format: "terminal",
      minIntervalMs: 0,
    });
    try {
      p.update({ phase: "walking", current: 4 });
      throw new Error("boom");
    } catch {
      /* swallow */
    } finally {
      p.finish();
    }
    expect(tty.text()).toContain("Discovering files...");
    expect(tty.text().endsWith(PROGRESS_CLEAR)).toBe(true);
  });

  it("clears on SIGINT then exits 130", () => {
    const tty = mockTty();
    const signals = new EventEmitter();
    const exits: number[] = [];
    const p = createProgress({
      enabled: true,
      stream: tty.stream,
      env: { FORCE_COLOR: "0" },
      format: "terminal",
      minIntervalMs: 0,
      attachSignals: true,
      signals: {
        on: (ev, h) => {
          signals.on(ev, h);
        },
        off: (ev, h) => {
          signals.off(ev, h);
        },
      },
      exit: (code) => {
        exits.push(code);
      },
    });
    p.update({ phase: "walking", current: 2 });
    signals.emit("SIGINT");
    expect(exits).toEqual([130]);
    expect(tty.text().endsWith(PROGRESS_CLEAR)).toBe(true);
  });
});

describe("CLI wiring", () => {
  it("paints discovery and a file bar on a mock TTY, then clears before the report", async () => {
    const stdout = mem();
    const stderr = mockTty();
    const code = await runCli(["--path", FIX, "--no-write", "--fail-on", "none"], {
      stdout: stdout.stream,
      stderr: stderr.stream,
      env: { FORCE_COLOR: "0", CI: "0" },
    });
    expect(code).toBe(0);
    const err = stderr.text();
    expect(err, err).toContain("Discovering files...");
    expect(err, err).toMatch(/\d+\/\d+ files/);
    expect(stderr.text()).toContain(PROGRESS_CLEAR);
    expect(stderr.text()).not.toMatch(/Finishing/);
    const lastClear = stderr.text().lastIndexOf(PROGRESS_CLEAR);
    const footer = stderr.text().indexOf("No report files written");
    expect(footer).toBeGreaterThan(lastClear);
    expect(stdout.text()).not.toContain("\r");
    expect(stdout.text()).not.toContain("Discovering files...");
    expect(stdout.text()).not.toContain("Finishing");
    expect(stdout.text()).toMatch(/No issues found by these checks|Findings:/);
  });

  it("emits zero progress bytes for --format json on a TTY", async () => {
    const stdout = mem();
    const stderr = mockTty();
    const code = await runCli(["--path", FIX, "--format", "json", "--no-write", "--fail-on", "none"], {
      stdout: stdout.stream,
      stderr: stderr.stream,
      env: {},
    });
    expect(code).toBe(0);
    expect(stderr.text()).not.toContain("\r");
    expect(stderr.text()).not.toContain("Discovering files...");
    expect(JSON.parse(stdout.text())).toMatchObject({ findings: expect.any(Array) });
  });

  it("emits zero progress bytes for --format sarif, --format prompt, --quiet, and CI", async () => {
    const runs: [string[], NodeJS.ProcessEnv][] = [
      [["--path", FIX, "--format", "sarif", "--no-write", "--fail-on", "none"], {}],
      [["--path", FIX, "--format", "prompt", "--no-write", "--fail-on", "none"], {}],
      [["--path", FIX, "--quiet", "--no-write", "--fail-on", "none"], {}],
      [["--path", FIX, "-q", "--no-write", "--fail-on", "none"], {}],
      [["--path", FIX, "--no-write", "--fail-on", "none"], { CI: "true" }],
    ];
    for (const [argv, env] of runs) {
      const stdout = mem();
      const stderr = mockTty();
      const code = await runCli(argv, { stdout: stdout.stream, stderr: stderr.stream, env });
      expect(code).toBe(0);
      expect(stderr.text(), argv.join(" ")).not.toContain("\r");
      expect(stderr.text(), argv.join(" ")).not.toContain("Discovering files...");
    }
  });

  it("clears the progress line when --path is missing (error path)", async () => {
    const stdout = mem();
    const stderr = mockTty();
    const missing = join(tmpdir(), `ondelan-missing-${Date.now()}`);
    const code = await runCli(["--path", missing, "--no-write"], {
      stdout: stdout.stream,
      stderr: stderr.stream,
      env: { FORCE_COLOR: "0" },
    });
    expect(code).toBe(2);
    expect(stderr.text()).toContain("Discovering files...");
    expect(stderr.text()).toContain(PROGRESS_CLEAR);
    expect(stderr.text()).toMatch(/not found/);
  });

  it("programmatic runScan emits zero progress bytes on stderr", async () => {
    const chunks: string[] = [];
    const orig = process.stderr.write.bind(process.stderr);
    process.stderr.write = ((chunk: string | Uint8Array, ...args: unknown[]) => {
      chunks.push(String(chunk));
      return orig(chunk, ...(args as []));
    }) as typeof process.stderr.write;
    try {
      await runScan(baseOpts(FIX, { noWrite: true, format: "terminal" }));
    } finally {
      process.stderr.write = orig;
    }
    const dumped = chunks.join("");
    expect(dumped).not.toContain("Discovering files...");
    expect(dumped).not.toContain(PROGRESS_CLEAR);
    expect(dumped).not.toMatch(/\[[#=-]+-*\]/);
  });
});

describe("trackFileIteration", () => {
  it("reports for...of visits without breaking .find", () => {
    const seen: number[] = [];
    const files = [{ n: 1 }, { n: 2 }, { n: 3 }];
    const tracked = trackFileIteration(files, (i) => seen.push(i));
    expect(tracked.find((f) => f.n === 2)).toEqual({ n: 2 });
    expect(seen).toEqual([]);
    const values = [];
    for (const f of tracked) values.push(f.n);
    expect(values).toEqual([1, 2, 3]);
    expect(seen).toEqual([1, 2, 3]);
  });
});

describe("progress never prints file bodies or secrets", () => {
  it("status line stays counts-only even when the project has a FAKE key", async () => {
    const dir = mkdtempSync(join(tmpdir(), "prog-secret-"));
    mkdirSync(join(dir, "src"));
    const key = ["sk", "test", "FAKE" + "0".repeat(24)].join("_");
    writeFileSync(join(dir, "src/app.ts"), `export const k = "${key}";\n`);
    const stdout = mem();
    const stderr = mockTty();
    await runCli(["--path", dir, "--no-write", "--fail-on", "none"], {
      stdout: stdout.stream,
      stderr: stderr.stream,
      env: { FORCE_COLOR: "0" },
    });
    expect(stderr.text()).not.toContain(key);
    expect(stderr.text()).not.toContain("FAKE");
    expect(stderr.text()).not.toContain("export const");
    expect(stderr.text()).toContain("Discovering files...");
  });
});
