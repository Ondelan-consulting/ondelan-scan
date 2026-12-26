// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

import { colorEnabled, stripAnsi as stripAnsiCodes } from "./color.js";

export { colorEnabled } from "./color.js";

/**
 * Opt-in TTY progress for the CLI entrypoint. Library and MCP callers must not
 * construct this unless they explicitly want a progress line; `runScan` is a
 * no-op unless a sink is passed in.
 */

export type ProgressPhase = "walking" | "checking" | "finishing";

export interface ProgressState {
  phase: ProgressPhase;
  current?: number;
  total?: number;
  filesCurrent?: number;
  filesTotal?: number;
  /** Check id only (never a path, file body, or secret). */
  checkId?: string;
}

export interface ScanProgress {
  update(state: ProgressState): void;
  /** Clear the line, drop SIGINT, ignore further updates. Idempotent. */
  finish(): void;
}

export interface ProgressSignals {
  on(event: "SIGINT", handler: () => void): void;
  off(event: "SIGINT", handler: () => void): void;
}

export type ProgressStream = NodeJS.WritableStream & {
  isTTY?: boolean;
  columns?: number;
};

export interface CreateProgressOptions {
  /**
   * CLI entrypoint sets this true. Default false so `runScan` / MCP never
   * paint a bar just because stderr happens to be a TTY.
   */
  enabled?: boolean;
  stream: ProgressStream;
  env?: NodeJS.ProcessEnv;
  quiet?: boolean;
  format?: string;
  /** Default 80ms (~12 fps). Tests may pass 0. */
  minIntervalMs?: number;
  now?: () => number;
  /** CLI sets true so Ctrl+C leaves a clean terminal. */
  attachSignals?: boolean;
  signals?: ProgressSignals;
  exit?: (code: number) => void;
}

const CLEAR = "\r\x1b[2K";
const HUMAN_FORMATS = new Set(["terminal", "text"]);
const DEFAULT_INTERVAL_MS = 80;
const MIN_COLUMNS = 40;
const BAR_INNER = 12;

const NOOP: ScanProgress = {
  update() {},
  finish() {},
};

export function envFlagOn(value: string | undefined): boolean {
  if (!value) return false;
  return value !== "0" && value.toLowerCase() !== "false";
}

export function shouldRenderProgress(opts: {
  enabled?: boolean;
  isTTY?: boolean;
  ci?: string;
  quiet?: boolean;
  format?: string;
}): boolean {
  if (!opts.enabled) return false;
  if (opts.quiet) return false;
  if (opts.isTTY !== true) return false;
  if (envFlagOn(opts.ci)) return false;
  const format = opts.format ?? "terminal";
  if (!HUMAN_FORMATS.has(format)) return false;
  return true;
}

function clamp(n: number, lo: number, hi: number): number {
  return Math.max(lo, Math.min(hi, n));
}

function stripAnsi(s: string): string {
  return stripAnsiCodes(s);
}

function bar(ratio: number, color: boolean, inner = BAR_INNER): string {
  const w = Math.max(4, inner);
  const filled = Math.round(clamp(ratio, 0, 1) * w);
  const hash = "#".repeat(filled);
  const dash = "-".repeat(w - filled);
  if (!color) return `[${hash}${dash}]`;
  return `[\x1b[36m${hash}\x1b[0m\x1b[2m${dash}\x1b[0m]`;
}

function phaseLabel(state: ProgressState): string {
  if (state.phase === "walking") {
    const n = state.current ?? 0;
    return `Discovering files... (${n} found)`;
  }
  if (state.phase === "checking") {
    const filesTotal = state.filesTotal;
    const filesCurrent = state.filesCurrent;
    const current = state.current ?? 0;
    const total = state.total;
    const ratio = checkingRatio(state);
    const pct = ratio !== undefined ? `${Math.round(ratio * 100)}%` : undefined;
    const filePart =
      filesTotal !== undefined
        ? `${filesCurrent ?? 0}/${filesTotal} files`
        : total !== undefined
          ? `${current}/${total}`
          : undefined;
    return ["Scanning", filePart, pct].filter(Boolean).join("  ");
  }
  return "Finishing";
}

/** Prefer file counts so 9/9 files is 100%, not a mid-check work-unit percent. */
function checkingRatio(state: ProgressState): number | undefined {
  const filesTotal = state.filesTotal;
  if (filesTotal && filesTotal > 0) return clamp((state.filesCurrent ?? 0) / filesTotal, 0, 1);
  const total = state.total;
  if (total && total > 0) return clamp((state.current ?? 0) / total, 0, 1);
  return undefined;
}

function ratioOf(state: ProgressState): number {
  if (state.phase === "finishing") return 1;
  if (state.phase === "walking") return 0;
  return checkingRatio(state) ?? 0;
}

function composeLine(state: ProgressState, columns: number, color: boolean): string {
  const cols = Math.max(MIN_COLUMNS, columns);
  const label = phaseLabel(state);
  const showBar = state.phase !== "walking";
  if (!showBar) {
    const vis = stripAnsi(label);
    return vis.length > cols - 1 ? vis.slice(0, cols - 1) : label;
  }
  const inner = Math.max(8, Math.min(BAR_INNER, cols - stripAnsi(label).length - 4));
  const glyph = bar(ratioOf(state), color, inner);
  let line = `${label}  ${glyph}`;
  const vis = stripAnsi(line);
  if (vis.length > cols - 1) {
    const keep = cols - 1 - stripAnsi(glyph).length - 2;
    const clipped = stripAnsi(label).slice(0, Math.max(8, keep));
    line = `${clipped}  ${glyph}`;
  }
  return line;
}

class TtyProgress implements ScanProgress {
  private painted = false;
  private closed = false;
  private lastWriteAt = 0;
  private pending: ProgressState | undefined;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private readonly state: ProgressState = { phase: "walking", current: 0 };
  private readonly onSigint: () => void;
  private attached = false;

  constructor(
    private readonly opts: Required<Pick<CreateProgressOptions, "stream" | "minIntervalMs">> & {
      color: boolean;
      now: () => number;
      signals?: ProgressSignals;
      exit: (code: number) => void;
      attachSignals: boolean;
    },
  ) {
    this.onSigint = () => {
      this.finish();
      this.opts.exit(130);
    };
    if (this.opts.attachSignals && this.opts.signals) {
      this.opts.signals.on("SIGINT", this.onSigint);
      this.attached = true;
    }
  }

  update(next: ProgressState): void {
    if (this.closed) return;
    const phaseChanged = Boolean(next.phase && next.phase !== this.state.phase);
    if (next.phase) this.state.phase = next.phase;
    if (next.current !== undefined) this.state.current = next.current;
    if (next.total !== undefined) this.state.total = next.total;
    if (next.filesCurrent !== undefined) this.state.filesCurrent = next.filesCurrent;
    if (next.filesTotal !== undefined) this.state.filesTotal = next.filesTotal;
    if (next.checkId !== undefined) this.state.checkId = next.checkId;
    else if (next.phase !== "checking") delete this.state.checkId;
    this.pending = { ...this.state };
    // Never paint "Finishing": the CLI clears the line before the report, so a
    // finishing flush would leak after stdout. Keep the last checking bar.
    if (next.phase === "finishing") {
      this.clearTimer();
      return;
    }
    const t = this.opts.now();
    const wait = this.opts.minIntervalMs - (t - this.lastWriteAt);
    // Phase changes (walking -> checking) always paint so a scan faster than
    // minIntervalMs still emits "N/M files" instead of only "Discovering...".
    if (!this.painted || wait <= 0 || phaseChanged) {
      this.flush();
      return;
    }
    if (!this.timer) {
      this.timer = setTimeout(() => this.flush(), wait);
      this.timer.unref?.();
    }
  }

  finish(): void {
    if (this.closed) return;
    this.clearTimer();
    // Never paint "Finishing" at teardown: the CLI clears the line *before*
    // the report, so a last-moment finishing flush would leak after stdout.
    if (this.pending && this.pending.phase !== "finishing") this.flush();
    this.pending = undefined;
    this.closed = true;
    this.detach();
    if (this.painted) {
      this.opts.stream.write(CLEAR);
      this.painted = false;
    }
  }

  private flush(): void {
    if (this.closed) return;
    this.clearTimer();
    const state = this.pending ?? this.state;
    this.pending = undefined;
    const columns = this.opts.stream.columns || 80;
    const line = composeLine(state, columns, this.opts.color);
    this.opts.stream.write(`${CLEAR}${line}`);
    this.painted = true;
    this.lastWriteAt = this.opts.now();
  }

  private clearTimer(): void {
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = undefined;
    }
  }

  private detach(): void {
    if (!this.attached || !this.opts.signals) return;
    this.opts.signals.off("SIGINT", this.onSigint);
    this.attached = false;
  }
}

export function createProgress(opts: CreateProgressOptions): ScanProgress {
  const env = opts.env ?? {};
  const enabled = shouldRenderProgress({
    enabled: opts.enabled,
    isTTY: opts.stream.isTTY,
    ci: env.CI,
    quiet: opts.quiet,
    format: opts.format,
  });
  if (!enabled) return NOOP;

  const signals = opts.attachSignals ? (opts.signals ?? process) : undefined;
  const exit = opts.exit ?? ((code: number) => process.exit(code));
  return new TtyProgress({
    stream: opts.stream,
    minIntervalMs: opts.minIntervalMs ?? DEFAULT_INTERVAL_MS,
    color: colorEnabled(env, opts.stream.isTTY === true),
    now: opts.now ?? Date.now,
    signals,
    exit,
    attachSignals: Boolean(opts.attachSignals && signals),
  });
}

/**
 * Same array identity for methods (`.find`, WeakMap keys). `for...of` reports
 * progress so the bar can show scanned/total files while a check iterates.
 */
export function trackFileIteration<T>(files: T[], onVisit: (index: number, total: number) => void): T[] {
  return new Proxy(files, {
    get(target, prop, receiver) {
      if (prop === Symbol.iterator) {
        return function* () {
          const n = target.length;
          for (let i = 0; i < n; i++) {
            onVisit(i + 1, n);
            yield target[i] as T;
          }
        };
      }
      return Reflect.get(target, prop, receiver);
    },
  });
}

export const PROGRESS_CLEAR = CLEAR;
